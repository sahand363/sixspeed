// SixSpeed: finds the fastest client settings for a VLESS, Trojan or VMess
// TLS link behind Cloudflare (XHTTP, WebSocket, HTTPUpgrade or gRPC). It
// tries clean IPs, then the transport's own settings (XHTTP mode, ALPN,
// xmux; gRPC gun/multi), TLS fingerprint and fragment, with a real download test through an embedded
// Xray, and writes the best ready-to-use links to results.txt.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"golang.org/x/net/proxy"
)

var version = "0.7.1"

// ---------- link ----------

// Link: a vless://, trojan:// or vmess:// link with TLS over a transport
// that passes Cloudflare (XHTTP, WebSocket, HTTPUpgrade, gRPC).
type Link struct {
	Proto                                                   string // vless, trojan, vmess
	Net                                                     string // xhttp, ws, httpupgrade, grpc
	UUID                                                    string // vless/vmess id, trojan password
	Host, SNI, HostHdr, Path, FP, Mode, ALPN, Extra, Remark string
	Scy                                                     string // vmess cipher
	Enc                                                     string // vless encryption (none, or mlkem768x25519plus...)
	Fixed                                                   string // a setting of the link SixSpeed had to change
	Port                                                    int
	Q                                                       url.Values
	VM                                                      map[string]any // the vmess JSON, kept for rebuilding links
}

func normNet(t string) string {
	switch strings.ToLower(t) {
	case "xhttp", "splithttp":
		return "xhttp"
	case "ws", "websocket":
		return "ws"
	case "httpupgrade":
		return "httpupgrade"
	case "grpc", "gun":
		return "grpc"
	}
	return ""
}

// NetName: the transport as people know it
func (l *Link) NetName() string {
	return map[string]string{"xhttp": "XHTTP", "ws": "WebSocket", "httpupgrade": "HTTPUpgrade", "grpc": "gRPC"}[l.Net]
}

func b64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("bad base64")
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func parseLink(s string) (*Link, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "vmess://") {
		return parseVmess(s)
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "vless" && u.Scheme != "trojan") {
		return nil, errors.New("not a vless://, trojan:// or vmess:// link")
	}
	q := u.Query()
	t := q.Get("type")
	n := normNet(t)
	if n == "" {
		if t == "" {
			t = "tcp"
		}
		return nil, fmt.Errorf("type %q does not pass Cloudflare; use XHTTP, WebSocket, HTTPUpgrade or gRPC", t)
	}
	if q.Get("security") != "tls" {
		return nil, errors.New("only TLS links are supported")
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = 443
	}
	l := &Link{Proto: u.Scheme, Net: n, UUID: u.User.Username(), Host: u.Hostname(), Port: port, Q: q,
		SNI: q.Get("sni"), HostHdr: q.Get("host"), Path: q.Get("path"), FP: q.Get("fp"),
		Mode: q.Get("mode"), ALPN: q.Get("alpn"), Extra: q.Get("extra"), Remark: u.Fragment, Enc: q.Get("encryption")}
	if n == "grpc" {
		l.Path = q.Get("serviceName")
		if q.Get("authority") != "" {
			l.HostHdr = q.Get("authority")
		}
	}
	return l.fill(), nil
}

func parseVmess(s string) (*Link, error) {
	b, err := b64(strings.TrimPrefix(s, "vmess://"))
	if err != nil {
		return nil, errors.New("this vmess:// link is not valid base64")
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil, errors.New("this vmess:// link is not valid")
	}
	n := normNet(str(m["net"]))
	if n == "" {
		return nil, fmt.Errorf("type %q does not pass Cloudflare; use XHTTP, WebSocket, HTTPUpgrade or gRPC", str(m["net"]))
	}
	if str(m["tls"]) != "tls" {
		return nil, errors.New("only TLS links are supported")
	}
	port, _ := strconv.Atoi(str(m["port"]))
	if port == 0 {
		port = 443
	}
	l := &Link{Proto: "vmess", Net: n, UUID: str(m["id"]), Host: str(m["add"]), Port: port, VM: m,
		SNI: str(m["sni"]), HostHdr: str(m["host"]), Path: str(m["path"]), FP: str(m["fp"]),
		ALPN: str(m["alpn"]), Scy: str(m["scy"]), Remark: str(m["ps"])}
	switch n {
	case "grpc":
		l.Mode = str(m["type"]) // gun or multi
	case "xhttp":
		l.Mode = str(m["type"])
		if l.Mode == "none" {
			l.Mode = ""
		}
	}
	return l.fill(), nil
}

func (l *Link) fill() *Link {
	if l.SNI == "" {
		l.SNI = l.HostHdr
	}
	if l.SNI == "" {
		l.SNI = l.Host
	}
	if l.HostHdr == "" {
		l.HostHdr = l.SNI
	}
	if l.Path == "" && l.Net != "grpc" {
		l.Path = "/"
	}
	if l.FP == "" {
		l.FP = "chrome"
	}
	if l.Scy == "" {
		l.Scy = "auto"
	}
	if l.Net == "grpc" && l.Mode != "multi" {
		l.Mode = "gun"
	}
	if l.Enc == "" {
		l.Enc = "none"
	}
	switch l.Net {
	case "ws", "httpupgrade":
		l.Mode = ""
		// WebSocket and HTTPUpgrade only work over HTTP/1.1; h2 or h3 in
		// the link makes Cloudflare answer in h2 and the upgrade fails
		if l.ALPN != "" && l.ALPN != "http/1.1" {
			l.ALPN, l.Fixed = "http/1.1", "ALPN set to http/1.1 (WebSocket/HTTPUpgrade need it)"
		}
	case "grpc":
		if l.ALPN != "" && !strings.Contains(l.ALPN, "h2") {
			l.ALPN, l.Fixed = "h2", "ALPN set to h2 (gRPC needs it)"
		}
	}
	return l
}

// baseMode: the mode a search starts from
func (l *Link) baseMode() string {
	if l.Net == "xhttp" {
		return orAuto(l.Mode)
	}
	return l.Mode
}

// ---------- one combination of settings ----------

type Frag struct{ Packets, Length, Interval string }

func (f *Frag) packets() string {
	if f.Packets == "" {
		return "tlshello"
	}
	return f.Packets
}

type Combo struct {
	IP    string
	Mode  string // auto, packet-up, stream-up, stream-one
	ALPN  string // "" = link's own, h2, http/1.1, h3
	Xmux  string // "" = Xray default, else maxConnections range
	Frag  *Frag
	Port  int     // 0 = link's own port
	FP    string  // "" = link's own TLS fingerprint
	Pad   string  // "" = Xray default xPaddingBytes (100-1000)
	Speed float64 // Mbit/s
	Ping  time.Duration
	Err   string
}

func (c Combo) key() string {
	f := "-"
	if c.Frag != nil {
		f = c.Frag.packets() + "/" + c.Frag.Length + "/" + c.Frag.Interval
	}
	return strings.Join([]string{c.IP, c.Mode, c.ALPN, c.Xmux, f, strconv.Itoa(c.Port), c.FP, c.Pad}, "|")
}

func (c Combo) desc() string {
	var s string
	switch c.Mode {
	case "":
		s = "alpn=" + orDash(c.ALPN)
	case "gun", "multi":
		s = "grpc=" + c.Mode + " alpn=" + orDash(c.ALPN)
	default:
		s = "mode=" + orDash(c.Mode) + " alpn=" + orDash(c.ALPN) + " xmux=" + orDash(c.Xmux)
	}
	if c.Frag != nil {
		s += " frag=" + c.Frag.Length + "@" + c.Frag.Interval + "ms"
		if c.Frag.Packets != "" {
			s += "(" + c.Frag.Packets + ")"
		}
	} else {
		s += " frag=-"
	}
	if c.Port > 0 {
		s += " port=" + strconv.Itoa(c.Port)
	}
	if c.FP != "" {
		s += " fp=" + c.FP
	}
	if c.Pad != "" {
		s += " pad=" + c.Pad
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (c Combo) extraJSON(l *Link) string {
	extra := map[string]any{}
	if l.Extra != "" {
		_ = json.Unmarshal([]byte(l.Extra), &extra)
	}
	if c.Xmux != "" {
		extra["xmux"] = map[string]any{"maxConnections": c.Xmux}
	} else {
		delete(extra, "xmux")
	}
	if c.Pad != "" {
		extra["xPaddingBytes"] = c.Pad
	}
	if len(extra) == 0 {
		return ""
	}
	b, _ := json.Marshal(extra)
	return string(b)
}

func (c Combo) link(l *Link, remark string) string {
	host := c.IP
	if l.Proto == "vmess" {
		m := map[string]any{}
		for k, v := range l.VM {
			m[k] = v
		}
		m["add"], m["port"], m["ps"] = host, strconv.Itoa(c.port(l)), remark
		m["sni"], m["host"] = l.SNI, l.HostHdr
		if c.Mode != "" {
			m["type"] = c.Mode
		}
		if c.ALPN != "" {
			m["alpn"] = c.ALPN
		}
		m["fp"] = c.fp(l)
		b, _ := json.Marshal(m)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	}
	q := url.Values{}
	for k, v := range l.Q {
		q[k] = v
	}
	q.Set("sni", l.SNI)
	if l.Net == "grpc" {
		q.Set("mode", c.Mode)
	} else if l.Net == "xhttp" {
		q.Set("mode", orAuto(c.Mode))
	}
	if c.ALPN != "" {
		q.Set("alpn", c.ALPN)
	}
	if c.FP != "" {
		q.Set("fp", c.FP)
	}
	if l.Net == "xhttp" {
		if e := c.extraJSON(l); e != "" {
			q.Set("extra", e)
		} else {
			q.Del("extra")
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	user := l.UUID
	if l.Proto == "trojan" {
		user = url.User(l.UUID).String()
	}
	return l.Proto + "://" + user + "@" + host + ":" + strconv.Itoa(c.port(l)) + "?" + q.Encode() + "#" + url.PathEscape(remark)
}

func (c Combo) port(l *Link) int {
	if c.Port > 0 {
		return c.Port
	}
	return l.Port
}

func (c Combo) fp(l *Link) string {
	if c.FP != "" {
		return c.FP
	}
	return l.FP
}

func orAuto(s string) string {
	if s == "" {
		return "auto"
	}
	return s
}

// xray client config for one combination, SOCKS on 127.0.0.1:port
func (c Combo) config(l *Link, port int) []byte {
	tls := map[string]any{"serverName": l.SNI, "fingerprint": c.fp(l)}
	alpn := c.ALPN
	if alpn == "" {
		alpn = l.ALPN
	}
	if alpn != "" {
		tls["alpn"] = strings.Split(alpn, ",")
	}
	stream := map[string]any{"network": l.Net, "security": "tls", "tlsSettings": tls}
	switch l.Net {
	case "xhttp":
		xh := map[string]any{"path": l.Path, "host": l.HostHdr, "mode": orAuto(c.Mode)}
		if e := c.extraJSON(l); e != "" {
			var m map[string]any
			_ = json.Unmarshal([]byte(e), &m)
			xh["extra"] = m
		}
		stream["xhttpSettings"] = xh
	case "ws":
		stream["wsSettings"] = map[string]any{"path": l.Path, "host": l.HostHdr}
	case "httpupgrade":
		stream["httpupgradeSettings"] = map[string]any{"path": l.Path, "host": l.HostHdr}
	case "grpc":
		g := map[string]any{"serviceName": l.Path, "multiMode": c.Mode == "multi"}
		if l.HostHdr != "" && l.HostHdr != l.SNI {
			g["authority"] = l.HostHdr
		}
		stream["grpcSettings"] = g
	}
	var settings any
	switch l.Proto {
	case "trojan":
		settings = map[string]any{"address": c.IP, "port": c.port(l), "password": l.UUID}
	case "vmess":
		settings = map[string]any{"address": c.IP, "port": c.port(l), "id": l.UUID, "security": l.Scy}
	default:
		settings = map[string]any{"address": c.IP, "port": c.port(l), "id": l.UUID, "encryption": l.Enc}
	}
	outs := []any{map[string]any{"tag": "proxy", "protocol": l.Proto,
		"settings":       settings,
		"streamSettings": stream}}
	if c.Frag != nil {
		stream["sockopt"] = map[string]any{"dialerProxy": "frag"}
		outs = append(outs, map[string]any{"tag": "frag", "protocol": "freedom",
			"settings": map[string]any{"fragment": map[string]any{"packets": c.Frag.packets(), "length": c.Frag.Length, "interval": c.Frag.Interval}}})
	}
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"inbounds":  []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": map[string]any{"udp": false}}},
		"outbounds": outs,
	}
	b, _ := json.Marshal(cfg)
	return b
}

// ---------- the test ----------

var (
	testURLs = []string{
		"https://speed.cloudflare.com/__down?bytes=200000000",
		"https://fsn1-speed.hetzner.com/1GB.bin",
		"https://proof.ovh.net/files/1Gb.dat",
		"https://speedtest.tele2.net/1GB.zip",
	}
	testURL  = ""
	urlFixed = false // the user gave -url
	urlIdx   = 0
	pingURL  = "https://www.gstatic.com/generate_204"
	testSecs = 8
	runs     = 1
)

const userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 20800 + rand.Intn(2000)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func run(l *Link, c Combo, quick bool) Combo {
	port := freePort()
	cfg, err := core.LoadConfig("json", bytes.NewReader(c.config(l, port)))
	if err != nil {
		c.Err = "config: " + err.Error()
		return c
	}
	inst, err := core.New(cfg)
	if err != nil {
		c.Err = "xray: " + err.Error()
		return c
	}
	if err := inst.Start(); err != nil {
		c.Err = "xray: " + err.Error()
		return c
	}
	defer inst.Close()

	d, _ := proxy.SOCKS5("tcp", "127.0.0.1:"+strconv.Itoa(port), nil, proxy.Direct)
	tr := &http.Transport{DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
		return d.(proxy.ContextDialer).DialContext(ctx, n, a)
	}, DisableKeepAlives: false, ForceAttemptHTTP2: false}
	cl := &http.Client{Transport: tr}
	defer tr.CloseIdleConnections()

	// latency: first request opens the tunnel, the second one is the ping
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		t0 := time.Now()
		req, _ := http.NewRequestWithContext(ctx, "GET", pingURL, nil)
		req.Header.Set("User-Agent", userAgent)
		resp, err := cl.Do(req)
		if err != nil {
			cancel()
			c.Err = shortErr(err)
			return c
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		cancel()
		c.Ping = time.Since(t0)
	}
	if quick {
		return c
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(testSecs+10)*time.Second)
	defer cancel()
	// the first working download URL is kept for every later test
	// a user URL is used alone; otherwise start from the last URL that
	// worked and move on when it fails (rate limits, 403 from some exits)
	urls := []string{testURL}
	if !urlFixed {
		urls = append(append([]string{}, testURLs[urlIdx:]...), testURLs[:urlIdx]...)
	}
	var resp *http.Response
	for _, u := range urls {
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		req.Header.Set("User-Agent", userAgent)
		r, err := cl.Do(req)
		if err != nil {
			c.Err = shortErr(err)
			continue
		}
		if r.StatusCode != 200 {
			r.Body.Close()
			c.Err = "HTTP " + r.Status + " from " + hostOf(u)
			continue
		}
		resp, c.Err = r, ""
		for i, x := range testURLs {
			if x == u {
				urlIdx = i
			}
		}
		break
	}
	if resp == nil {
		return c
	}
	defer resp.Body.Close()
	buf := make([]byte, 64<<10)
	var n int64
	start := time.Now()
	limit := time.Duration(testSecs) * time.Second
	for time.Since(start) < limit {
		k, err := resp.Body.Read(buf)
		n += int64(k)
		if err != nil {
			break
		}
	}
	el := time.Since(start).Seconds()
	if el > 0 {
		c.Speed = float64(n) * 8 / el / 1e6
	}
	if n == 0 {
		c.Err = "no data"
	}
	return c
}

func hostOf(u string) string {
	if p, err := url.Parse(u); err == nil {
		return p.Host
	}
	return u
}

func shortErr(err error) string {
	s := err.Error()
	if strings.Contains(s, "deadline") || strings.Contains(s, "timeout") {
		return "timeout"
	}
	if len(s) > 60 {
		s = s[len(s)-60:]
	}
	return s
}

// ---------- search ----------

// Event is one line of progress, for the console and the window.
type Event struct {
	N     int     `json:"n"`
	Stage string  `json:"stage,omitempty"`
	IP    string  `json:"ip,omitempty"`
	Desc  string  `json:"desc,omitempty"`
	Speed float64 `json:"speed,omitempty"`
	Ping  int64   `json:"ping,omitempty"`
	Err   string  `json:"err,omitempty"`
	Msg   string  `json:"msg,omitempty"`
}

type Runner struct {
	L     *Link
	done  map[string]Combo
	count int
	out   io.Writer
	ev    func(Event)
	stop  atomic.Bool
	dmu   sync.Mutex // guards done (the window reads it while a search runs)
	fails int
	// progress and pause
	Done, Planned   atomic.Int64
	paused          atomic.Bool
	Lost            bool     // the tunnel stopped answering and did not come back
	Scanned, Passed int      // random IPs scanned, how many answered (for the bank)
	Suspects        []string // answered TLS but failed the tunnel check (for the bank)
	VPNAtStart      string   // a VPN or proxy was on when the run started
	pg              progress // phase, counters (progress.go)
}

// flaky: errors worth one more try (the connection dropped, nothing proven about the IP)
func flaky(e string) bool {
	e = strings.ToLower(e)
	for _, k := range []string{"eof", "timeout", "deadline", "reset", "broken pipe", "closed"} {
		if strings.Contains(e, k) {
			return true
		}
	}
	return false
}

// errKind: a few words for the log
func errKind(e string) string {
	l := strings.ToLower(e)
	switch {
	case strings.Contains(l, "eof"):
		return "EOF (connection closed)"
	case strings.Contains(l, "timeout"), strings.Contains(l, "deadline"):
		return "timeout"
	case strings.Contains(l, "reset"):
		return "connection reset"
	case strings.Contains(l, "refused"):
		return "connection refused"
	}
	if len(e) > 60 {
		e = e[:60]
	}
	return e
}

func (r *Runner) stopped() bool { return r.stop.Load() }

func (r *Runner) plan(n int) { r.Planned.Add(int64(n)); r.pg.ptotal.Add(int64(n)) }
func (r *Runner) tick()      { r.Done.Add(1); r.pg.pdone.Add(1) }

// waitPause: holds the next test while the user has pressed Pause
func (r *Runner) waitPause() {
	for r.paused.Load() && !r.stopped() {
		time.Sleep(300 * time.Millisecond)
	}
}

// Percent of the planned tests that are done (99 at most while running)
func (r *Runner) Percent() int {
	if pp := r.phasePercent(); pp >= 0 {
		return pp
	}
	p, d := r.Planned.Load(), r.Done.Load()
	if p <= 0 {
		return 0
	}
	return int(min(d*100/p, 99))
}

func (r *Runner) emit(e Event) {
	if r.ev != nil {
		r.ev(e)
	}
}

func (r *Runner) stage(text string) {
	fmt.Fprintf(r.out, "\n%s\n", text)
	r.emit(Event{Stage: text})
}

func (r *Runner) note(text string) {
	fmt.Fprintf(r.out, "  %s\n", text)
	r.emit(Event{Msg: text})
}

func (r *Runner) test(c Combo) Combo {
	r.waitPause()
	r.tick()
	if v, ok := r.get(c.key()); ok {
		return v
	}
	if r.stopped() {
		c.Err = "stopped"
		return c
	}
	c.Speed, c.Ping, c.Err = 0, 0, ""
	r.count++
	fmt.Fprintf(r.out, "  #%-3d %-16s %-55s ", r.count, c.IP, c.desc())
	res := run(r.L, c, false)
	if res.Err != "" && flaky(res.Err) && !r.stopped() {
		res = run(r.L, c, false) // one more try: EOF or timeout is often the line, not the IP
	}
	// with -runs N the speed is the average of the runs that worked
	ok, sum := 0, 0.0
	if res.Err == "" {
		ok, sum = 1, res.Speed
	}
	for i := 1; i < runs && !r.stopped(); i++ {
		x := run(r.L, c, false)
		if x.Err == "" {
			ok++
			sum += x.Speed
			if res.Err != "" || x.Ping < res.Ping {
				res.Ping = x.Ping
			}
			res.Err = ""
		}
	}
	if ok > 0 {
		res.Speed = sum / float64(ok)
	}
	if res.Err != "" {
		fmt.Fprintf(r.out, "FAIL (%s)\n", res.Err)
	} else {
		fmt.Fprintf(r.out, "%6.2f Mbps  ping %4d ms\n", res.Speed, res.Ping.Milliseconds())
	}
	r.set(c.key(), res)
	r.pg.tested.Add(1)
	if res.Err == "" {
		r.pg.testOK.Add(1)
	}
	r.emit(Event{N: r.count, IP: c.IP, Desc: c.desc(), Speed: res.Speed, Ping: res.Ping.Milliseconds(), Err: res.Err})
	if res.Err == "" {
		r.fails = 0
	} else {
		r.fails++
		if r.fails >= 3 {
			r.health()
		}
	}
	return res
}

// health: after 3 failures in a row, check that the best combination so
// far still connects; if not, wait for the server to come back (up to 2
// minutes) and stop the search when it does not.
func (r *Runner) health() {
	top := best(r.all(), 1)
	if len(top) == 0 {
		return
	}
	if run(r.L, top[0], true).Err == "" {
		return
	}
	for i := 1; i <= 4 && !r.stopped(); i++ {
		r.note(fmt.Sprintf("The tunnel is not answering (even with the best settings). Waiting 30 s (%d/4)...", i))
		for j := 0; j < 30 && !r.stopped(); j++ {
			time.Sleep(time.Second)
		}
		if run(r.L, top[0], true).Err == "" {
			r.note("Back again, continuing.")
			r.fails = 0
			// forget the failures of the outage so they can be tried again
			r.dmu.Lock()
			for k, v := range r.done {
				if v.Err != "" {
					delete(r.done, k)
				}
			}
			r.dmu.Unlock()
			return
		}
	}
	r.note("The server did not come back. Stopping and keeping the results so far.")
	r.Lost = true
	r.stop.Store(true)
}

func (r *Runner) get(k string) (Combo, bool) {
	r.dmu.Lock()
	defer r.dmu.Unlock()
	v, ok := r.done[k]
	return v, ok
}

func (r *Runner) set(k string, v Combo) {
	r.dmu.Lock()
	r.done[k] = v
	r.dmu.Unlock()
}

func (r *Runner) del(k string) {
	r.dmu.Lock()
	delete(r.done, k)
	r.dmu.Unlock()
}

func (r *Runner) all() []Combo {
	r.dmu.Lock()
	defer r.dmu.Unlock()
	out := []Combo{}
	for _, v := range r.done {
		out = append(out, v)
	}
	return out
}

func best(list []Combo, n int) []Combo {
	ok := []Combo{}
	for _, c := range list {
		if c.Err == "" {
			ok = append(ok, c)
		}
	}
	sort.Slice(ok, func(i, j int) bool { return ok[i].Speed > ok[j].Speed })
	if len(ok) > n {
		ok = ok[:n]
	}
	return ok
}

var (
	// stream-up and stream-one need a streamed request body, which
	// Cloudflare does not pass, so they are only tried with -all
	modes   = []string{"auto", "packet-up"}
	alpns   = []string{"h2", "http/1.1"}
	xmuxes  = []string{"", "2-4", "4-6", "8-12"}
	frags   = []*Frag{nil, {"", "100-200", "10-20"}, {"", "10-30", "1-5"}, {"", "1-3", "1"}}
	fps     = []string{"chrome", "firefox", "safari", "edge", "randomized"}
	cfPorts = []int{}
)

// bestOr: the best of list, or cur when none of them worked
func bestOr(list []Combo, cur Combo) Combo {
	if b := best(list, 1); len(b) > 0 {
		return b[0]
	}
	return cur
}

type step struct {
	name string
	try  func(cur Combo) []Combo
}

// linkNotes: warnings about the link before testing
func (r *Runner) linkNotes() {
	if r.L.Fixed != "" {
		r.note(r.L.Fixed)
	}
	ok := false
	for _, p := range []int{443, 2053, 2083, 2087, 2096, 8443} {
		if r.L.Port == p {
			ok = true
		}
	}
	if !ok {
		r.note(fmt.Sprintf("Port %d is not a Cloudflare HTTPS port (443, 2053, 2083, 2087, 2096, 8443), so no clean IP can answer on it. Move the inbound to one of these ports, or add a Cloudflare Origin Rule (for example 2096 -> %d) and use that port.", r.L.Port, r.L.Port))
	}
}

// retestIPs: IP hunt ends here, the link's own settings untouched. The best
// IPs are tested once more and the two results averaged.
func (r *Runner) retestIPs(top []Combo) []Combo {
	if r.stopped() || len(top) == 0 {
		return best(r.all(), 5)
	}
	r.enter("retest")
	r.stage(fmt.Sprintf("[last] Re-testing the best %d IPs", len(top)))
	r.plan(len(top))
	for _, c := range top {
		if r.stopped() {
			break
		}
		k := c.key()
		first, had := r.get(k)
		r.del(k)
		again := r.test(c)
		switch {
		case had && first.Err == "" && again.Err == "":
			again.Speed = (first.Speed + again.Speed) / 2
			r.set(k, again)
		case had && first.Err == "":
			r.set(k, first)
		}
	}
	return best(r.all(), 5)
}

func (r *Runner) search(ips []string, random, scan int, tune bool) []Combo {
	r.linkNotes()
	base := Combo{Mode: r.L.baseMode(), ALPN: r.L.ALPN}
	var ps []phase
	if scan > 0 {
		ps = append(ps, phase{"scan", 20}, phase{"tunnel", 35})
	}
	if tune {
		ps = append(ps, phase{"speed", 15}, phase{"tune", 35}, phase{"retest", 8})
	} else {
		ps = append(ps, phase{"speed", 35}, phase{"retest", 10})
	}
	r.setPhases(ps...)
	if scan > 0 && !r.stopped() {
		r.stage(fmt.Sprintf("[scan] Looking for clean Cloudflare IPs (%d random addresses)", scan))
		keep := 30 // IP hunt: as many clean IPs as the bank takes
		if tune {
			keep = 6
		}
		found := r.scan(scan, keep)
		seen := map[string]bool{}
		for _, ip := range ips {
			seen[ip] = true
		}
		for _, ip := range found {
			if !seen[ip] {
				ips = append(ips, ip)
			}
		}
	}

	r.enter("speed")
	r.stage(fmt.Sprintf("[IPs] %d clean IPs with the link's own settings", len(ips)))
	r.plan(len(ips))
	var res []Combo
	for _, ip := range ips {
		c := base
		c.IP = ip
		res = append(res, r.test(c))
	}
	topIPs := best(res, 3)
	if len(topIPs) == 0 && !r.stopped() {
		r.stage("No IP worked with the link's settings. Trying the first IPs with fragment...")
		r.plan(min(len(ips), 5))
		for _, ip := range ips[:min(len(ips), 5)] {
			c := base
			c.IP, c.Frag = ip, frags[1]
			res = append(res, r.test(c))
		}
		topIPs = best(res, 3)
	}
	if len(topIPs) == 0 {
		return nil
	}
	cur := topIPs[0]
	if !tune {
		return r.retestIPs(best(res, 5))
	}

	var steps []step
	switch r.L.Net {
	case "xhttp":
		steps = append(steps, step{"XHTTP mode and ALPN", func(cur Combo) (out []Combo) {
			for _, m := range modes {
				for _, a := range alpns {
					c := cur
					c.Mode, c.ALPN = m, a
					out = append(out, c)
				}
			}
			return
		}})
	case "grpc":
		steps = append(steps, step{"gRPC mode (gun / multi)", func(cur Combo) (out []Combo) {
			for _, m := range []string{"gun", "multi"} {
				if m != cur.Mode {
					c := cur
					c.Mode = m
					out = append(out, c)
				}
			}
			return
		}})
	}
	if len(cfPorts) > 0 {
		steps = append(steps, step{"Cloudflare port (needs the same port on the server or an Origin Rule)", func(cur Combo) (out []Combo) {
			for _, p := range cfPorts {
				if p != r.L.Port {
					c := cur
					c.Port = p
					out = append(out, c)
				}
			}
			return
		}})
	}
	steps = append(steps,
		step{"TLS fingerprint", func(cur Combo) (out []Combo) {
			for _, f := range fps {
				if f != r.L.FP {
					c := cur
					c.FP = f
					out = append(out, c)
				}
			}
			return
		}},
		step{"TLS fragment", func(cur Combo) (out []Combo) {
			for _, f := range frags {
				c := cur
				c.Frag = f
				out = append(out, c)
			}
			return
		}},
	)
	if r.L.Net == "xhttp" {
		// xmux before fragment, as before
		n := len(steps)
		steps = append(steps[:n-1:n-1], step{"xmux (number of connections)", func(cur Combo) (out []Combo) {
			for _, x := range xmuxes {
				c := cur
				c.Xmux = x
				out = append(out, c)
			}
			return
		}}, steps[n-1])
	}
	// planned tests for the rest: every stage, random ones
	r.enter("tune")
	for _, st := range steps {
		r.plan(len(st.try(cur)))
	}
	if !r.stopped() {
		r.plan(random)
	}
	for i, st := range steps {
		if r.stopped() {
			break
		}
		r.stage(fmt.Sprintf("[%d/%d] %s on %s", i+1, len(steps), st.name, cur.IP))
		res = []Combo{cur}
		for _, c := range st.try(cur) {
			res = append(res, r.test(c))
		}
		cur = bestOr(res, cur)
	}

	if random > 0 && !r.stopped() {
		r.stage(fmt.Sprintf("[+] %d random combinations", random))
		for i := 0; i < random && !r.stopped(); i++ {
			c := cur
			c.IP = topIPs[rand.Intn(len(topIPs))].IP
			switch r.L.Net {
			case "xhttp":
				c.Mode, c.ALPN = modes[rand.Intn(len(modes))], alpns[rand.Intn(len(alpns))]
				c.Xmux = xmuxes[rand.Intn(len(xmuxes))]
			case "grpc":
				c.Mode = []string{"gun", "multi"}[rand.Intn(2)]
			}
			c.Frag = frags[rand.Intn(len(frags))]
			r.test(c)
		}
	}

	// final: the best few overall and the best settings on each top IP are
	// tested again; a second result is averaged in, a failed one keeps the
	// first measurement
	if !r.stopped() {
		r.stage("[last] Re-testing the best ones")
		cands := best(r.all(), 4)
		for _, ip := range topIPs {
			c := cur
			c.IP = ip.IP
			cands = append(cands, c)
		}
		seen := map[string]bool{}
		uniq := 0
		for _, c := range cands {
			if !seen[c.key()] {
				seen[c.key()] = true
				uniq++
			}
		}
		r.Planned.Store(r.Done.Load() + int64(uniq)) // exact from here on
		r.enter("retest")
		r.pg.ptotal.Store(int64(uniq))
		seen = map[string]bool{}
		for _, c := range cands {
			k := c.key()
			if seen[k] || r.stopped() {
				continue
			}
			seen[k] = true
			first, had := r.get(k)
			r.del(k)
			again := r.test(c)
			switch {
			case had && first.Err == "" && again.Err == "":
				again.Speed = (first.Speed + again.Speed) / 2
				r.set(k, again)
			case had && first.Err == "":
				r.set(k, first)
			}
		}
	}
	return best(r.all(), 5)
}

// resultsText: the ranked results as text, with a ready link for each
func resultsText(l *Link, top []Combo) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "SixSpeed %s - %s\n\n", version, time.Now().Format("2006-01-02 15:04"))
	for i, c := range top {
		fmt.Fprintf(&sb, "%d) %.2f Mbps, ping %d ms, IP %s, %s\n", i+1, c.Speed, c.Ping.Milliseconds(), c.IP, c.desc())
		fmt.Fprintln(&sb, c.link(l, linkName(i, c)))
		if c.Frag != nil {
			fmt.Fprintf(&sb, "   + in your app turn on Fragment: packets %s, length %s, interval %s\n", c.Frag.packets(), c.Frag.Length, c.Frag.Interval)
		}
		fmt.Fprintln(&sb)
	}
	return sb.String()
}

// allText: every test, best to worst, failures at the end
func allText(l *Link, list []Combo) string {
	ok := best(list, len(list))
	var bad []Combo
	for _, c := range list {
		if c.Err != "" {
			bad = append(bad, c)
		}
	}
	sort.Slice(bad, func(i, j int) bool { return bad[i].key() < bad[j].key() })
	var sb strings.Builder
	fmt.Fprintf(&sb, "SixSpeed %s - all %d tests, best to worst - %s\n\n", version, len(list), time.Now().Format("2006-01-02 15:04"))
	for i, c := range ok {
		fmt.Fprintf(&sb, "%d) %.2f Mbps, ping %d ms, IP %s, %s\n", i+1, c.Speed, c.Ping.Milliseconds(), c.IP, c.desc())
		fmt.Fprintln(&sb, c.link(l, linkName(i, c)))
		if c.Frag != nil {
			fmt.Fprintf(&sb, "   + in your app turn on Fragment: packets %s, length %s, interval %s\n", c.Frag.packets(), c.Frag.Length, c.Frag.Interval)
		}
		fmt.Fprintln(&sb)
	}
	if len(bad) > 0 {
		fmt.Fprintf(&sb, "----- failed (%d) -----\n", len(bad))
		for _, c := range bad {
			fmt.Fprintf(&sb, "FAIL  IP %s, %s  (%s)\n", c.IP, c.desc(), c.Err)
		}
	}
	return sb.String()
}

func linkName(i int, c Combo) string { return fmt.Sprintf("SixSpeed %d - %.1fMbps", i+1, c.Speed) }

// saveResults writes results.txt (the best 5) and results-all.txt
// (every test, best to worst) and returns the path of results.txt.
func saveResults(l *Link, list []Combo) string {
	p := saveFile("results.txt", resultsText(l, best(list, 5)))
	saveFile("results-all.txt", allText(l, list))
	return p
}

func saveFile(name, text string) string {
	p := filepath.Join(exeDir(), name)
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		p = name
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			return ""
		}
	}
	return p
}

// ---------- input ----------

func readIPs(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, w := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == ';' }) {
			w = strings.Trim(w, "[]")
			if h, _, err := net.SplitHostPort(w); err == nil {
				w = h
			}
			if net.ParseIP(w) != nil && !seen[w] {
				seen[w] = true
				out = append(out, w)
			}
		}
	}
	return out
}

func resolve(host string) []string {
	if net.ParseIP(host) != nil {
		return []string{host}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if a, err := net.DefaultResolver.LookupHost(ctx, host); err == nil && len(a) > 0 {
		return a[:1]
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, a string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", "8.8.8.8:53")
	}}
	if a, err := r.LookupHost(ctx, host); err == nil && len(a) > 0 {
		return a[:1]
	}
	return nil
}

var exeDirOverride string // tests

func exeDir() string {
	if exeDirOverride != "" {
		return exeDirOverride
	}
	if p, err := os.Executable(); err == nil {
		return filepath.Dir(p)
	}
	return "."
}

// Options: what to try in one search.
type Options struct {
	Deep   bool  `json:"deep"`
	All    bool  `json:"all"`
	H3     bool  `json:"h3"`
	Secs   int   `json:"secs"`
	Runs   int   `json:"runs"`
	Random int   `json:"random"`
	Ports  bool  `json:"ports"`
	Scan   int   `json:"scan"`
	Tune   bool  `json:"tune"` // also search settings on the best IP; off = IP hunt with the link's own settings
	Full   *Full `json:"full,omitempty"`
}

// apply sets the search lists from the defaults and the options.
func (o *Options) apply() {
	modes = []string{"auto", "packet-up"}
	alpns = []string{"h2", "http/1.1"}
	xmuxes = []string{"", "2-4", "4-6", "8-12"}
	frags = []*Frag{nil, {"", "100-200", "10-20"}, {"", "10-30", "1-5"}, {"", "1-3", "1"}}
	fps = []string{"chrome", "firefox", "safari", "edge", "randomized"}
	cfPorts = nil
	if o.Ports {
		cfPorts = []int{443, 2053, 2083, 2087, 2096, 8443}
	}
	testSecs, runs = max(o.Secs, 2), max(o.Runs, 1)
	if o.All {
		modes = append(modes, "stream-up", "stream-one")
	}
	if o.H3 {
		alpns = append(alpns, "h3")
	}
	if o.Deep {
		xmuxes = append(xmuxes, "1", "6-8", "12-16")
		frags = append(frags, &Frag{"", "50-100", "5-10"}, &Frag{"", "200-400", "20-40"}, &Frag{"1-3", "100-200", "10-20"})
		fps = append(fps, "ios", "android", "360", "qq")
		runs = max(runs, 2)
		if o.Random == 6 {
			o.Random = 12
		}
	}
}

func readLinkFile() string {
	for _, p := range []string{filepath.Join(exeDir(), "link.txt"), "link.txt"} {
		if b, err := os.ReadFile(p); err == nil {
			for _, ln := range strings.Split(string(b), "\n") {
				if ln = strings.TrimSpace(ln); strings.HasPrefix(ln, "vless://") {
					return ln
				}
			}
		}
	}
	return ""
}

func ipsPath() string {
	p := filepath.Join(exeDir(), "ips.txt")
	if _, err := os.Stat(p); err != nil {
		if _, err := os.Stat("ips.txt"); err == nil {
			return "ips.txt"
		}
	}
	return p
}

func main() {
	link := flag.String("link", "", "vless://, trojan:// or vmess:// link (TLS; XHTTP, WebSocket, HTTPUpgrade or gRPC)")
	ipsFile := flag.String("ips", "", "file with clean IPs, one per line (default: ips.txt next to the program)")
	o := Options{}
	flag.IntVar(&o.Random, "random", 6, "extra random combinations to try")
	flag.IntVar(&o.Secs, "time", 8, "seconds of download per test")
	flag.BoolVar(&o.H3, "h3", false, "also try ALPN h3 (QUIC)")
	flag.BoolVar(&o.Deep, "deep", false, "more xmux and fragment values, 2 runs per test, 12 random (slower, steadier)")
	flag.IntVar(&o.Runs, "runs", 1, "download runs per test (results are averaged)")
	flag.BoolVar(&o.Ports, "ports", false, "also try the other Cloudflare HTTPS ports (443, 2053, 2083, 2087, 2096, 8443); needs the server on that port or a Cloudflare Origin Rule")
	flag.IntVar(&o.Scan, "scan", 0, "first scan this many random Cloudflare IPs and add the best 30 (6 with -tune), e.g. 1000")
	flag.BoolVar(&o.Tune, "tune", false, "also search settings (mode, ALPN, port, fingerprint, xmux, fragment) on the best IP; without it only IPs are tested, with the link's own settings")
	flag.BoolVar(&o.All, "all", false, "also try modes stream-up and stream-one (usually fail behind Cloudflare)")
	ui := flag.Bool("ui", runtime.GOOS == "windows", "open the window in the browser (default on Windows)")
	cli := flag.Bool("cli", false, "console only, no window")
	browser := flag.Bool("browser", false, "open the page in the browser instead of its own window")
	serve := flag.Bool("serve", false, "run as the engine of the Android app: serve the page only (no window, no browser)")
	flag.StringVar(&testURL, "url", "", "download URL for the test (default: first that works of Cloudflare, Hetzner, OVH, Tele2)")
	flag.Parse()
	urlFixed = testURL != ""
	log.SetOutput(io.Discard) // Go's HTTP/2 and Xray chatter would break the table

	fmt.Printf("SixSpeed %s - finds the fastest settings for a Cloudflare link\n\n", version)
	if *serve {
		mobileMode = true
		if d := os.Getenv("SIXSPEED_DATA"); d != "" {
			exeDirOverride = d
		}
		useWindow = false
		setMobileDNS()
		serveUI()
		return
	}
	if *ui && !*cli && *link == "" {
		useWindow = !*browser
		serveUI()
		return
	}
	o.apply()
	interactive := *link == ""
	if *link == "" {
		if *link = readLinkFile(); *link != "" {
			fmt.Println("Link read from link.txt")
		}
	}
	in := bufio.NewReader(os.Stdin)
	if *link == "" {
		fmt.Print("Paste your vless:// link (Ctrl+V or right-click) and press Enter,\nor put it in link.txt next to this program:\n> ")
		s, _ := in.ReadString('\n')
		*link = strings.TrimSpace(s)
	}
	l, err := parseLink(*link)
	if err != nil {
		fail(err.Error(), interactive, in)
	}
	path := *ipsFile
	if path == "" {
		path = ipsPath()
	}
	ips := readIPs(path)
	if len(ips) == 0 {
		fmt.Printf("No %s found (or it has no IPs), testing the link's own address.\n", path)
		ips = resolve(l.Host)
		if len(ips) == 0 {
			fail("could not resolve "+l.Host+"; put clean IPs in ips.txt", interactive, in)
		}
	} else {
		fmt.Printf("%d IPs from %s\n", len(ips), path)
	}

	r := &Runner{L: l, done: map[string]Combo{}, out: os.Stdout}
	t0 := time.Now()
	top := r.search(ips, o.Random, o.Scan, o.Tune)
	fmt.Printf("\n%d tests in %s\n", r.count, time.Since(t0).Round(time.Second))
	if len(top) == 0 {
		fail("nothing worked: the IPs may be blocked on this network; try other clean IPs", interactive, in)
	}
	fmt.Println("\n===== Best settings =====")
	for i, c := range top {
		fmt.Printf("%d) %.2f Mbps, ping %d ms, IP %s, %s\n", i+1, c.Speed, c.Ping.Milliseconds(), c.IP, c.desc())
	}
	if p := saveResults(l, r.all()); p != "" {
		fmt.Printf("\nLinks saved to %s (all %d tests in results-all.txt)\n", p, r.count)
	}
	if interactive {
		pause(in)
	}
}

func fail(msg string, interactive bool, in *bufio.Reader) {
	fmt.Println("\nError:", msg)
	if interactive {
		pause(in)
	}
	os.Exit(1)
}

func pause(in *bufio.Reader) {
	if runtime.GOOS == "windows" {
		fmt.Print("\nPress Enter to close...")
		in.ReadString('\n')
	}
}
