package main

// Sending test results to a SixRay panel's clean-IP bank.
// The panel gives a one-line token: sixray-ib://<base64url JSON {u,k,fp,n}>.

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"
)

const bankPrefix = "sixray-ib://"

var bankOps = []string{"mci", "irancell", "tci", "rightel", "shatel", "asiatech", "respina", "mobinnet", "afranet", "parsonline", "hiweb", "other"}

type bankToken struct {
	U  string `json:"u"`
	K  string `json:"k"`
	FP string `json:"fp"`
	N  string `json:"n"`
}

// bankConfig is saved next to the program as bank.json.
type bankConfig struct {
	Token string `json:"token"`
	Op    string `json:"op"`   // operator the user picked ("" = what the panel sees)
	Auto  bool   `json:"auto"` // send after every run
	// LastOp: the operator the panel last saw from an Iranian network, sent
	// when the upload goes through a VPN (the panel then cannot tell)
	LastOp string `json:"lastOp,omitempty"`
}

// bankDir: the bank files live in the user's settings folder
// (%AppData%\SixSpeed on Windows), so a new version unzipped into another
// folder keeps the token, the unsent results and the sent history.
func bankDir() string {
	if exeDirOverride == "" {
		if d, err := os.UserConfigDir(); err == nil {
			d = joinPath(d, "SixSpeed")
			if os.MkdirAll(d, 0o700) == nil {
				return d
			}
		}
	}
	return exeDir()
}

func bankPath() string { return joinPath(bankDir(), "bank.json") }

func loadBank() bankConfig {
	c := bankConfig{Auto: true}
	if b, err := os.ReadFile(bankPath()); err == nil {
		_ = json.Unmarshal(b, &c)
	} else if b, err := os.ReadFile(joinPath(exeDir(), "bank.json")); err == nil {
		// older versions kept it next to the program: move it over
		if json.Unmarshal(b, &c) == nil {
			_ = saveBank(c)
		}
	}
	return c
}

func saveBank(c bankConfig) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(bankPath(), b, 0o600)
}

func parseBankToken(s string) (*bankToken, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, bankPrefix) {
		return nil, errors.New("the token must start with " + bankPrefix)
	}
	raw := strings.TrimRight(s[len(bankPrefix):], "=")
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		if b, err = base64.RawStdEncoding.DecodeString(raw); err != nil {
			return nil, errors.New("token is damaged (copy the whole line again)")
		}
	}
	var t bankToken
	if json.Unmarshal(b, &t) != nil || t.U == "" || t.K == "" {
		return nil, errors.New("token is damaged (copy the whole line again)")
	}
	u, err := url.Parse(t.U)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("token has a bad address")
	}
	t.U = strings.TrimRight(t.U, "/")
	t.FP = strings.ToLower(strings.ReplaceAll(t.FP, ":", ""))
	return &t, nil
}

// client: with fp set, only the panel's own certificate is accepted
// (no CA or hostname check, the panel often has a self-signed cert).
func (t *bankToken) client() *http.Client {
	tr := &http.Transport{Proxy: nil, TLSHandshakeTimeout: 10 * time.Second,
		DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext}
	if t.FP != "" {
		want := t.FP
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("no certificate")
				}
				h := sha256.Sum256(raw[0])
				if hex.EncodeToString(h[:]) != want {
					return errors.New("panel certificate does not match the token (wrong server?)")
				}
				return nil
			}}
	}
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

type bankError struct {
	Code int
	Msg  string
}

func (e *bankError) Error() string { return e.Msg }

func (t *bankToken) do(method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, t.U+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+t.K)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := t.client().Do(req)
	if err != nil {
		return fmt.Errorf("panel not reachable: %s", shortErr(err))
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		msg := map[int]string{
			401: "token not valid (revoked or wrong)",
			403: "the panel refused: it did not see an Iranian network (a VPN or proxy may still be on)",
			404: "upload address not found (old token?)",
			422: "the panel refused: a VPN was on during the test; run the test again with the VPN off",
			429: "upload limit reached (try later or tomorrow)",
		}[resp.StatusCode]
		if e.Error != "" {
			msg = e.Error
		}
		if msg == "" {
			msg = fmt.Sprintf("panel answered %d", resp.StatusCode)
		}
		return &bankError{resp.StatusCode, msg}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

type bankHello struct {
	OK        bool   `json:"ok"`
	Name      string `json:"name"`
	Op        string `json:"op"`
	Iran      bool   `json:"iran"`
	CanRetest bool   `json:"canRetest"`
	Version   string `json:"version"`
}

func (t *bankToken) hello(op string) (*bankHello, error) {
	var h bankHello
	err := t.do("GET", "/hello?op="+url.QueryEscape(op), nil, &h)
	return &h, err
}

type bankItem struct {
	IP      string  `json:"ip"`
	Port    int     `json:"port"`
	Mbps    float64 `json:"mbps"`
	PingMs  float64 `json:"pingMs"`
	Suspect bool    `json:"-"` // from the "maybe clean" list
}

// list: the bank's best IPs, and (panel 0.5.11+) the "maybe clean" ones
// to test again; failed tests of those are sent too so the panel can drop
// them after 4 fails.
func (t *bankToken) list(op string) ([]bankItem, []bankItem, error) {
	var l struct {
		Op       string     `json:"op"`
		IPs      []bankItem `json:"ips"`
		Suspects []bankItem `json:"suspects"`
	}
	err := t.do("GET", "/list?op="+url.QueryEscape(op), nil, &l)
	return l.IPs, l.Suspects, err
}

type bankResult struct {
	IP     string   `json:"ip"`
	Port   int      `json:"port"`
	PingMs float64  `json:"pingMs"`
	Mbps   float64  `json:"mbps"`
	Loss   float64  `json:"loss"`
	OK     bool     `json:"ok"`
	Cfg    *bankCfg `json:"cfg,omitempty"` // settings of its best test (ok only)
}

// bankCfg: the client settings the best test of an IP used, with the
// link's own values filled in, so the panel can hand them out as they are.
type bankCfg struct {
	Mode string    `json:"mode,omitempty"` // xhttp: auto, packet-up, ...; grpc: gun, multi
	ALPN string    `json:"alpn,omitempty"`
	FP   string    `json:"fp,omitempty"`
	Xmux string    `json:"xmux,omitempty"` // xhttp maxConnections, e.g. "16-32"; "" = Xray default
	Frag *bankFrag `json:"frag,omitempty"`
}

type bankFrag struct {
	Packets  string `json:"packets"`
	Length   string `json:"length"`
	Interval string `json:"interval"`
}

func comboCfg(l *Link, c Combo) *bankCfg {
	g := &bankCfg{Mode: c.Mode, ALPN: c.ALPN, FP: c.FP, Xmux: c.Xmux}
	if g.Mode == "" && l.Net != "ws" && l.Net != "httpupgrade" {
		g.Mode = l.Mode
	}
	if g.ALPN == "" {
		g.ALPN = l.ALPN
	}
	if g.FP == "" {
		g.FP = l.FP
	}
	if c.Frag != nil {
		g.Frag = &bankFrag{Packets: c.Frag.packets(), Length: c.Frag.Length, Interval: c.Frag.Interval}
	}
	return g
}

type bankUpload struct {
	V       int          `json:"v"`
	Net     string       `json:"net,omitempty"`  // link type: xhttp, ws, httpupgrade, grpc
	Host    string       `json:"host,omitempty"` // link SNI, tells which inbound the settings are for
	Op      string       `json:"op"`
	VPN     bool         `json:"vpn"`
	Scanned int          `json:"scanned"`
	Passed  int          `json:"passed"`
	Ref     *bankResult  `json:"ref,omitempty"`
	Results []bankResult `json:"results"`
	// since 0.6.4: IPs that answered the TLS handshake but failed the tunnel
	// check twice, or worked but were not download-tested; on the link's port.
	// The panel keeps them as "maybe clean" and asks for them again in /list.
	Port     int      `json:"port,omitempty"`
	Suspects []string `json:"suspects,omitempty"`
}

type bankOutcome struct {
	OK          bool   `json:"ok"`
	Op          string `json:"op"`
	Session     string `json:"session"`
	Count       int    `json:"count"`
	Added       int    `json:"added"`
	Pending     int    `json:"pending"`
	Weak        bool   `json:"weak"`
	Suspicious  bool   `json:"suspicious"`
	NewSuspects int    `json:"suspects"` // panel 0.5.11+: new "maybe clean" IPs it kept
	// filled by SixSpeed (what was sent, by kind)
	Good    int `json:"good"`
	Failed  int `json:"failed"`
	SusSent int `json:"susSent"`
	// panel 0.5.14+: a run marked vpn goes to the maybe-clean list only
	VPN           bool `json:"vpn"`
	VPNAsSuspects int  `json:"vpnAsSuspects"`
}

// upload sends the results in parts of 30 (the panel keeps at most 30 per
// upload), so failed tests at the end of a long list are not cut off.
func (t *bankToken) upload(u *bankUpload) (*bankOutcome, error) {
	const part = 30
	var all bankOutcome
	res := u.Results
	for i := 0; i == 0 || i < len(res); i += part {
		p := *u
		p.Results = res[i:min(i+part, len(res))]
		if i > 0 {
			p.Ref, p.Scanned, p.Passed, p.Suspects = nil, 0, 0, nil
		}
		var o bankOutcome
		if err := t.do("POST", "/upload", &p, &o); err != nil {
			if i > 0 { // the first part went in: drop what was sent from the kept upload
				u.Results = res[i:]
				u.Ref, u.Scanned, u.Passed, u.Suspects = nil, 0, 0, nil
			}
			return &all, err
		}
		if i == 0 {
			all = o
		} else {
			all.Count += o.Count
			all.Added += o.Added
			all.Pending += o.Pending
			all.NewSuspects += o.NewSuspects
			all.VPNAsSuspects += o.VPNAsSuspects
			all.Weak = all.Weak || o.Weak
			all.Suspicious = all.Suspicious || o.Suspicious
		}
	}
	return &all, nil
}

// bankResults: one row per IP and port, its best working test; ok=false
// when no test of it worked. loss is the share of its tests that failed.
func bankResults(l *Link, list []Combo, skipKey string) []bankResult {
	type agg struct {
		r         bankResult
		n, failed int
	}
	m := map[string]*agg{}
	var order []string
	for _, c := range list {
		if c.Err == "stopped" || net.ParseIP(c.IP).To4() == nil {
			continue
		}
		p := c.port(l)
		k := fmt.Sprintf("%s:%d", c.IP, p)
		if k == skipKey {
			continue
		}
		a := m[k]
		if a == nil {
			a = &agg{r: bankResult{IP: c.IP, Port: p}}
			m[k] = a
			order = append(order, k)
		}
		a.n++
		if c.Err != "" {
			a.failed++
			continue
		}
		if !a.r.OK || c.Speed > a.r.Mbps {
			a.r.OK, a.r.Mbps, a.r.PingMs = true, round2(c.Speed), float64(c.Ping.Milliseconds())
			a.r.Cfg = comboCfg(l, c)
		}
	}
	out := make([]bankResult, 0, len(order))
	for _, k := range order {
		a := m[k]
		a.r.Loss = round2(float64(a.failed) / float64(a.n))
		out = append(out, a.r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].OK != out[j].OK {
			return out[i].OK
		}
		return out[i].Mbps > out[j].Mbps
	})
	if len(out) > 30 {
		out = out[:30]
	}
	return out
}

func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }

// vpnOn: a VPN-like interface is up, or (Windows) a system proxy is set.
func vpnOn() (bool, string) {
	ifs, err := net.Interfaces()
	if err == nil {
		for _, i := range ifs {
			if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
				continue
			}
			n := strings.ToLower(i.Name)
			vpn := false
			for _, p := range []string{"tun", "tap", "wg", "ppp", "ipsec", "wintun", "wireguard", "openvpn", "nordlynx", "proton", "outline", "v2ray", "clash", "sing", "hiddify", "warp", "zerotier"} {
				if strings.HasPrefix(n, p) || (len(p) > 3 && strings.Contains(n, p)) {
					vpn = true
				}
			}
			if !vpn {
				continue
			}
			// macOS keeps empty utun interfaces; count only ones with an IPv4
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLinkLocalUnicast() {
					return true, i.Name
				}
			}
		}
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command("reg", "query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`, "/v", "ProxyEnable").Output()
		if err == nil && strings.Contains(string(out), "0x1") {
			return true, "system proxy"
		}
	}
	for _, e := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if os.Getenv(e) != "" {
			return true, e
		}
	}
	return false, ""
}

func validBankOp(s string) bool {
	for _, o := range bankOps {
		if o == s {
			return true
		}
	}
	return false
}
