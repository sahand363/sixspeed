package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html web/mobile.html
var webFS embed.FS

type uiResult struct {
	Rank  int     `json:"rank"`
	Speed float64 `json:"speed"`
	Ping  int64   `json:"ping"`
	IP    string  `json:"ip"`
	Desc  string  `json:"desc"`
	Link  string  `json:"link"`
	Frag  string  `json:"frag,omitempty"`
}

type uiState struct {
	Version string     `json:"version"`
	Running bool       `json:"running"`
	Events  []Event    `json:"events"`
	Best    []uiResult `json:"best"`
	All     []uiResult `json:"all"`
	Failed  int        `json:"failed"`
	Error   string     `json:"error,omitempty"`
	Saved   string     `json:"saved,omitempty"`
	Lost    bool       `json:"lost,omitempty"`
	Started int64      `json:"started,omitempty"`
	Ended   int64      `json:"ended,omitempty"`
	Percent int        `json:"percent"`
	Done    int64      `json:"done"`
	Planned int64      `json:"planned"`
	Paused  bool       `json:"paused,omitempty"`
	Bank    bankState  `json:"bank"`
	Prog    *Prog      `json:"prog,omitempty"`
}

type uiServer struct {
	seen time.Time // last request from the page
	mu   sync.Mutex
	st   uiState
	r    *Runner
}

func (s *uiServer) snapshot(from int) uiState {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	st.Bank = bank.state()
	if s.r != nil {
		st.Done, st.Planned, st.Paused = s.r.Done.Load(), s.r.Planned.Load(), s.r.paused.Load()
		st.Percent = s.r.Percent()
		pg := s.r.prog()
		st.Prog = &pg
		if !st.Running && st.Ended > 0 && !s.r.stopped() {
			st.Percent = 100
		}
	}
	if from > 0 && from <= len(st.Events) {
		st.Events = append([]Event{}, st.Events[from:]...)
	} else if from > len(st.Events) {
		st.Events = nil
	} else {
		st.Events = append([]Event{}, st.Events...)
	}
	return st
}

func (s *uiServer) liveBest(l *Link) {
	list := s.r.all()
	top := best(list, len(list))
	s.st.Failed = len(list) - len(top)
	out := make([]uiResult, 0, len(top))
	for i, c := range top {
		u := uiResult{Rank: i + 1, Speed: c.Speed, Ping: c.Ping.Milliseconds(), IP: c.IP, Desc: c.desc(), Link: c.link(l, linkName(i, c))}
		if c.Frag != nil {
			u.Frag = c.Frag.packets() + " " + c.Frag.Length + " / " + c.Frag.Interval + " ms"
		}
		out = append(out, u)
	}
	s.st.All = out
	s.st.Best = out[:min(5, len(out))]
}

type startReq struct {
	Link   string `json:"link"`
	IPs    string `json:"ips"`
	Retest bool   `json:"retest"` // test the bank's best IPs again
	Options
}

func (s *uiServer) start(req startReq) error {
	l, err := parseLink(req.Link)
	if err != nil {
		return err
	}
	if req.Full != nil {
		req.Full.IP = strings.Trim(strings.TrimSpace(req.Full.IP), "[]")
		if net.ParseIP(req.Full.IP) == nil {
			return fmt.Errorf("enter one IP for the full test")
		}
	}
	var bankList []bankItem
	if req.Retest {
		t := bank.token()
		if t == nil {
			return fmt.Errorf("set the SixRay bank token first")
		}
		ok, h := bank.check()
		if !ok {
			return fmt.Errorf("%s", bank.state().Err)
		}
		if !h.CanRetest {
			return fmt.Errorf("this token may not read the bank")
		}
		var sus []bankItem
		bankList, sus, err = t.list(bank.opFor(h.Op))
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, it := range bankList {
			seen[it.IP] = true
		}
		for _, it := range sus {
			if !seen[it.IP] {
				it.Suspect = true
				bankList = append(bankList, it)
			}
		}
		if len(bankList) == 0 {
			return fmt.Errorf("the bank has no IPs for your operator yet")
		}
		req.Full, req.IPs = nil, ""
		for _, it := range bankList {
			req.IPs += it.IP + "\n"
		}
	}
	tmp, _ := os.CreateTemp("", "sixspeed-ips")
	tmp.WriteString(req.IPs)
	tmp.Close()
	ips := readIPs(tmp.Name())
	os.Remove(tmp.Name())
	if len(ips) == 0 {
		ips = resolve(l.Host)
		if len(ips) == 0 {
			return fmt.Errorf("no IPs given and %s could not be resolved", l.Host)
		}
	}
	// remember the link and IPs for next time
	_ = os.WriteFile(joinPath(exeDir(), "link.txt"), []byte(strings.TrimSpace(req.Link)+"\n"), 0o644)
	if strings.TrimSpace(req.IPs) != "" && !req.Retest {
		_ = os.WriteFile(ipsPath(), []byte(req.IPs), 0o644)
	}

	s.mu.Lock()
	if s.st.Running {
		s.mu.Unlock()
		return fmt.Errorf("a search is already running")
	}
	o := req.Options
	o.apply()
	r := &Runner{L: l, done: map[string]Combo{}, out: os.Stdout}
	s.r = r
	s.st = uiState{Version: version, Running: true, Started: time.Now().Unix(),
		Events: []Event{{Msg: fmt.Sprintf("%d IPs", len(ips))}}}
	r.ev = func(e Event) {
		s.mu.Lock()
		s.st.Events = append(s.st.Events, e)
		if e.N > 0 {
			s.liveBest(l)
		}
		s.mu.Unlock()
	}
	s.mu.Unlock()

	bank.set(func(b *bankState) { b.Msg, b.Sent = "", nil })
	go func() {
		var top []Combo
		if on, what := vpnOn(); on && bank.panelSeesIran() {
			// the device check can be wrong (an adapter left by a VPN app, an old
			// proxy setting): the panel sees an Iranian network, so it is off.
			r.note("[bank] the device looked like it had a VPN (" + what + "), but the panel sees an Iranian network: treated as off")
		} else if on {
			r.VPNAtStart = what
			r.note("VPN or proxy is on (" + what + "): if it is really on, the speeds go through it. These results are not sent by themselves; Send to bank still sends them (marked VPN) and the panel decides.")
		}
		if bankList != nil {
			bank.mu.Lock()
			bank.ref, bank.refKey, bank.st.Sent, bank.st.CanSend = nil, "", nil, false
			bank.mu.Unlock()
			top = r.retestBank(bankList)
		} else if ref := bank.beforeRun(r); ref != nil {
			bank.testRef(r, ref)
		}
		switch {
		case bankList != nil:
		case o.Full != nil:
			top = r.full(o.Full, max(o.Secs, 2))
		default:
			top = r.search(ips, o.Random, o.Scan, o.Tune)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.liveBest(l)
		s.st.Running, s.st.Ended, s.st.Lost = false, time.Now().Unix(), r.Lost
		if len(top) == 0 {
			s.st.Error = "nothing worked: the IPs may be blocked on this network; try other clean IPs"
			return
		}
		s.st.Saved = saveResults(l, r.all())
		go bank.afterRun(r)
	}()
	return nil
}

func joinPath(dir, name string) string {
	return strings.TrimRight(dir, `\/`) + string(os.PathSeparator) + name
}

func serveUI() {
	s := &uiServer{st: uiState{Version: version}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		page := "web/index.html"
		switch {
		case r.URL.Path == "/m" || r.URL.Path == "/m/":
			page = "web/mobile.html"
		case r.URL.Path != "/":
			http.NotFound(w, r)
			return
		case mobileMode && r.URL.Query().Get("desktop") == "":
			page = "web/mobile.html"
		}
		b, _ := webFS.ReadFile(page)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(b)
	})
	s.bankRoutes(mux)
	rangesHandlers(mux, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.st.Running })
	mux.HandleFunc("/api/ping", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.seen = time.Now()
		s.mu.Unlock()
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("/api/init", func(w http.ResponseWriter, r *http.Request) {
		ips, _ := os.ReadFile(ipsPath())
		txt := string(ips)
		if strings.HasPrefix(strings.TrimSpace(txt), "#") && len(readIPs(ipsPath())) == 0 {
			txt = ""
		}
		writeJSON(w, map[string]any{"version": version, "link": readLinkFile(), "ips": txt, "dir": exeDir()})
	})
	mux.HandleFunc("/api/start", func(w http.ResponseWriter, r *http.Request) {
		var req startReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := s.start(req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("/api/stop", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		if s.r != nil {
			s.r.stop.Store(true)
		}
		s.mu.Unlock()
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("/api/pause", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		p := false
		if s.r != nil {
			p = !s.r.paused.Load()
			s.r.paused.Store(p)
		}
		s.mu.Unlock()
		writeJSON(w, map[string]bool{"paused": p})
	})
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		from := 0
		fmt.Sscan(r.URL.Query().Get("from"), &from)
		writeJSON(w, s.snapshot(from))
	})
	mux.HandleFunc("/api/save", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		rr := s.r
		s.mu.Unlock()
		p := ""
		if rr != nil {
			p = saveResults(rr.L, rr.all())
		}
		s.mu.Lock()
		s.st.Saved = p
		s.mu.Unlock()
		writeJSON(w, map[string]string{"path": p})
	})
	mux.HandleFunc("/api/open", func(w http.ResponseWriter, r *http.Request) {
		if p := s.snapshot(0).Saved; p != "" {
			if r.URL.Query().Get("all") == "1" {
				p = strings.TrimSuffix(p, "results.txt") + "results-all.txt"
			}
			openPath(p)
		}
		writeJSON(w, map[string]bool{"ok": true})
	})

	ln, err := net.Listen("tcp", "127.0.0.1:47811")
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Println("cannot open a local port:", err)
			return
		}
	}
	u := "http://" + ln.Addr().String() + "/"
	if mobileMode {
		fmt.Println("SixSpeed engine on", u)
		_ = http.Serve(ln, mux)
		return
	}
	go func() { _ = http.Serve(ln, mux) }()
	if useWindow && openWindow(u) {
		// the window was closed
		s.mu.Lock()
		if s.r != nil {
			s.r.stop.Store(true)
		}
		s.mu.Unlock()
		return
	}
	fmt.Printf("The window is open in your browser: %s\n(if it did not open, copy this address into the browser)\n\nKeep this window open while you use SixSpeed; close it to quit.\n", u)
	openPath(u)
	// without a console (the window build) the program ends a minute after
	// the page is closed, unless a search is still running
	for {
		time.Sleep(10 * time.Second)
		s.mu.Lock()
		idle := !s.seen.IsZero() && time.Since(s.seen) > 60*time.Second && !s.st.Running
		s.mu.Unlock()
		if idle && !hasConsole() {
			return
		}
	}
}

var useWindow = true

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func openPath(p string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", p).Start()
	case "darwin":
		_ = exec.Command("open", p).Start()
	default:
		if exec.Command("xdg-open", p).Start() != nil {
			_ = exec.Command("termux-open-url", p).Start()
		}
	}
}
