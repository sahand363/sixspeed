package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// bankState is what the page shows about the SixRay bank.
type bankState struct {
	Set       bool         `json:"set"`
	Name      string       `json:"name,omitempty"`
	Host      string       `json:"host,omitempty"`
	Auto      bool         `json:"auto"`
	Op        string       `json:"op"`      // operator the user picked
	SeenOp    string       `json:"seenOp"`  // operator the panel saw ("" = not Iranian)
	Checked   bool         `json:"checked"` // hello answered
	AskOp     bool         `json:"askOp"`   // the panel could not tell: pick one
	CanRetest bool         `json:"canRetest"`
	VPN       string       `json:"vpn,omitempty"`
	Msg       string       `json:"msg,omitempty"`
	Err       string       `json:"err,omitempty"`
	Sent      *bankOutcome `json:"sent,omitempty"`
	CanSend   bool         `json:"canSend"` // there are results of a finished run not sent yet
	Busy      bool         `json:"busy"`
}

type bankUI struct {
	mu     sync.Mutex
	cfg    bankConfig
	st     bankState
	ref    *bankResult // the bank's best IP tested in the last run
	refKey string
}

var bank = &bankUI{}

func (b *bankUI) init() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cfg = loadBank()
	b.refresh()
}

// refresh: fills the fixed part of the state from the config (mu held).
func (b *bankUI) refresh() {
	b.st.Auto, b.st.Op, b.st.Set, b.st.Name, b.st.Host = b.cfg.Auto, b.cfg.Op, false, "", ""
	if t, err := parseBankToken(b.cfg.Token); err == nil {
		b.st.Set, b.st.Name = true, t.N
		if i := strings.Index(t.U, "://"); i > 0 {
			h := t.U[i+3:]
			if j := strings.Index(h, "/"); j > 0 {
				h = h[:j]
			}
			b.st.Host = h
		}
	}
}

func (b *bankUI) token() *bankToken {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, _ := parseBankToken(b.cfg.Token)
	return t
}

func (b *bankUI) state() bankState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.st
}

func (b *bankUI) set(fn func(s *bankState)) {
	b.mu.Lock()
	fn(&b.st)
	b.mu.Unlock()
}

// check: VPN on the device and hello to the panel. ok=false: do not send.
func (b *bankUI) check() (ok bool, h *bankHello) {
	t := b.token()
	if t == nil {
		return false, nil
	}
	if on, what := vpnOn(); on {
		b.set(func(s *bankState) {
			s.VPN, s.Err = what, "VPN or proxy is on ("+what+"): turn it off, results will not be sent"
		})
		return false, nil
	}
	b.mu.Lock()
	op := b.cfg.Op
	b.mu.Unlock()
	h, err := t.hello(op)
	if err != nil {
		b.set(func(s *bankState) { s.Checked, s.Err = false, err.Error() })
		return false, nil
	}
	b.set(func(s *bankState) {
		s.VPN, s.Err, s.Checked, s.SeenOp, s.CanRetest, s.Name = "", "", true, h.Op, h.CanRetest, h.Name
		s.AskOp = h.Op == "other" && op == ""
		switch {
		case h.Op == "":
			s.Err = "the panel does not see an Iranian network (VPN or proxy on?): results will not be sent"
		case s.AskOp:
			s.Msg = "the panel could not tell your operator: pick it below"
		default:
			s.Msg = ""
		}
	})
	return h.Op != "", h
}

// before a run: check, and when allowed fetch the bank's best IP to test
// as the reference. Returns the reference IP item (nil when none).
func (b *bankUI) beforeRun(r *Runner) *bankItem {
	b.mu.Lock()
	b.ref, b.refKey, b.st.Sent, b.st.CanSend, b.st.Msg, b.st.Err = nil, "", nil, false, "", ""
	auto := b.cfg.Auto
	b.mu.Unlock()
	t := b.token()
	if t == nil || !auto {
		return nil
	}
	ok, h := b.check()
	if !ok {
		r.note("[bank] " + b.state().Err)
		return nil
	}
	r.note(fmt.Sprintf("[bank] %s: operator %s", h.Name, h.Op))
	if !h.CanRetest {
		return nil
	}
	items, err := t.list(b.opFor(h.Op))
	if err != nil || len(items) == 0 {
		return nil
	}
	return &items[0]
}

func (b *bankUI) opFor(seen string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cfg.Op != "" {
		return b.cfg.Op
	}
	return seen
}

// testRef tests the bank's best IP with the link's own settings.
func (b *bankUI) testRef(r *Runner, it *bankItem) {
	if it == nil || r.stopped() {
		return
	}
	r.stage("[bank] Reference: the bank's best IP " + it.IP)
	r.plan(1)
	c := Combo{IP: it.IP, Mode: r.L.baseMode(), ALPN: r.L.ALPN}
	if it.Port > 0 && it.Port != r.L.Port {
		c.Port = it.Port
	}
	c = r.test(c)
	res := bankResult{IP: it.IP, Port: c.port(r.L), OK: c.Err == ""}
	if res.OK {
		res.Mbps, res.PingMs = round2(c.Speed), float64(c.Ping.Milliseconds())
	} else {
		res.Loss = 1
	}
	b.mu.Lock()
	b.ref, b.refKey = &res, fmt.Sprintf("%s:%d", res.IP, res.Port)
	b.mu.Unlock()
}

// afterRun: send automatically when that is on, else offer the button.
func (b *bankUI) afterRun(r *Runner) {
	if b.token() == nil {
		return
	}
	b.mu.Lock()
	auto := b.cfg.Auto
	b.mu.Unlock()
	if auto {
		b.send(r)
	} else {
		b.set(func(s *bankState) { s.CanSend = true })
	}
}

// send builds the upload from the run and posts it.
func (b *bankUI) send(r *Runner) {
	if r == nil {
		return
	}
	t := b.token()
	if t == nil {
		return
	}
	b.mu.Lock()
	if b.st.Busy {
		b.mu.Unlock()
		return
	}
	b.st.Busy = true
	ref, refKey := b.ref, b.refKey
	b.mu.Unlock()
	defer b.set(func(s *bankState) { s.Busy = false })

	res := bankResults(r.L, r.all(), refKey)
	okN := 0
	for _, x := range res {
		if x.OK {
			okN++
		}
	}
	if len(res) == 0 {
		b.set(func(s *bankState) { s.Err, s.CanSend = "nothing to send", false })
		return
	}
	if okN == 0 || r.Lost {
		b.set(func(s *bankState) {
			s.Err, s.CanSend = "the tunnel or the line dropped during the run: results not sent", false
		})
		return
	}
	ok, h := b.check()
	if !ok {
		return
	}
	u := &bankUpload{V: 1, Net: r.L.Net, Host: r.L.SNI, Op: b.opFor(h.Op), Scanned: r.Scanned, Passed: r.Passed, Ref: ref, Results: res}
	o, err := t.upload(u)
	b.set(func(s *bankState) {
		s.CanSend = err != nil
		if err != nil {
			s.Err = err.Error()
			return
		}
		s.Err, s.Sent = "", o
		s.Msg = fmt.Sprintf("sent %d IPs, %d new", o.Count, o.Added)
	})
}

func (s *uiServer) bankRoutes(mux *http.ServeMux) {
	bank.init()
	mux.HandleFunc("/api/bank", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			var req struct {
				Token *string `json:"token"`
				Op    *string `json:"op"`
				Auto  *bool   `json:"auto"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			bank.mu.Lock()
			c := bank.cfg
			if req.Token != nil {
				tok := strings.TrimSpace(*req.Token)
				if tok != "" {
					if _, err := parseBankToken(tok); err != nil {
						bank.mu.Unlock()
						http.Error(w, err.Error(), 400)
						return
					}
					if c.Token == "" {
						c.Auto = true
					}
				}
				c.Token = tok
				bank.st = bankState{}
			}
			if req.Op != nil && (*req.Op == "" || validBankOp(*req.Op)) {
				c.Op = *req.Op
				bank.st.AskOp = false
			}
			if req.Auto != nil {
				c.Auto = *req.Auto
			}
			bank.cfg = c
			err := saveBank(c)
			bank.refresh()
			bank.mu.Unlock()
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			if req.Token != nil && c.Token != "" {
				bank.check()
			}
		}
		writeJSON(w, bank.state())
	})
	mux.HandleFunc("/api/bank/check", func(w http.ResponseWriter, r *http.Request) {
		bank.check()
		writeJSON(w, bank.state())
	})
	mux.HandleFunc("/api/bank/send", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		rr, running := s.r, s.st.Running
		s.mu.Unlock()
		if rr == nil || running {
			http.Error(w, "no finished run to send", 400)
			return
		}
		bank.send(rr)
		writeJSON(w, bank.state())
	})
}

// retestBank tests the bank's IPs with the link's own settings.
func (r *Runner) retestBank(items []bankItem) []Combo {
	r.stage(fmt.Sprintf("[bank] Testing the bank's %d best IPs again", len(items)))
	r.plan(len(items))
	var res []Combo
	for _, it := range items {
		if r.stopped() {
			break
		}
		c := Combo{IP: it.IP, Mode: r.L.baseMode(), ALPN: r.L.ALPN}
		if it.Port > 0 && it.Port != r.L.Port {
			c.Port = it.Port
		}
		res = append(res, r.test(c))
	}
	return best(res, 5)
}
