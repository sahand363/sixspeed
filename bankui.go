package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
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
	HasRun    bool         `json:"hasRun"`  // a run finished: the Send button can always be pressed
	Queued    int          `json:"queued"`  // IPs kept for sending (VPN was on when the run ended)
	Busy      bool         `json:"busy"`
}

type bankUI struct {
	mu     sync.Mutex
	cfg    bankConfig
	st     bankState
	ref    *bankResult // the bank's best IP tested in the last run
	refKey string
	pend   *bankUpload // a finished run the panel did not take yet (VPN on, panel not reachable)
	last   *bankUpload // the last finished run, not tried yet (no token, auto off, VPN at start)
	retry  bool        // the retry loop is running
}

func pendingPath() string { return joinPath(bankDir(), "pending-upload.json") }
func lastRunPath() string { return joinPath(bankDir(), "last-run.json") }

func (b *bankUI) setLast(u *bankUpload) {
	if u == nil {
		_ = os.Remove(lastRunPath())
	} else if bb, err := json.Marshal(u); err == nil {
		_ = os.WriteFile(lastRunPath(), bb, 0o644)
	}
	b.mu.Lock()
	b.last = u
	b.st.HasRun = u != nil
	b.mu.Unlock()
}

// sent-history.json: fingerprints of uploads the panel took, so the same
// results are never sent twice (by hand after auto, or twice by hand).
var sentMu sync.Mutex

func sentPath() string { return joinPath(bankDir(), "sent-history.json") }

func uploadKey(u *bankUpload) string {
	c := *u
	c.Op, c.VPN = "", false
	bb, _ := json.Marshal(c)
	h := sha256.Sum256(bb)
	return hex.EncodeToString(h[:12])
}

func loadSent() []string {
	var l []string
	if bb, err := os.ReadFile(sentPath()); err == nil {
		_ = json.Unmarshal(bb, &l)
	}
	return l
}

func wasSent(u *bankUpload) bool {
	sentMu.Lock()
	defer sentMu.Unlock()
	k := uploadKey(u)
	for _, x := range loadSent() {
		if x == k {
			return true
		}
	}
	return false
}

func markSent(u *bankUpload) {
	sentMu.Lock()
	defer sentMu.Unlock()
	l := append(loadSent(), uploadKey(u))
	if len(l) > 200 {
		l = l[len(l)-200:]
	}
	if bb, err := json.Marshal(l); err == nil {
		_ = os.WriteFile(sentPath(), bb, 0o644)
	}
}

const alreadySent = "these results were already sent to the bank: nothing new to save"

// keep: holds an upload the panel did not take, on disk too, and tries
// again every 30 seconds (for 12 hours) until it goes through.
func (b *bankUI) keep(u *bankUpload, why string) {
	if bb, err := json.Marshal(u); err == nil {
		_ = os.WriteFile(pendingPath(), bb, 0o644)
	}
	b.mu.Lock()
	b.pend = u
	b.st.CanSend, b.st.Queued = true, len(u.Results)
	b.st.Err = "sending failed: " + why + " - results kept: tried again every 30 seconds, or press Send to bank"
	start := !b.retry
	b.retry = true
	b.mu.Unlock()
	if start {
		go func() {
			defer func() { b.mu.Lock(); b.retry = false; b.mu.Unlock() }()
			for end := time.Now().Add(12 * time.Hour); time.Now().Before(end); {
				time.Sleep(30 * time.Second)
				b.mu.Lock()
				p, busy := b.pend, b.st.Busy
				b.mu.Unlock()
				if p == nil {
					return
				}
				if busy {
					continue
				}
				b.sendPending(true)
			}
		}()
	}
}

func (b *bankUI) clearPending() {
	_ = os.Remove(pendingPath())
	b.mu.Lock()
	b.pend = nil
	b.st.Queued = 0
	b.mu.Unlock()
}

// sendPending posts the kept upload. quiet: from the retry loop, keep the
// last error short and do not start another loop.
func (b *bankUI) sendPending(quiet bool) bool {
	t := b.token()
	b.mu.Lock()
	u := b.pend
	if t == nil || u == nil || b.st.Busy {
		b.mu.Unlock()
		return false
	}
	b.st.Busy = true
	b.mu.Unlock()
	defer b.set(func(s *bankState) { s.Busy = false })
	ok, h := b.check()
	if !ok {
		b.set(func(s *bankState) {
			s.CanSend = true
			if !strings.Contains(s.Err, "results kept") {
				s.Err = "sending failed: " + s.Err + " - results kept, will try again"
			}
		})
		return false
	}
	if wasSent(u) {
		b.clearPending()
		b.set(func(s *bankState) { s.CanSend, s.Err, s.Msg = false, "", alreadySent })
		return true
	}
	key := *u
	good, failed, nsus := 0, 0, len(u.Suspects)
	for _, x := range u.Results {
		if x.OK {
			good++
		} else {
			failed++
		}
	}
	if u.Op == "" {
		u.Op = b.opFor(h.Op)
	}
	o, err := t.upload(u)
	if err != nil {
		b.set(func(s *bankState) {
			s.CanSend, s.Err = true, "sending failed: "+err.Error()+" - results kept, will try again"
		})
		return false
	}
	o.Good, o.Failed, o.SusSent = good, failed, nsus
	markSent(&key)
	b.clearPending()
	b.set(func(s *bankState) {
		s.CanSend, s.Err, s.Sent = false, "", o
		s.Msg = fmt.Sprintf("sent: %d good (%d new in the bank), %d failed, %d maybe-clean (%d new kept for retest)", good, o.Added, failed, nsus, o.NewSuspects)
	})
	return true
}

var bank = &bankUI{}

func (b *bankUI) init() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cfg = loadBank()
	b.refresh()
	if bb, err := os.ReadFile(pendingPath()); err == nil {
		var u bankUpload
		if json.Unmarshal(bb, &u) == nil && len(u.Results) > 0 {
			go b.keep(&u, "results of an earlier run were not sent yet")
		}
	}
	if bb, err := os.ReadFile(lastRunPath()); err == nil {
		var u bankUpload
		if json.Unmarshal(bb, &u) == nil && len(u.Results) > 0 && !wasSent(&u) {
			b.last, b.st.HasRun = &u, true
		}
	}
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

// check: hello to the panel. A VPN seen on the device is only a warning:
// sending is always tried, and the panel itself decides (it sees where the
// request really comes from). ok=false only when the panel did not answer.
func (b *bankUI) check() (ok bool, h *bankHello) {
	t := b.token()
	if t == nil {
		return false, nil
	}
	_, what := vpnOn()
	b.mu.Lock()
	op := b.cfg.Op
	b.mu.Unlock()
	h, err := t.hello(op)
	if err != nil {
		b.set(func(s *bankState) { s.Checked, s.Err = false, err.Error() })
		return false, nil
	}
	if h.Op != "" && h.Op != "other" {
		b.mu.Lock()
		if b.cfg.LastOp != h.Op {
			b.cfg.LastOp = h.Op
			_ = saveBank(b.cfg)
		}
		b.mu.Unlock()
	}
	b.set(func(s *bankState) {
		s.VPN, s.Err, s.Checked, s.SeenOp, s.CanRetest, s.Name = what, "", true, h.Op, h.CanRetest, h.Name
		s.AskOp = h.Op == "other" && op == ""
		switch {
		case h.Op == "":
			s.Msg = "the panel does not see an Iranian network (VPN or proxy on?): sending still works, with the operator seen last or picked below"
		case s.AskOp:
			s.Msg = "the panel could not tell your operator: pick it below"
		default:
			s.Msg = ""
		}
	})
	return true, h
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
	items, _, err := t.list(b.opFor(h.Op))
	if err != nil || len(items) == 0 {
		return nil
	}
	return &items[0]
}

// panelSeesIran: hello to the panel answers with an Iranian operator.
func (b *bankUI) panelSeesIran() bool {
	if b.token() == nil {
		return false
	}
	ok, h := b.check()
	return ok && h != nil && h.Op != ""
}

func (b *bankUI) opFor(seen string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.cfg.Op != "":
		return b.cfg.Op
	case seen != "":
		return seen
	}
	return b.cfg.LastOp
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

// afterRun: keeps the run's results (so they can be sent later, also after
// a token is added or the program restarts), then sends them when auto is on.
func (b *bankUI) afterRun(r *Runner) {
	u, why := b.buildUpload(r)
	if u == nil {
		b.setLast(nil)
		b.set(func(s *bankState) { s.Err, s.CanSend = why, false })
		return
	}
	b.mu.Lock()
	old := b.last
	b.mu.Unlock()
	if old != nil && !wasSent(old) {
		mergeUpload(u, old)
	}
	b.setLast(u)
	if b.token() == nil {
		b.set(func(s *bankState) { s.Msg = "results kept: add the token, then press Send to bank" })
		return
	}
	b.mu.Lock()
	auto := b.cfg.Auto
	b.mu.Unlock()
	switch {
	case !auto:
		b.set(func(s *bankState) { s.CanSend = true })
	case u.VPN:
		b.set(func(s *bankState) {
			s.Err, s.CanSend = "a VPN or proxy looked on when the test started: not sent by itself. Press Send to bank to send anyway", true
		})
	default:
		b.post(u)
	}
}

// mergeUpload adds the results of an earlier run not sent yet (same link
// type and host), so nothing found before is lost when a new run ends.
func mergeUpload(u, old *bankUpload) {
	if old.Net != u.Net || old.Host != u.Host {
		return
	}
	seen := map[string]bool{}
	for _, x := range u.Results {
		seen[fmt.Sprintf("%s:%d", x.IP, x.Port)] = true
	}
	for _, x := range old.Results {
		if k := fmt.Sprintf("%s:%d", x.IP, x.Port); !seen[k] {
			seen[k] = true
			u.Results = append(u.Results, x)
		}
	}
	ss := map[string]bool{}
	for _, x := range u.Suspects {
		ss[x] = true
	}
	for _, x := range old.Suspects {
		if !ss[x] && len(u.Suspects) < 300 {
			ss[x] = true
			u.Suspects = append(u.Suspects, x)
		}
	}
	u.Scanned += old.Scanned
	u.Passed += old.Passed
}

// buildUpload makes the upload from a finished run (nil + why: nothing to send).
func (b *bankUI) buildUpload(r *Runner) (*bankUpload, string) {
	if r == nil {
		return nil, "no finished run"
	}
	b.mu.Lock()
	ref, refKey := b.ref, b.refKey
	b.mu.Unlock()
	res := bankResults(r.L, r.all(), refKey)
	okN := 0
	for _, x := range res {
		if x.OK {
			okN++
		}
	}
	if len(res) == 0 && len(r.Suspects) == 0 {
		return nil, "nothing to send"
	}
	if r.Lost || (okN == 0 && len(r.Suspects) == 0) {
		return nil, "the tunnel or the line dropped during the run: results not sent"
	}
	sus := r.Suspects
	if len(sus) > 300 {
		sus = sus[:300]
	}
	return &bankUpload{Op: b.opFor(b.state().SeenOp), V: 1, Net: r.L.Net, Host: r.L.SNI, Scanned: r.Scanned, Passed: r.Passed, Ref: ref, Results: res, Port: r.L.Port, Suspects: sus, VPN: r.VPNAtStart != ""}, ""
}

// post sends one upload; on failure it is kept and tried again.
func (b *bankUI) post(u *bankUpload) {
	t := b.token()
	if t == nil || u == nil {
		return
	}
	b.mu.Lock()
	if b.st.Busy {
		b.mu.Unlock()
		return
	}
	b.st.Busy = true
	b.mu.Unlock()
	defer b.set(func(s *bankState) { s.Busy = false })
	if wasSent(u) {
		b.setLast(nil)
		b.set(func(s *bankState) { s.CanSend, s.Err, s.Msg, s.Sent = false, "", alreadySent, nil })
		return
	}
	key := *u
	good, failed := 0, 0
	for _, x := range u.Results {
		if x.OK {
			good++
		} else {
			failed++
		}
	}
	nsus := len(u.Suspects)
	ok, h := b.check()
	if !ok {
		why := b.state().Err
		if why == "" {
			why = "the panel did not answer"
		}
		b.setLast(nil)
		b.keep(u, why)
		return
	}
	if u.VPN && h.Op != "" {
		if on, _ := vpnOn(); on {
			// the device still "looks" like VPN while the panel sees Iran:
			// the device check is wrong here, so the mark from the start was too
			u.VPN = false
		}
	}
	if u.Op == "" {
		u.Op = b.opFor(h.Op)
	}
	o, err := t.upload(u)
	if err != nil {
		b.setLast(nil)
		b.keep(u, err.Error())
		return
	}
	o.Good, o.Failed, o.SusSent = good, failed, nsus
	markSent(&key)
	b.setLast(nil)
	b.clearPending()
	b.set(func(s *bankState) {
		s.CanSend, s.HasRun = false, false
		s.Err, s.Sent = "", o
		s.Msg = fmt.Sprintf("sent: %d good (%d new in the bank), %d failed, %d maybe-clean (%d new kept for retest)", good, o.Added, failed, nsus, o.NewSuspects)
		if o.VPN {
			s.Msg = fmt.Sprintf("sent with the VPN mark: %d IPs kept as maybe-clean, speeds not ranked", o.VPNAsSuspects)
		}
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
				keepRun, q := bank.st.HasRun, bank.st.Queued
				bank.st = bankState{HasRun: keepRun, Queued: q, CanSend: keepRun || q > 0}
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
		bank.mu.Lock()
		hasPend := bank.pend != nil
		bank.mu.Unlock()
		if hasPend && !running {
			ok := bank.sendPending(false)
			bank.mu.Lock()
			last := bank.last
			bank.mu.Unlock()
			if ok && last != nil {
				bank.post(last)
			}
			writeJSON(w, bank.state())
			return
		}
		if running {
			http.Error(w, "wait for the test to finish", 400)
			return
		}
		bank.mu.Lock()
		last := bank.last
		bank.mu.Unlock()
		if last == nil && rr != nil {
			u, why := bank.buildUpload(rr)
			if u == nil {
				http.Error(w, why, 400)
				return
			}
			last = u
		}
		if last == nil {
			http.Error(w, "no finished run to send", 400)
			return
		}
		bank.post(last)
		writeJSON(w, bank.state())
	})
}

// retestBank tests the bank's IPs with the link's own settings.
func (r *Runner) retestBank(items []bankItem) []Combo {
	ns := 0
	for _, it := range items {
		if it.Suspect {
			ns++
		}
	}
	if ns > 0 {
		r.stage(fmt.Sprintf("[bank] Testing the bank's %d best IPs and %d maybe-clean IPs again", len(items)-ns, ns))
	} else {
		r.stage(fmt.Sprintf("[bank] Testing the bank's %d best IPs again", len(items)))
	}
	r.enter("bank")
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
