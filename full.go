package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Full: every combination of the chosen values on one IP.
type Full struct {
	IP     string   `json:"ip"`
	Modes  []string `json:"modes"`
	ALPNs  []string `json:"alpns"` // "" = the link's own
	Xmux   []string `json:"xmux"`  // "" = Xray default
	FPs    []string `json:"fps"`   // "" = the link's own
	Frags  []*Frag  `json:"frags"` // nil = no fragment
	Ports  []int    `json:"ports"` // 0 = the link's own
	Quick  int      `json:"quick"` // seconds per test in the first pass
	Top    int      `json:"top"`   // how many are tested again, longer
	Resume bool     `json:"resume"`
}

func orOne[T any](l []T, zero T) []T {
	if len(l) == 0 {
		return []T{zero}
	}
	return l
}

// combos: only the values that mean something for the link's transport
func (f *Full) combos(l *Link) []Combo {
	var out []Combo
	modes, alpns, xmux := f.Modes, f.ALPNs, f.Xmux
	keep := func(list []string, ok map[string]bool) (o []string) {
		for _, v := range list {
			if ok[v] {
				o = append(o, v)
			}
		}
		return
	}
	xm := map[string]bool{"auto": true, "packet-up": true, "stream-up": true, "stream-one": true}
	switch l.Net {
	case "xhttp":
		modes = keep(modes, xm)
		if len(modes) == 0 {
			modes = []string{orAuto(l.Mode)}
		}
	case "grpc":
		modes = keep(modes, map[string]bool{"gun": true, "multi": true})
		if len(modes) == 0 {
			modes = []string{l.Mode}
		}
		xmux = nil
	default:
		modes, xmux = []string{""}, nil
	}
	if l.Net != "xhttp" {
		alpns = nil // WebSocket needs http/1.1 and gRPC needs h2: the link's own is kept
	}
	for _, m := range modes {
		for _, a := range orOne(alpns, "") {
			for _, x := range orOne(xmux, "") {
				for _, fp := range orOne(f.FPs, "") {
					for _, fr := range orOne(f.Frags, nil) {
						for _, p := range orOne(f.Ports, 0) {
							out = append(out, Combo{IP: f.IP, Mode: m, ALPN: a, Xmux: x, FP: fp, Frag: fr, Port: p})
						}
					}
				}
			}
		}
	}
	return out
}

// progress file: lets a full test go on after the program or the
// connection was closed
type fullProgress struct {
	ID   string           `json:"id"`
	Done map[string]Combo `json:"done"`
}

func (r *Runner) progressID(f *Full) string {
	h := sha256.Sum256([]byte(r.L.UUID + "|" + r.L.SNI + "|" + r.L.Path + "|" + f.IP))
	return hex.EncodeToString(h[:8])
}

func progressPath() string { return joinPath(exeDir(), "full-progress.json") }

func (r *Runner) saveProgress(id string) {
	r.dmu.Lock()
	b, _ := json.Marshal(fullProgress{ID: id, Done: r.done})
	r.dmu.Unlock()
	_ = os.WriteFile(progressPath(), b, 0o644)
}

func (r *Runner) full(f *Full, longSecs int) []Combo {
	r.linkNotes()
	list := f.combos(r.L)
	quick, top := max(f.Quick, 2), f.Top
	if top <= 0 {
		top = 10
	}
	id := r.progressID(f)
	if f.Resume {
		if b, err := os.ReadFile(progressPath()); err == nil {
			var p fullProgress
			if json.Unmarshal(b, &p) == nil && p.ID == id {
				for k, v := range p.Done {
					if v.Err == "" { // failures are tried again
						r.set(k, v)
					}
				}
				r.note(fmt.Sprintf("Continuing: %d results from last time", len(r.all())))
			}
		}
	}

	r.stage(fmt.Sprintf("[1/2] %d combinations on %s, %d s each", len(list), f.IP, quick))
	r.enter("full")
	r.plan(len(list) + min(top, len(list)))
	testSecs = quick
	for _, c := range list {
		if r.stopped() {
			break
		}
		if _, ok := r.get(c.key()); ok {
			r.tick() // done last time
			continue
		}
		r.test(c)
		r.saveProgress(id)
	}
	if !r.stopped() {
		cands := best(r.all(), top)
		r.Planned.Store(r.Done.Load() + int64(len(cands)))
		r.stage(fmt.Sprintf("[2/2] The best %d again, %d s each", len(cands), longSecs))
		testSecs = longSecs
		for _, c := range cands {
			if r.stopped() {
				break
			}
			k := c.key()
			r.del(k)
			again := r.test(c)
			if again.Err != "" {
				r.set(k, c) // keep the first measurement
			}
			r.saveProgress(id)
		}
	}
	if !r.stopped() {
		_ = os.Remove(progressPath())
	}
	return best(r.all(), 5)
}

// ---------- scanned IPs, so a scan does not pick the same ones again ----------

func scannedPath() string { return joinPath(exeDir(), "scanned-ips.txt") }

func loadScanned() map[string]bool {
	m := map[string]bool{}
	for _, ip := range readIPs(scannedPath()) {
		m[ip] = true
	}
	return m
}

func addScanned(ips []string) {
	if len(ips) == 0 {
		return
	}
	scannedMu.Lock()
	defer scannedMu.Unlock()
	f, err := os.OpenFile(scannedPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	if st, _ := f.Stat(); st != nil && st.Size() == 0 {
		fmt.Fprintf(f, "# IPs SixSpeed already scanned (delete this file to start over) - %s\n", time.Now().Format("2006-01-02"))
	}
	for _, ip := range ips {
		fmt.Fprintln(f, ip)
	}
}
