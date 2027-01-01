package main

import (
	"sync"
	"sync/atomic"
	"time"
)

// Prog: what the run is doing now, for the page. A run is split in phases
// (scan, tunnel check, speed test, settings, re-test); each has a weight so
// the overall percent moves evenly instead of racing to 99.
type Prog struct {
	Phase    string `json:"phase"`    // scan, tunnel, speed, tune, retest, bank, full
	PhaseNo  int    `json:"phaseNo"`  // 1-based
	Phases   int    `json:"phases"`   // how many phases this run has
	PDone    int64  `json:"pDone"`    // done in this phase
	PTotal   int64  `json:"pTotal"`   // planned in this phase
	ETA      int64  `json:"eta"`      // seconds left in this phase (0 = unknown)
	Scanned  int64  `json:"scanned"`  // random IPs tried (TLS handshake)
	TLSOK    int64  `json:"tlsOk"`    // answered the handshake
	Checked  int64  `json:"checked"`  // tunnel-checked
	TunnelOK int64  `json:"tunnelOk"` // worked through the tunnel
	Tested   int64  `json:"tested"`   // speed tests done
	TestOK   int64  `json:"testOk"`   // speed tests that worked
}

type phase struct {
	key string
	w   float64
}

type progress struct {
	mu                                                sync.Mutex
	phases                                            []phase
	cur                                               int // index in phases, -1 before the first
	pdone                                             atomic.Int64
	ptotal                                            atomic.Int64
	pstart                                            time.Time
	scanned, tlsOK, checked, tunnelOK, tested, testOK atomic.Int64
}

// setPhases: the phases this run will go through, with their weights
func (r *Runner) setPhases(ps ...phase) {
	r.pg.mu.Lock()
	r.pg.phases, r.pg.cur = ps, -1
	r.pg.mu.Unlock()
}

// enter: a new phase starts (its total comes from plan)
func (r *Runner) enter(key string) {
	r.pg.mu.Lock()
	defer r.pg.mu.Unlock()
	for i, p := range r.pg.phases {
		if p.key == key && i >= r.pg.cur {
			r.pg.cur = i
			break
		}
	}
	if len(r.pg.phases) == 0 {
		r.pg.phases, r.pg.cur = []phase{{key, 1}}, 0
	}
	r.pg.pdone.Store(0)
	r.pg.ptotal.Store(0)
	r.pg.pstart = time.Now()
}

func (r *Runner) prog() Prog {
	g := &r.pg
	g.mu.Lock()
	defer g.mu.Unlock()
	p := Prog{Phases: len(g.phases), PhaseNo: g.cur + 1, PDone: g.pdone.Load(), PTotal: g.ptotal.Load(),
		Scanned: g.scanned.Load(), TLSOK: g.tlsOK.Load(), Checked: g.checked.Load(), TunnelOK: g.tunnelOK.Load(),
		Tested: g.tested.Load(), TestOK: g.testOK.Load()}
	if g.cur >= 0 && g.cur < len(g.phases) {
		p.Phase = g.phases[g.cur].key
	}
	if p.PDone > 0 && p.PTotal > p.PDone && !r.paused.Load() {
		el := time.Since(g.pstart).Seconds()
		p.ETA = int64(el / float64(p.PDone) * float64(p.PTotal-p.PDone))
	}
	return p
}

// phasePercent: overall percent from the phase weights, or -1 when the run
// has no phases
func (r *Runner) phasePercent() int {
	g := &r.pg
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.phases) == 0 || g.cur < 0 {
		return -1
	}
	var all, done float64
	for i, p := range g.phases {
		all += p.w
		if i < g.cur {
			done += p.w
		}
	}
	if t := g.ptotal.Load(); t > 0 && g.cur < len(g.phases) {
		f := float64(g.pdone.Load()) / float64(t)
		if f > 1 {
			f = 1
		}
		done += g.phases[g.cur].w * f
	}
	if all <= 0 {
		return -1
	}
	return int(min(done*100/all, 99))
}
