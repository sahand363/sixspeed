package main

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Cloudflare's published IPv4 ranges (cloudflare.com/ips-v4)
var cfRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
}

// randomCFIPs: n different random addresses from the blocks switched on
// (see ranges.go), each block weighted by its size
func randomCFIPs(n int, skip map[string]bool) []string {
	type rg struct {
		base uint32
		size uint32
	}
	var rs []rg
	var total uint64
	for _, b := range scanBlocks() {
		rs = append(rs, rg{b.base, b.size})
		total += uint64(b.size)
	}
	seen := map[uint32]bool{}
	var out []string
	for len(out) < n && len(seen) < n*8 {
		x := uint64(rand.Int63n(int64(total)))
		for _, r := range rs {
			if x < uint64(r.size) {
				v := r.base + uint32(x)
				if b := v & 0xff; b == 0 || b == 255 || seen[v] {
					break
				}
				seen[v] = true
				ip := make(net.IP, 4)
				binary.BigEndian.PutUint32(ip, v)
				if !skip[ip.String()] {
					out = append(out, ip.String())
				}
				break
			}
			x -= uint64(r.size)
		}
	}
	return out
}

type scanHit struct {
	IP   string
	RTT  time.Duration
	Ping time.Duration
}

// tlsRTT: time of a TLS handshake with the link's SNI, or 0 when it fails
// (a blocked IP, or the SNI is filtered on this network)
func tlsRTT(ip string, port int, sni string) time.Duration {
	t0 := time.Now()
	d := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)),
		&tls.Config{ServerName: sni, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12})
	if err != nil {
		return 0
	}
	conn.Close()
	return time.Since(t0)
}

// scan tries n random Cloudflare IPs: a TLS handshake first (fast, many at
// once), then the 20 quickest get a real request through the tunnel, and
// the keep best by tunnel ping are returned. They are also written to
// found-ips.txt next to the program.
func (r *Runner) scan(n, keep int) []string {
	cands := randomCFIPs(n, loadScanned())
	var tried []string // only what was really sent, so a stop does not mark the rest
	defer func() { addScanned(tried) }()
	var mu sync.Mutex
	var hits []scanHit
	jobs := make(chan string)
	var wg sync.WaitGroup
	for w := 0; w < 48; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				d := tlsRTT(ip, r.L.Port, r.L.SNI)
				if d > 0 {
					mu.Lock()
					hits = append(hits, scanHit{IP: ip, RTT: d})
					mu.Unlock()
					r.pg.tlsOK.Add(1)
				}
				r.pg.scanned.Add(1)
				r.tick() // counted when the answer is in, not when it is sent
			}
		}()
	}
	r.enter("scan")
	r.plan(len(cands))
	for _, ip := range cands {
		r.waitPause()
		if r.stopped() {
			break
		}
		jobs <- ip
		tried = append(tried, ip)
	}
	close(jobs)
	wg.Wait()
	sort.Slice(hits, func(i, j int) bool { return hits[i].RTT < hits[j].RTT })
	r.Scanned += len(cands)
	r.Passed += len(hits)
	r.note(fmt.Sprintf("%d of %d answered the TLS handshake", len(hits), len(cands)))
	if len(hits) > 800 { // all that answered, up to 800
		hits = hits[:800]
	}
	if len(hits) == 0 || r.stopped() {
		return nil
	}

	// tunnel check of every IP that answered, a few at a time; one more try
	// when the connection drops, and the reason kept for each one that fails
	r.note(fmt.Sprintf("checking all %d through the tunnel", len(hits)))
	r.enter("tunnel")
	r.plan(len(hits))
	var good []scanHit
	why := map[string]string{}
	reasons := map[string]int{}
	sem := make(chan bool, 8)
	for i := range hits {
		r.waitPause()
		if r.stopped() {
			break
		}
		wg.Add(1)
		sem <- true
		go func(h scanHit) {
			defer func() { <-sem; wg.Done(); r.pg.checked.Add(1); r.tick() }()
			c := Combo{IP: h.IP, Mode: r.L.baseMode(), ALPN: r.L.ALPN}
			res := run(r.L, c, true)
			if res.Err != "" && flaky(res.Err) && !r.stopped() {
				res = run(r.L, c, true)
			}
			mu.Lock()
			defer mu.Unlock()
			if res.Err == "" {
				h.Ping = res.Ping
				good = append(good, h)
				r.pg.tunnelOK.Add(1)
			} else if !r.stopped() {
				w := errKind(res.Err)
				why[h.IP] = w
				reasons[w]++
			}
		}(hits[i])
	}
	wg.Wait()
	sort.Slice(good, func(i, j int) bool { return good[i].Ping < good[j].Ping })
	r.note(fmt.Sprintf("%d of them work through the tunnel", len(good)))
	if len(reasons) > 0 {
		var parts []string
		for k, n := range reasons {
			parts = append(parts, fmt.Sprintf("%s: %d", k, n))
		}
		sort.Strings(parts)
		r.note("failed the tunnel check (tried twice): " + strings.Join(parts, ", ") + " - see scan-report.txt")
	}
	var cl []string
	for _, h := range good {
		cl = append(cl, h.IP)
	}
	addClean(cl)
	var rep strings.Builder
	fmt.Fprintf(&rep, "# SixSpeed %s scan %s: every IP that answered the TLS handshake\n# IP\tTLS ms\tresult\n", version, time.Now().Format("2006-01-02 15:04"))
	for _, h := range hits {
		res := "not checked (stopped)"
		if w, ok := why[h.IP]; ok {
			res = "FAIL " + w
			r.Suspects = append(r.Suspects, h.IP)
		}
		for _, g := range good {
			if g.IP == h.IP {
				res = fmt.Sprintf("OK ping %d ms", g.Ping.Milliseconds())
			}
		}
		fmt.Fprintf(&rep, "%s\t%d\t%s\n", h.IP, h.RTT.Milliseconds(), res)
	}
	_ = os.WriteFile(joinPath(exeDir(), "scan-report.txt"), []byte(rep.String()), 0o644)

	var sb strings.Builder
	fmt.Fprintf(&sb, "# SixSpeed %s - clean IPs found %s (tunnel ping)\n", version, time.Now().Format("2006-01-02 15:04"))
	var out []string
	for i, h := range good {
		fmt.Fprintf(&sb, "%s\t# %d ms\n", h.IP, h.Ping.Milliseconds())
		if i >= keep {
			r.Suspects = append(r.Suspects, h.IP) // worked, but not download-tested this run
		}
		if i < keep {
			out = append(out, h.IP)
			r.note(fmt.Sprintf("found %s  (TLS %d ms, ping %d ms)", h.IP, h.RTT.Milliseconds(), h.Ping.Milliseconds()))
		}
	}
	if len(good) > 0 {
		_ = os.WriteFile(joinPath(exeDir(), "found-ips.txt"), []byte(sb.String()), 0o644)
	}
	return out
}
