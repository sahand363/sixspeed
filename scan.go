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
				if d := tlsRTT(ip, r.L.Port, r.L.SNI); d > 0 {
					mu.Lock()
					hits = append(hits, scanHit{IP: ip, RTT: d})
					mu.Unlock()
				}
			}
		}()
	}
	r.plan(len(cands))
	for _, ip := range cands {
		r.waitPause()
		if r.stopped() {
			break
		}
		r.tick()
		jobs <- ip
		tried = append(tried, ip)
	}
	close(jobs)
	wg.Wait()
	sort.Slice(hits, func(i, j int) bool { return hits[i].RTT < hits[j].RTT })
	r.Scanned += len(cands)
	r.Passed += len(hits)
	r.note(fmt.Sprintf("%d of %d answered the TLS handshake", len(hits), len(cands)))
	if lim := max(20, keep*2); len(hits) > lim {
		hits = hits[:lim]
	}
	if len(hits) == 0 || r.stopped() {
		return nil
	}

	// tunnel check, a few at a time
	var good []scanHit
	sem := make(chan bool, 4)
	for i := range hits {
		if r.stopped() {
			break
		}
		wg.Add(1)
		sem <- true
		go func(h scanHit) {
			defer func() { <-sem; wg.Done() }()
			res := run(r.L, Combo{IP: h.IP, Mode: r.L.baseMode(), ALPN: r.L.ALPN}, true)
			if res.Err == "" {
				h.Ping = res.Ping
				mu.Lock()
				good = append(good, h)
				mu.Unlock()
			}
		}(hits[i])
	}
	wg.Wait()
	sort.Slice(good, func(i, j int) bool { return good[i].Ping < good[j].Ping })
	r.note(fmt.Sprintf("%d of them work through the tunnel", len(good)))
	var cl []string
	for _, h := range good {
		cl = append(cl, h.IP)
	}
	addClean(cl)

	var sb strings.Builder
	fmt.Fprintf(&sb, "# SixSpeed %s - clean IPs found %s (tunnel ping)\n", version, time.Now().Format("2006-01-02 15:04"))
	var out []string
	for i, h := range good {
		fmt.Fprintf(&sb, "%s\t# %d ms\n", h.IP, h.Ping.Milliseconds())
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
