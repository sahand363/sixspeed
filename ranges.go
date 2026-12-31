package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------- Cloudflare ranges: blocks, what was scanned, which to scan ----------

// a block is one Cloudflare range, split into /16 pieces when bigger
type cfBlock struct {
	CIDR   string `json:"cidr"`
	Parent string `json:"parent"`
	base   uint32
	size   uint32
}

var scannedMu sync.Mutex // scanned-ips.txt and clean-ips.txt

func cfBlocks() []cfBlock {
	var out []cfBlock
	for _, c := range cfRanges {
		_, nw, err := net.ParseCIDR(c)
		if err != nil {
			continue
		}
		ones, bits := nw.Mask.Size()
		base := binary.BigEndian.Uint32(nw.IP.To4())
		size := uint32(1) << uint(bits-ones)
		if ones >= 16 {
			out = append(out, cfBlock{CIDR: c, Parent: c, base: base, size: size})
			continue
		}
		for b := base; b < base+size; b += 1 << 16 {
			ip := make(net.IP, 4)
			binary.BigEndian.PutUint32(ip, b)
			out = append(out, cfBlock{CIDR: ip.String() + "/16", Parent: c, base: b, size: 1 << 16})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].base < out[j].base })
	return out
}

func ip4(s string) (uint32, bool) {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(ip), true
}

func (b cfBlock) has(v uint32) bool { return v >= b.base && v-b.base < b.size }

// ranges.json: blocks switched off for scanning
func rangesPath() string { return joinPath(exeDir(), "ranges.json") }

func loadOff() map[string]bool {
	m := map[string]bool{}
	var st struct {
		Off []string `json:"off"`
	}
	if b, err := os.ReadFile(rangesPath()); err == nil && json.Unmarshal(b, &st) == nil {
		for _, c := range st.Off {
			m[c] = true
		}
	}
	return m
}

func saveOff(m map[string]bool) error {
	st := struct {
		Off []string `json:"off"`
	}{Off: []string{}}
	for c, off := range m {
		if off {
			st.Off = append(st.Off, c)
		}
	}
	sort.Strings(st.Off)
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(rangesPath(), b, 0o644)
}

// scanBlocks: the blocks a scan may pick from (all when every one is off)
func scanBlocks() []cfBlock {
	all := cfBlocks()
	off := loadOff()
	var on []cfBlock
	for _, b := range all {
		if !off[b.CIDR] {
			on = append(on, b)
		}
	}
	if len(on) == 0 {
		return all
	}
	return on
}

// clean-ips.txt: every IP that ever worked through the tunnel in a scan
func cleanPath() string { return joinPath(exeDir(), "clean-ips.txt") }

func addClean(ips []string) {
	if len(ips) == 0 {
		return
	}
	scannedMu.Lock()
	defer scannedMu.Unlock()
	have := map[string]bool{}
	for _, ip := range readIPs(cleanPath()) {
		have[ip] = true
	}
	f, err := os.OpenFile(cleanPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	if st, _ := f.Stat(); st != nil && st.Size() == 0 {
		fmt.Fprintln(f, "# IPs that worked through the tunnel in a SixSpeed scan")
	}
	for _, ip := range ips {
		if !have[ip] {
			fmt.Fprintf(f, "%s\t# %s\n", ip, time.Now().Format("2006-01-02"))
		}
	}
}

// resetScanned removes the IPs of the given blocks (all when empty) from
// scanned-ips.txt, so a scan may pick them again.
func resetScanned(cidrs []string) (int, error) {
	var sel []cfBlock
	for _, b := range cfBlocks() {
		for _, c := range cidrs {
			if b.CIDR == c || b.Parent == c {
				sel = append(sel, b)
			}
		}
	}
	scannedMu.Lock()
	defer scannedMu.Unlock()
	ips := readIPs(scannedPath())
	var keep []string
	removed := 0
	for _, ip := range ips {
		v, ok := ip4(ip)
		drop := len(cidrs) == 0
		for _, b := range sel {
			if ok && b.has(v) {
				drop = true
				break
			}
		}
		if drop {
			removed++
		} else {
			keep = append(keep, ip)
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "# IPs SixSpeed already scanned (delete this file to start over) - %s\n", time.Now().Format("2006-01-02"))
	for _, ip := range keep {
		sb.WriteString(ip + "\n")
	}
	return removed, os.WriteFile(scannedPath(), []byte(sb.String()), 0o644)
}

type blockStat struct {
	CIDR    string `json:"cidr"`
	Parent  string `json:"parent"`
	Total   uint32 `json:"total"`
	Scanned int    `json:"scanned"`
	Clean   int    `json:"clean"`
	On      bool   `json:"on"`
}

func rangeStats() []blockStat {
	bs := cfBlocks()
	off := loadOff()
	out := make([]blockStat, len(bs))
	for i, b := range bs {
		out[i] = blockStat{CIDR: b.CIDR, Parent: b.Parent, Total: b.size, On: !off[b.CIDR]}
	}
	find := func(ip string) int {
		v, ok := ip4(ip)
		if !ok {
			return -1
		}
		i := sort.Search(len(bs), func(i int) bool { return bs[i].base+bs[i].size > v })
		if i < len(bs) && bs[i].has(v) {
			return i
		}
		return -1
	}
	scannedMu.Lock()
	sc, cl := readIPs(scannedPath()), readIPs(cleanPath())
	scannedMu.Unlock()
	for _, ip := range sc {
		if i := find(ip); i >= 0 {
			out[i].Scanned++
		}
	}
	for _, ip := range cl {
		if i := find(ip); i >= 0 {
			out[i].Clean++
		}
	}
	return out
}

func rangesHandlers(mux *http.ServeMux, busy func() bool) {
	mux.HandleFunc("/api/ranges", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"blocks": rangeStats()})
	})
	mux.HandleFunc("/api/ranges/set", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CIDRs []string `json:"cidrs"`
			On    bool     `json:"on"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		off := loadOff()
		for _, b := range cfBlocks() {
			for _, c := range req.CIDRs {
				if b.CIDR == c || b.Parent == c {
					off[b.CIDR] = !req.On
				}
			}
		}
		if err := saveOff(off); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		writeJSON(w, map[string]any{"blocks": rangeStats()})
	})
	mux.HandleFunc("/api/ranges/reset", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CIDRs []string `json:"cidrs"`
			All   bool     `json:"all"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if busy() {
			http.Error(w, "wait until the test ends", 409)
			return
		}
		if !req.All && len(req.CIDRs) == 0 {
			http.Error(w, "no range", 400)
			return
		}
		if req.All {
			req.CIDRs = nil
		}
		n, err := resetScanned(req.CIDRs)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		writeJSON(w, map[string]any{"removed": n, "blocks": rangeStats()})
	})
}
