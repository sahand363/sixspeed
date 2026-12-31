package main

import (
	"os"
	"testing"
)

func TestRanges(t *testing.T) {
	bs := cfBlocks()
	var total uint64
	for _, b := range bs {
		total += uint64(b.size)
	}
	if total != 1524736 {
		t.Fatalf("total %d", total)
	}
	dir := t.TempDir()
	old := exeDirOverride
	exeDirOverride = dir
	defer func() { exeDirOverride = old }()
	addScanned([]string{"104.16.1.1", "104.17.2.2", "1.1.1.1"})
	addClean([]string{"104.16.1.1"})
	st := rangeStats()
	got := map[string]blockStat{}
	for _, s := range st {
		got[s.CIDR] = s
	}
	if got["104.16.0.0/16"].Scanned != 1 || got["104.16.0.0/16"].Clean != 1 || got["104.17.0.0/16"].Scanned != 1 {
		t.Fatalf("stats %+v %+v", got["104.16.0.0/16"], got["104.17.0.0/16"])
	}
	n, err := resetScanned([]string{"104.16.0.0/16"})
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if m := loadScanned(); m["104.16.1.1"] || !m["104.17.2.2"] {
		t.Fatal(m)
	}
	off := loadOff()
	for _, b := range bs {
		if b.CIDR != "104.17.0.0/16" {
			off[b.CIDR] = true
		}
	}
	if err := saveOff(off); err != nil {
		t.Fatal(err)
	}
	for _, ip := range randomCFIPs(50, nil) {
		if v, _ := ip4(ip); v>>16 != 104<<8|17 {
			t.Fatal("outside 104.17", ip)
		}
	}
	_ = os.Remove(rangesPath())
}
