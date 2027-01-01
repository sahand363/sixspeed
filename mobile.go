package main

import (
	"context"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// mobile mode: the Android app runs this program as a background engine
// (-serve) and shows the page in its own WebView. No window, no browser,
// no exit when the page is idle.
var mobileMode bool

// setMobileDNS makes the Go resolver work on Android, which has no
// /etc/resolv.conf: it uses the phone's DNS servers the app passes in
// SIXSPEED_DNS (comma separated), then public ones.
func setMobileDNS() {
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		return
	}
	var servers []string
	for _, s := range strings.Split(os.Getenv("SIXSPEED_DNS"), ",") {
		s = strings.Trim(strings.TrimSpace(s), "[]")
		if i := strings.Index(s, "%"); i > 0 {
			s = s[:i]
		}
		if net.ParseIP(s) != nil {
			servers = append(servers, net.JoinHostPort(s, "53"))
		}
	}
	servers = append(servers, "8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53")
	var next atomic.Uint32
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 4 * time.Second}
			var last error
			start := int(next.Load())
			for k := 0; k < len(servers); k++ {
				i := (start + k) % len(servers)
				c, err := d.DialContext(ctx, network, servers[i])
				if err == nil {
					next.Store(uint32(i))
					return c, nil
				}
				last = err
			}
			return nil, last
		},
	}
}
