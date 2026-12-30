package main

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
)

func vm(js string) string { return "vmess://" + base64.StdEncoding.EncodeToString([]byte(js)) }

var testLinks = map[string]string{
	"vless-xhttp":  "vless://e8e5c8ed-f73c-4f51-a084-ad7fce3e2621@a.example.com:2053?encryption=none&fp=chrome&host=a.example.com&mode=auto&path=%2Fp&security=tls&sni=a.example.com&type=xhttp#x",
	"vless-ws":     "vless://e8e5c8ed-f73c-4f51-a084-ad7fce3e2621@a.example.com:443?encryption=none&host=a.example.com&path=%2Fws%3Fed%3D2048&security=tls&sni=a.example.com&type=ws#w",
	"vless-hu":     "vless://e8e5c8ed-f73c-4f51-a084-ad7fce3e2621@a.example.com:443?encryption=none&host=a.example.com&path=%2Fhu&security=tls&type=httpupgrade",
	"vless-grpc":   "vless://e8e5c8ed-f73c-4f51-a084-ad7fce3e2621@a.example.com:443?encryption=none&serviceName=svc&mode=multi&security=tls&sni=a.example.com&type=grpc",
	"trojan-ws":    "trojan://p%40ss@a.example.com:443?host=a.example.com&path=%2Ft&security=tls&type=ws#t",
	"trojan-grpc":  "trojan://pass@a.example.com:2083?serviceName=g&security=tls&sni=a.example.com&type=grpc",
	"vmess-ws":     vm(`{"v":"2","ps":"vm","add":"a.example.com","port":"443","id":"e8e5c8ed-f73c-4f51-a084-ad7fce3e2621","aid":"0","scy":"auto","net":"ws","type":"none","host":"a.example.com","path":"/vm","tls":"tls","sni":"a.example.com"}`),
	"vmess-grpc":   vm(`{"v":"2","ps":"vg","add":"a.example.com","port":443,"id":"e8e5c8ed-f73c-4f51-a084-ad7fce3e2621","net":"grpc","type":"gun","path":"svc","tls":"tls"}`),
}

func TestLinksLoadInXray(t *testing.T) {
	for name, s := range testLinks {
		l, err := parseLink(s)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, c := range []Combo{{IP: "104.16.1.1", Mode: l.baseMode()}, {IP: "104.16.1.1", Mode: l.baseMode(), Port: 8443, FP: "firefox", Frag: frags[1]}} {
			if _, err := core.LoadConfig("json", bytes.NewReader(c.config(l, 10808))); err != nil {
				t.Fatalf("%s: xray config: %v\n%s", name, err, c.config(l, 10808))
			}
			out := c.link(l, "SixSpeed 1")
			l2, err := parseLink(out)
			if err != nil {
				t.Fatalf("%s: result link does not parse: %v\n%s", name, err, out)
			}
			if l2.Host != "104.16.1.1" || l2.Net != l.Net || l2.Proto != l.Proto || l2.UUID != l.UUID || l2.Path != l.Path || l2.SNI != l.SNI || l2.Mode != l.Mode && c.Mode == l.Mode {
				t.Fatalf("%s: round trip changed the link:\n%s\n%+v", name, out, l2)
			}
			t.Logf("%s: %s", name, out)
		}
	}
}

func TestEncryptionAndALPN(t *testing.T) {
	l, err := parseLink("vless://daf4d56d-05ea-438d-9ec1-6f0fbf086d24@a.example.ir:43084?alpn=h2%2Chttp%2F1.1%2Ch3&encryption=mlkem768x25519plus.native.0rtt.UamAptVyyvYvvjYLUIucSnOgzvDO4o6NEdFEoAh-NXA&fp=chrome&host=a.example.ir&path=%2F&security=tls&sni=a.example.ir&type=ws#x")
	if err != nil {
		t.Fatal(err)
	}
	if l.ALPN != "http/1.1" || l.Fixed == "" || !strings.HasPrefix(l.Enc, "mlkem768") {
		t.Fatalf("%+v", l)
	}
	c := Combo{IP: "104.16.1.1", ALPN: l.ALPN}
	cfg := c.config(l, 10808)
	if !strings.Contains(string(cfg), "mlkem768x25519plus") {
		t.Fatal("encryption lost")
	}
	if _, err := core.LoadConfig("json", bytes.NewReader(cfg)); err != nil {
		t.Fatal(err)
	}
	if out := c.link(l, "x"); !strings.Contains(out, "encryption=mlkem768") || !strings.Contains(out, "alpn=http%2F1.1") {
		t.Fatal(out)
	}
}

func TestRejectsTCP(t *testing.T) {
	if _, err := parseLink("vless://id@a.com:443?security=reality&type=tcp"); err == nil {
		t.Fatal("tcp accepted")
	}
}

func TestFullCombos(t *testing.T) {
	f := &Full{IP: "1.1.1.1", Modes: []string{"auto", "packet-up", "multi"}, ALPNs: []string{"", "h2"}, Xmux: []string{"", "2-4"}}
	for name, want := range map[string]int{"vless-xhttp": 8, "vless-ws": 1, "vless-grpc": 1} {
		l, _ := parseLink(testLinks[name])
		if n := len(f.combos(l)); n != want {
			t.Fatalf("%s: %d combos, want %d", name, n, want)
		}
	}
}
