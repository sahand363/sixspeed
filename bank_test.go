package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func mkToken(u, k, fp string) string {
	j, _ := json.Marshal(map[string]string{"u": u, "k": k, "fp": fp, "n": "test"})
	return bankPrefix + base64.RawURLEncoding.EncodeToString(j)
}

func TestBankTokenAndPin(t *testing.T) {
	var got bankUpload
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer KEY" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"token not valid (revoked or wrong)"}`))
			return
		}
		switch r.URL.Path {
		case "/ib/p/hello":
			w.Write([]byte(`{"ok":true,"name":"test","op":"mci","iran":true,"canRetest":true,"version":"0.5.9"}`))
		case "/ib/p/list":
			w.Write([]byte(`{"op":"mci","ips":[{"ip":"104.16.1.1","port":2053,"mbps":20,"pingMs":150}]}`))
		case "/ib/p/upload":
			json.NewDecoder(r.Body).Decode(&got)
			w.Write([]byte(`{"ok":true,"op":"mci","session":"s1","count":2,"added":1,"pending":1,"weak":false,"suspicious":false}`))
		}
	}))
	defer srv.Close()
	h := sha256.Sum256(srv.Certificate().Raw)
	fp := hex.EncodeToString(h[:])

	tk, err := parseBankToken(mkToken(srv.URL+"/ib/p/", "KEY", fp))
	if err != nil {
		t.Fatal(err)
	}
	hl, err := tk.hello("")
	if err != nil || hl.Op != "mci" || !hl.CanRetest {
		t.Fatalf("hello %+v %v", hl, err)
	}
	l, _, err := tk.list("mci")
	if err != nil || len(l) != 1 || l[0].Port != 2053 {
		t.Fatalf("list %+v %v", l, err)
	}
	link, _ := parseLink("vless://u@h.example:2053?type=xhttp&security=tls&sni=h.example&path=%2Fx")
	res := bankResults(link, []Combo{
		{IP: "104.16.2.2", Speed: 10, Ping: 100 * time.Millisecond},
		{IP: "104.16.2.2", Speed: 30, Ping: 120 * time.Millisecond, FP: "firefox"},
		{IP: "104.16.2.2", Err: "timeout", Mode: "packet-up"},
		{IP: "104.16.3.3", Err: "timeout"},
		{IP: "104.16.1.1", Speed: 5},
	}, "104.16.1.1:2053")
	if len(res) != 2 || !res[0].OK || res[0].Mbps != 30 || res[0].Loss != 0.33 || res[1].OK {
		t.Fatalf("results %+v", res)
	}
	if c := res[0].Cfg; c == nil || c.FP != "firefox" || res[1].Cfg != nil {
		t.Fatalf("cfg %+v", res[0].Cfg)
	}
	o, err := tk.upload(&bankUpload{V: 1, Op: "mci", Scanned: 300, Passed: 20, Results: res})
	if err != nil || o.Added != 1 || got.Scanned != 300 || len(got.Results) != 2 {
		t.Fatalf("upload %+v %v %+v", o, err, got)
	}

	// wrong pin is refused
	bad, _ := parseBankToken(mkToken(srv.URL+"/ib/p", "KEY", "00"+fp[2:]))
	if _, err := bad.hello(""); err == nil {
		t.Fatal("wrong pin accepted")
	}
	// wrong key gives the panel's message
	wk, _ := parseBankToken(mkToken(srv.URL+"/ib/p", "NO", fp))
	if _, err := wk.hello(""); err == nil || err.(*bankError).Code != 401 {
		t.Fatalf("want 401, got %v", err)
	}
	if _, err := parseBankToken("vless://x"); err == nil {
		t.Fatal("bad token accepted")
	}
}
