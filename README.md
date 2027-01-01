# SixSpeed

Finds the fastest client settings for a VLESS, Trojan or VMess TLS link behind Cloudflare (XHTTP, WebSocket, HTTPUpgrade or gRPC; for example a SixRay CDN inbound), with a real download test through an embedded Xray. No install, one file.

برنامه بهترین تنظیمات کلاینت را برای لینک VLESS، Trojan یا VMess با TLS پشت Cloudflare (XHTTP، WebSocket، HTTPUpgrade یا gRPC) پیدا می‌کند (مثلاً اینباند CDN در SixRay): IP تمیز، mode، ALPN، تعداد اتصال (xmux) و fragment را با تست دانلود واقعی امتحان می‌کند و بهترین لینک‌ها را آماده می‌دهد.

## Windows / ویندوز

Since 0.5.0 the link can be VLESS, Trojan or VMess over XHTTP, WebSocket, HTTPUpgrade or gRPC. The tests follow the link's type: XHTTP gets mode, ALPN and xmux as before; gRPC gets gun/multi; every type gets clean IP, port, fingerprint and fragment.

از 0.5.0 لینک می‌تواند VLESS، Trojan یا VMess با XHTTP، WebSocket، HTTPUpgrade یا gRPC باشد. تست‌ها از روی نوع لینک انتخاب می‌شوند؛ برای XHTTP همه چیز مثل قبل است.

Since 0.4.0 `sixspeed-windows-amd64.exe` opens its own window (WebView2, built into Windows 10/11; falls back to the browser). `sixspeed-cli-windows-amd64.exe` is the console version. Tab "Full test on one IP" tries every combination of the values you tick on one IP, with a time and traffic estimate, a short first pass and a longer re-test of the best; it continues where it stopped (full-progress.json). The scanner remembers scanned IPs (scanned-ips.txt).

Since 0.2.0 the program opens its own page in your browser (English, with a فارسی button): paste the link and IPs, press Start, copy any result with one click. Close the black window to quit.

از نسخه 0.2.0 برنامه یک صفحه در مرورگر باز می‌کند (انگلیسی، با دکمه فارسی): لینک و IPها را بگذارید، Start بزنید و هر نتیجه را با یک کلیک کپی کنید. برای بستن، پنجره سیاه را ببندید.

Console mode: `sixspeed-windows-amd64.exe -cli`

1. `sixspeed-windows-amd64.exe` را دانلود کنید و در یک پوشه بگذارید.
2. کنارش فایل `ips.txt` بسازید و IPهای تمیز را خط به خط بنویسید (خروجی اسکنر).
3. لینک `vless://` را در فایل `link.txt` کنار برنامه بگذارید (یا بعد از اجرا با Ctrl+V paste کنید)، بعد روی exe دوبار کلیک کنید.
4. چند دقیقه صبر کنید؛ بهترین لینک‌ها در `results.txt` کنار برنامه ذخیره می‌شود. لینک اول را در v2rayN / v2rayNG / Hiddify وارد کنید.

اگر ویندوز هشدار SmartScreen داد: More info ← Run anyway.

## Android (Termux) / اندروید
```
pkg install wget
wget https://github.com/sahand363/sixspeed/releases/latest/download/sixspeed-linux-arm64
chmod +x sixspeed-linux-arm64
echo "104.16.1.1" > ips.txt      # IPهای تمیز خودتان
./sixspeed-linux-arm64
```

## Options
| flag | |
|---|---|
| `-link` | the vless:// link (otherwise asked) |
| `-ips` | IP file (default `ips.txt` next to the program) |
| `-time 8` | seconds of download per test |
| `-random 6` | extra random combinations |
| `-scan N` | first scan N random Cloudflare IPs, add the best 6 (found-ips.txt) |
| `-ports` | also try ports 443, 2053, 2083, 2087, 2096, 8443 (server or Origin Rule needed) |
| `-ui` / `-cli` | browser window (default on Windows) / console only |
| `-deep` | more xmux/fragment values, 2 runs per test, 12 random (slower, steadier) |
| `-runs 1` | download runs per test, averaged |
| `-h3` | also try ALPN h3 (QUIC) |
| `-all` | also try modes stream-up / stream-one (usually fail behind Cloudflare) |
| `-url` | your own download URL |

## How it searches
1. every IP with the link's own settings, best 3 kept
2. mode (auto, packet-up) × ALPN (h2, http/1.1) on the best IP
3. xmux maxConnections: default, 2-4, 4-6, 8-12
4. TLS fragment: off, 100-200@10-20, 10-30@1-5, 1-3@1
5. a few random combinations, then the best ones are tested again and averaged

Run it on the same network (Wi-Fi / mobile operator) the users will use; results differ per operator.
برنامه را روی همان اینترنتی اجرا کنید که کاربران دارند (همراه اول، ایرانسل، مخابرات و…)؛ نتیجه برای هر اپراتور فرق دارد.

Fragment is not part of a vless link; when the best result uses it, results.txt says which values to set in the app.


results.txt = best 5 with links; results-all.txt = every test, best to worst, failures at the end.

## SixRay IP bank (0.6.0)

In the window, the **SixRay IP bank** card takes the one-line token from your SixRay panel
(`sixray-ib://...`). It is saved next to the program in `bank.json`.

- Before a run SixSpeed asks the panel which operator it sees. If the panel does not see an
  Iranian network (VPN or proxy on) nothing is sent. If it cannot tell the operator, pick it
  from the list once; it is remembered.
- A VPN or proxy on the device (TUN/WireGuard/PPP interfaces, Windows system proxy) blocks sending.
- After each run the results (best test per IP, failed IPs too, at most 30) go to the bank
  automatically; turn that off to use the **Send to bank** button instead.
- When the token may read the bank, its best IP is tested first as a reference, and
  **Retest bank** tests the bank's best IPs again and sends the result.
- Nothing is sent when every test failed (the tunnel or the line dropped).
- The panel's certificate is pinned by the token, so a self-signed panel certificate works.

## IP hunt (0.6.2)

By default the smart search now tests only IPs, all with your link's own settings, so the
time goes to finding more clean IPs (the scanner keeps up to 30). Tick **Also search settings
on the best IP** (CLI `-tune`) for the old search of mode, ALPN, port, fingerprint, xmux and
fragment. To compare settings on one IP, use the **Full test on one IP** tab.

## Cloudflare ranges (0.6.3)

The **Cloudflare ranges** card lists Cloudflare's 15 published IPv4 ranges in order (big ones split
into /16 pieces) with how many addresses each has, how many were scanned (scanned-ips.txt) and how many
worked (clean-ips.txt). Untick a range to keep the scan out of it; **Scan again** lets the scan pick that
range's addresses again. Stopping a scan no longer marks the addresses it did not reach.

## 0.6.4

- The scan now checks every IP that answered the TLS handshake through the tunnel (was the first 60),
  8 at a time, with one more try when the connection drops (EOF, timeout, reset). Download tests also
  get one more try on those errors. Why each IP failed: scan-report.txt.
- Bank: IPs that answered TLS but failed the tunnel check, or worked but were not download-tested, are sent
  as `suspects` (on the link's port) so the panel can keep them as "maybe clean" and ask for them again.
- Bank: when the panel refuses because a VPN is on at send time (or it cannot be reached), results are kept
  (pending-upload.json), the Send button stays, and they are sent by themselves once the VPN is off.
  A VPN already on when the test starts is warned about, and those results are never sent.

## 0.6.5

- "Retest bank" also tests the panel's "maybe clean" IPs (SixRay 0.5.11+ `/list` → `suspects`) and sends
  every result, failures included, so the panel can promote them or drop them after 4 fails.
- Uploads go in parts of 30 results, so failed tests at the end of a long list are not cut off by the panel.
- "Send to bank" is there after every finished run (good IPs and suspects together), for when auto-send
  did not happen. Results the panel already took are not sent again (sent-history.json): it says so.

## 0.6.6
- A VPN seen on the device no longer blocks sending: sending is always tried and the panel decides
  (it sees where the request really comes from). If it fails, the reason is shown, results are kept
  and tried again every 30 seconds.
- A run that started with a VPN on is not sent by itself, but "Send to bank" sends it (marked vpn).

## 0.6.7
- Bank files (token, unsent results, sent history) now live in the user's settings folder
  (%AppData%\SixSpeed), so a new version in another folder keeps the token. An old bank.json next to
  the program is moved there.
- The results of the last run are kept (last-run.json) even with no token: add the token later and
  press Send to bank. They survive a restart, and a new run adds to them until they are sent.
- After sending it says how many went, by kind: good (and how many were new in the bank), failed,
  and maybe-clean (and how many new were kept for retest).

## 0.6.8
- The device's own VPN check could be wrong (an adapter left by a VPN app, an old proxy setting), so
  runs were marked "VPN" and the panel refused them. Now, when the panel sees an Iranian network, the
  run is treated as VPN off, and kept runs wrongly marked are sent normally.

## 0.6.9 (needs SixRay 0.5.14+)
- Sending works with a VPN on: the panel no longer checks where the upload comes from. SixSpeed sends
  the operator the panel saw at the start of the test (remembered in bank.json as lastOp), or the one
  picked in the list. If neither is known the panel asks to pick the operator.
- A test that itself ran through a VPN is sent marked vpn: its IPs only go to the maybe-clean list.

## 0.7.0: Android app (APK)
- `sixspeed-0.7.0.apk`: a real Android app (Android 5+, arm64 and armv7). Same engine as Windows,
  with a simple phone page: paste link, pick Quick / Wide / My IPs, Start, live percent, best IPs
  with Copy / Copy all / Share, and the SixRay IP bank card.
- The engine keeps running in the background with a notification while a test runs; tap Quit in the
  notification to close it.
- Build: `android/build-apk.sh <version> <versionCode>` (Go, JDK 17, aapt2, android-34 android.jar,
  d8 and apksigner). The Go engine is packed as `lib/<abi>/libsixspeed.so` and started with `-serve`.
  Keep the same signing key for updates, or Android will ask to uninstall the old app first.
- The desktop page is still at `/?desktop=1` inside the app; the phone page is also at `/m` on desktop.

## 0.7.1
- Progress by steps: the page shows "Step 2 of 4: Checking IPs through the tunnel · 120 / 462 ·
  about 3 min left", and counters for scanned, TLS answered, working in the tunnel and speed tests.
  The percent is weighted by step, so it no longer jumps to 99% during the scan.
