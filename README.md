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
