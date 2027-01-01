package com.sahand363.sixspeed;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.net.HttpURLConnection;
import java.net.URL;

public class MainActivity extends Activity {
    static final String QUIT = "com.sahand363.sixspeed.QUIT";
    static final String URL_HOME = "http://127.0.0.1:47811/";
    private WebView web;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private boolean loaded;

    private final BroadcastReceiver quit = new BroadcastReceiver() {
        @Override public void onReceive(Context c, Intent i) { finishAndRemoveTask(); }
    };

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != 0) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
        }
        Intent svc = new Intent(this, EngineService.class);
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(svc); else startService(svc);

        if (Build.VERSION.SDK_INT >= 33) registerReceiver(quit, new IntentFilter(QUIT), 4 /* RECEIVER_NOT_EXPORTED */);
        else registerReceiver(quit, new IntentFilter(QUIT));

        web = new WebView(this);
        web.setBackgroundColor(Color.parseColor("#0f1420"));
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setCacheMode(WebSettings.LOAD_NO_CACHE);
        s.setTextZoom(100);
        web.addJavascriptInterface(new Bridge(), "Android");
        web.setWebChromeClient(new WebChromeClient());
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                Uri u = r.getUrl();
                if ("127.0.0.1".equals(u.getHost())) return false;
                try { startActivity(new Intent(Intent.ACTION_VIEW, u)); } catch (Exception ignored) {}
                return true;
            }
            @Override public void onReceivedError(WebView v, int code, String desc, String url) {
                loaded = false;
                ui.postDelayed(MainActivity.this::waitEngine, 800);
            }
        });
        web.loadDataWithBaseURL(null,
            "<html><body style='background:#0f1420;color:#8d9ab0;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:90vh;margin:0'>"
            + "<div style='text-align:center'><div style='width:64px;height:64px;border-radius:20px;margin:auto;background:linear-gradient(135deg,#4f8cff,#7a5cff);color:#fff;font:800 34px/64px sans-serif'>6</div>"
            + "<p>SixSpeed ...</p></div></body></html>", "text/html", "utf-8", null);
        setContentView(web);
        waitEngine();
    }

    private void waitEngine() {
        new Thread(() -> {
            for (int i = 0; i < 120; i++) {
                try {
                    HttpURLConnection c = (HttpURLConnection) new URL(URL_HOME + "api/ping").openConnection();
                    c.setConnectTimeout(500);
                    c.setReadTimeout(1000);
                    if (c.getResponseCode() == 200) {
                        c.disconnect();
                        ui.post(() -> { if (!loaded) { loaded = true; web.loadUrl(URL_HOME); } });
                        return;
                    }
                } catch (Exception ignored) {}
                try { Thread.sleep(400); } catch (InterruptedException ignored) {}
            }
        }).start();
    }

    @Override public void onBackPressed() {
        if (web.canGoBack()) web.goBack(); else moveTaskToBack(true);
    }

    @Override protected void onDestroy() {
        try { unregisterReceiver(quit); } catch (Exception ignored) {}
        super.onDestroy();
    }

    class Bridge {
        @JavascriptInterface public String paste() {
            final String[] out = {""};
            final Object lock = new Object();
            ui.post(() -> {
                try {
                    ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                    ClipData d = cm.getPrimaryClip();
                    if (d != null && d.getItemCount() > 0) {
                        CharSequence t = d.getItemAt(0).coerceToText(MainActivity.this);
                        if (t != null) out[0] = t.toString();
                    }
                } catch (Exception ignored) {}
                synchronized (lock) { lock.notify(); }
            });
            synchronized (lock) { try { lock.wait(1500); } catch (InterruptedException ignored) {} }
            return out[0];
        }
        @JavascriptInterface public void copy(final String s) {
            ui.post(() -> {
                ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                cm.setPrimaryClip(ClipData.newPlainText("SixSpeed", s));
            });
        }
        @JavascriptInterface public void share(final String s) {
            ui.post(() -> {
                Intent i = new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, s);
                startActivity(Intent.createChooser(i, "SixSpeed"));
            });
        }
        @JavascriptInterface public void running(boolean on) {}
    }
}
