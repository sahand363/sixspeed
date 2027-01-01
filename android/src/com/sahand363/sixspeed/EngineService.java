package com.sahand363.sixspeed;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

import java.io.File;
import java.io.InputStream;
import java.net.InetAddress;
import java.util.Map;

// Runs the Go engine (libsixspeed.so -serve) and keeps it alive in the
// background while a test runs, with a notification that can stop it.
public class EngineService extends Service {
    static final String STOP = "com.sahand363.sixspeed.STOP";
    static volatile boolean alive;
    private Process proc;
    private PowerManager.WakeLock wake;
    private WifiManager.WifiLock wifi;
    private volatile boolean quitting;

    @Override public IBinder onBind(Intent i) { return null; }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && STOP.equals(intent.getAction())) {
            quitting = true;
            stopEngine();
            stopForeground(true);
            stopSelf();
            sendBroadcast(new Intent(MainActivity.QUIT).setPackage(getPackageName()));
            return START_NOT_STICKY;
        }
        startForegroundNote();
        if (wake == null) {
            wake = ((PowerManager) getSystemService(POWER_SERVICE)).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "sixspeed:engine");
            wake.setReferenceCounted(false);
            wake.acquire();
            wifi = ((WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE)).createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "sixspeed:wifi");
            wifi.setReferenceCounted(false);
            wifi.acquire();
        }
        if (!alive) startEngine();
        return START_STICKY;
    }

    private void startForegroundNote() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        Notification.Builder b;
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel("engine", "SixSpeed", NotificationManager.IMPORTANCE_LOW);
            nm.createNotificationChannel(ch);
            b = new Notification.Builder(this, "engine");
        } else {
            b = new Notification.Builder(this);
        }
        int pf = Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0;
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), pf);
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, EngineService.class).setAction(STOP), pf);
        b.setContentTitle("SixSpeed")
         .setContentText("در حال کار / running")
         .setSmallIcon(R.drawable.ic_note)
         .setContentIntent(open)
         .setOngoing(true)
         .addAction(new Notification.Action.Builder(null, "خروج / Quit", stop).build());
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(1, b.build(), 1 /* FOREGROUND_SERVICE_TYPE_DATA_SYNC */);
        } else {
            startForeground(1, b.build());
        }
    }

    private String dnsServers() {
        StringBuilder sb = new StringBuilder();
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (Build.VERSION.SDK_INT >= 23) {
                Network n = cm.getActiveNetwork();
                LinkProperties lp = n == null ? null : cm.getLinkProperties(n);
                if (lp != null) for (InetAddress a : lp.getDnsServers()) {
                    if (sb.length() > 0) sb.append(',');
                    sb.append(a.getHostAddress());
                }
            }
        } catch (Throwable ignored) {}
        return sb.toString();
    }

    private synchronized void startEngine() {
        try {
            File bin = new File(getApplicationInfo().nativeLibraryDir, "libsixspeed.so");
            File data = getFilesDir();
            ProcessBuilder pb = new ProcessBuilder(bin.getAbsolutePath(), "-serve");
            pb.directory(data);
            pb.redirectErrorStream(true);
            Map<String, String> env = pb.environment();
            env.put("HOME", data.getAbsolutePath());
            env.put("XDG_CONFIG_HOME", new File(data, "config").getAbsolutePath());
            env.put("TMPDIR", getCacheDir().getAbsolutePath());
            env.put("SIXSPEED_DATA", data.getAbsolutePath());
            env.put("SIXSPEED_DNS", dnsServers());
            proc = pb.start();
            alive = true;
            final Process p = proc;
            new Thread(() -> {
                byte[] buf = new byte[4096];
                try (InputStream in = p.getInputStream()) { while (in.read(buf) > 0) {} } catch (Exception ignored) {}
                try { p.waitFor(); } catch (InterruptedException ignored) {}
                alive = false;
                if (!quitting) {
                    try { Thread.sleep(1500); } catch (InterruptedException ignored) {}
                    if (!quitting) startEngine();
                }
            }).start();
        } catch (Exception e) {
            alive = false;
        }
    }

    private synchronized void stopEngine() {
        if (proc != null) { proc.destroy(); proc = null; }
        alive = false;
        if (wake != null) { wake.release(); wake = null; }
        if (wifi != null) { wifi.release(); wifi = null; }
    }

    @Override public void onDestroy() {
        quitting = true;
        stopEngine();
        super.onDestroy();
    }
}
