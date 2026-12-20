package com.mirzacyberhub.grimvault;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.media.MediaPlayer;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Debug;
import android.os.Handler;
import android.os.Looper;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.text.Editable;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.BaseAdapter;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.GridView;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.MediaController;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import android.widget.VideoView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.Executor;

import javax.crypto.Cipher;

/**
 * GRIM VAULT — secret locker for Mirza's Tecno Spark 20 Pro+.
 * 8-digit PIN (PBKDF2 600k) + strong-biometric Keystore wrap, AES-256-GCM
 * per-file encryption, 5th wrong PIN = 24h lock, zero internet permission.
 */
public class MainActivity extends Activity {
    private static final int REQ_IMPORT = 101;
    private static final int REQ_RESTORE = 102;
    private static final long AUTO_LOCK_MS = 30_000;

    private VaultStore store;
    private Theme theme = Theme.ALL[0];
    private byte[] masterKey;                 // in memory only while unlocked
    private boolean suppressAutoLock = false;
    private long stoppedAt = 0;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private Runnable lockTicker;
    private MediaPlayer audioPlayer;
    private VaultStore.Item pendingRestore;
    private String filterCategory = "All";
    private String filterQuery = "";
    private boolean bioPromptShown = false;
    private volatile int vaultGen = 0;        // bumped on every lock; stale bg ops abort
    private String pendingAfterVerify = null;
    private final java.util.Map<String, Bitmap> thumbCache = new java.util.HashMap<>();

    private final BroadcastReceiver screenOff = new BroadcastReceiver() {
        @Override public void onReceive(Context c, Intent i) { lockVault(); }
    };

    // ================= lifecycle =================
    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE);
        store = new VaultStore(this);
        shredDir(new File(getCacheDir(), "view"));   // plaintext never survives a kill
        shredDir(new File(getCacheDir(), "share"));
        registerReceiver(screenOff, new IntentFilter(Intent.ACTION_SCREEN_OFF));

        if (!signatureOk() || debuggerAttached()) {
            showBlocked();
            return;
        }
        if (!store.isSetup()) {
            theme = Theme.ALL[0];
            showPinScreen(PinMode.SETUP_NEW, null);
            return;
        }
        try {
            store.loadMeta();
            theme = Theme.get(store.meta.optInt("theme", 0));
            if (store.lockStateTampered()) {   // missing/empty signature = tampered
                store.logIntruder("Lock-state tampering detected");
                store.applyLock();
            } else if (store.lockBootChanged()) {
                // Reboot during lock: monotonic clock reset, wall clock untrusted.
                // Restart the full 24h so reboot+clock-forward can't farm guesses.
                store.logIntruder("Reboot during lock — 24h lock restarted");
                store.applyLock();
            } else if (store.meta.optLong("lockUntilWall", 0) > 0
                    && store.lockRemainingMs() == 0) {
                store.clearLockAndFails();     // expired lock also resets fail count
            }
        } catch (Exception e) {
            toast("Vault metadata damaged");
            showBlocked();
            return;
        }
        showPinScreen(PinMode.UNLOCK, null);
    }

    @Override protected void onStop() {
        super.onStop();
        stoppedAt = System.currentTimeMillis();
    }

    @Override protected void onStart() {
        super.onStart();
        if (masterKey != null && !suppressAutoLock && stoppedAt > 0
                && System.currentTimeMillis() - stoppedAt > AUTO_LOCK_MS) {
            lockVault();
        }
        suppressAutoLock = false;
    }

    @Override protected void onDestroy() {
        try { unregisterReceiver(screenOff); } catch (Exception ignored) {}
        stopAudio();
        if (masterKey != null) VaultCrypto.wipe(masterKey);
        super.onDestroy();
    }

    private void lockVault() {
        vaultGen++;
        if (masterKey != null) { VaultCrypto.wipe(masterKey); masterKey = null; }
        synchronized (store) { store.items.clear(); }
        thumbCache.clear();
        stopAudio();
        shredDir(new File(getCacheDir(), "view"));
        shredDir(new File(getCacheDir(), "share"));
        bioPromptShown = false;
        if (store.isSetup() && store.meta != null) showPinScreen(PinMode.UNLOCK, null);
    }

    // ================= anti-tamper =================
    private boolean signatureOk() {
        try {
            if (Sig.CERT_SHA256 == null || Sig.CERT_SHA256.isEmpty()) return true;
            PackageInfo pi = getPackageManager().getPackageInfo(
                    getPackageName(), PackageManager.GET_SIGNING_CERTIFICATES);
            Signature[] sigs = pi.signingInfo.getApkContentsSigners();
            if (sigs == null || sigs.length == 0) return false;
            return Sig.CERT_SHA256.equalsIgnoreCase(
                    VaultCrypto.sha256Hex(sigs[0].toByteArray()));
        } catch (Exception e) { return false; }
    }

    private boolean debuggerAttached() {
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) return true;
        try {
            byte[] raw = VaultStore.readAll(new File("/proc/self/status"));
            String s = new String(raw, "UTF-8");
            for (String line : s.split("\n")) {
                if (line.startsWith("TracerPid:")) {
                    return Integer.parseInt(line.substring(10).trim()) != 0;
                }
            }
        } catch (Exception ignored) {}
        return false;
    }

    private boolean rooted() {
        String[] paths = {"/system/bin/su", "/system/xbin/su", "/sbin/su",
                "/data/local/xbin/su", "/data/local/bin/su", "/system/app/Superuser.apk"};
        for (String p : paths) if (new File(p).exists()) return true;
        return Build.TAGS != null && Build.TAGS.contains("test-keys");
    }

    private void showBlocked() {
        LinearLayout root = baseLayout();
        root.addView(title("⛔ GRIM VAULT", 30));
        root.addView(sub("Integrity check failed.\nThis copy was modified or is being debugged.\nThe vault stays sealed."));
        setContentView(root);
    }

    // ================= UI helpers =================
    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics());
    }

    private LinearLayout baseLayout() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER_HORIZONTAL);
        GradientDrawable bg = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{theme.bgTop, theme.bgBottom});
        root.setBackground(bg);
        root.setPadding(dp(22), dp(36), dp(22), dp(22));
        return root;
    }

    private TextView title(String s, int sp) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setTextColor(theme.text);
        t.setGravity(Gravity.CENTER);
        return t;
    }

    private TextView sub(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(14);
        t.setTextColor(theme.subText);
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, dp(8), 0, dp(8));
        return t;
    }

    private GradientDrawable cardBg(int fill, int stroke, int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radiusDp));
        g.setStroke(dp(1), stroke);
        return g;
    }

    private TextView pillButton(String label, boolean primary) {
        TextView b = new TextView(this);
        b.setText(label);
        b.setTextSize(15);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setGravity(Gravity.CENTER);
        b.setPadding(dp(18), dp(13), dp(18), dp(13));
        if (primary) {
            GradientDrawable g = new GradientDrawable(
                    GradientDrawable.Orientation.LEFT_RIGHT,
                    new int[]{theme.accent, theme.accent2});
            g.setCornerRadius(dp(28));
            b.setBackground(g);
            b.setTextColor(Color.parseColor("#04120C"));
        } else {
            b.setBackground(cardBg(theme.card, theme.cardStroke, 28));
            b.setTextColor(theme.text);
        }
        return b;
    }

    private void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }

    /** Dialogs are separate windows: FLAG_SECURE must be set on each. */
    private void secure(AlertDialog d) {
        d.show();
        if (d.getWindow() != null) {
            d.getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                    WindowManager.LayoutParams.FLAG_SECURE);
        }
    }

    private String fmtSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        if (bytes < 1024L * 1024 * 1024)
            return String.format(Locale.US, "%.1f MB", bytes / 1048576.0);
        return String.format(Locale.US, "%.2f GB", bytes / 1073741824.0);
    }

    // ================= PIN screens =================
    private enum PinMode { SETUP_NEW, SETUP_CONFIRM, UNLOCK, CHANGE_NEW, CHANGE_CONFIRM, VERIFY }

    private void showPinScreen(PinMode mode, String firstPin) {
        if (lockTicker != null) handler.removeCallbacks(lockTicker);
        LinearLayout root = baseLayout();
        root.addView(title("🛡", 52));
        root.addView(title("GRIM VAULT", 30));
        String heading;
        switch (mode) {
            case SETUP_NEW: heading = "Create your 8-digit PIN\nUse a random PIN, not a birth date. No recovery — forget it and the data is gone forever."; break;
            case SETUP_CONFIRM: heading = "Confirm your 8-digit PIN"; break;
            case CHANGE_NEW: heading = "Enter new 8-digit PIN"; break;
            case CHANGE_CONFIRM: heading = "Confirm new 8-digit PIN"; break;
            case VERIFY: heading = "Confirm current PIN to continue"; break;
            default: heading = "Enter PIN to unlock"; break;
        }
        TextView head = sub(heading);
        root.addView(head);

        long lockMs = (mode == PinMode.UNLOCK && store.meta != null) ? store.lockRemainingMs() : 0;
        TextView lockView = sub("");
        lockView.setTextColor(theme.danger);
        lockView.setTypeface(Typeface.DEFAULT_BOLD);
        if (lockMs > 0) root.addView(lockView);

        // PIN dots
        LinearLayout dots = new LinearLayout(this);
        dots.setOrientation(LinearLayout.HORIZONTAL);
        dots.setGravity(Gravity.CENTER);
        dots.setPadding(0, dp(14), 0, dp(20));
        final TextView[] dotViews = new TextView[8];
        for (int i = 0; i < 8; i++) {
            TextView d = new TextView(this);
            d.setText("○");
            d.setTextSize(26);
            d.setTextColor(theme.subText);
            d.setPadding(dp(5), 0, dp(5), 0);
            dotViews[i] = d;
            dots.addView(d);
        }
        root.addView(dots);

        final StringBuilder entered = new StringBuilder();
        final boolean[] busy = {false};
        Runnable refreshDots = () -> {
            for (int i = 0; i < 8; i++) {
                boolean filled = i < entered.length();
                dotViews[i].setText(filled ? "●" : "○");
                dotViews[i].setTextColor(filled ? theme.accent : theme.subText);
            }
        };

        // keypad
        String[][] keys = {{"1","2","3"},{"4","5","6"},{"7","8","9"},{"","0","⌫"}};
        for (String[] row : keys) {
            LinearLayout r = new LinearLayout(this);
            r.setOrientation(LinearLayout.HORIZONTAL);
            r.setGravity(Gravity.CENTER);
            for (String k : row) {
                TextView b = new TextView(this);
                b.setText(k);
                b.setTextSize(26);
                b.setTypeface(Typeface.DEFAULT_BOLD);
                b.setTextColor(theme.text);
                b.setGravity(Gravity.CENTER);
                GradientDrawable g = new GradientDrawable();
                g.setShape(GradientDrawable.OVAL);
                g.setColor(theme.card);
                g.setStroke(dp(1), theme.cardStroke);
                b.setBackground(g);
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(76), dp(76));
                lp.setMargins(dp(10), dp(7), dp(10), dp(7));
                b.setLayoutParams(lp);
                if (!k.isEmpty()) {
                    b.setOnClickListener(v -> {
                        if (busy[0]) return;
                        if (mode == PinMode.UNLOCK && store.lockRemainingMs() > 0) return;
                        if (k.equals("⌫")) {
                            if (entered.length() > 0) entered.deleteCharAt(entered.length() - 1);
                        } else if (entered.length() < 8) {
                            entered.append(k);
                        }
                        refreshDots.run();
                        if (entered.length() == 8) {
                            busy[0] = true;
                            head.setText("⏳ Working…");
                            String pin = entered.toString();
                            entered.setLength(0);
                            handler.postDelayed(() ->
                                    onPinComplete(mode, pin, firstPin, head, busy, refreshDots), 60);
                        }
                    });
                }
                r.addView(b);
            }
            root.addView(r);
        }

        if (mode == PinMode.UNLOCK && bioEnabled() && lockMs == 0) {
            TextView bioBtn = pillButton("👆  Unlock with Fingerprint", true);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.setMargins(0, dp(18), 0, 0);
            bioBtn.setLayoutParams(lp);
            bioBtn.setOnClickListener(v -> promptBiometricUnlock());
            root.addView(bioBtn);
            if (!bioPromptShown) {
                bioPromptShown = true;
                handler.postDelayed(this::promptBiometricUnlock, 500);
            }
        }
        if (mode == PinMode.UNLOCK) {
            root.addView(sub("AES-256-GCM · PBKDF2 600k · No internet permission\n5th wrong PIN locks the vault for 24 hours"));
        }
        setContentView(root);

        if (lockMs > 0) {
            lockTicker = new Runnable() {
                @Override public void run() {
                    long rem = store.lockRemainingMs();
                    if (rem <= 0) {
                        try { store.clearLockAndFails(); } catch (Exception ignored) {}
                        showPinScreen(PinMode.UNLOCK, null);
                        return;
                    }
                    long h = rem / 3600000, m = (rem % 3600000) / 60000, s = (rem % 60000) / 1000;
                    lockView.setText(String.format(Locale.US,
                            "🔒 LOCKED — too many wrong PINs\nTry again in %02d:%02d:%02d", h, m, s));
                    handler.postDelayed(this, 1000);
                }
            };
            handler.post(lockTicker);
        }
    }

    private boolean weakPin(String pin) {
        boolean same = true, asc = true, desc = true;
        for (int i = 1; i < 8; i++) {
            if (pin.charAt(i) != pin.charAt(0)) same = false;
            if (pin.charAt(i) != pin.charAt(i - 1) + 1) asc = false;
            if (pin.charAt(i) != pin.charAt(i - 1) - 1) desc = false;
        }
        return same || asc || desc || pin.equals("12345678") || pin.equals("87654321")
                || pin.equals("11223344") || pin.equals("12121212") || pin.equals("12341234")
                || pin.equals("11112222") || pin.equals("12344321") || pin.equals("11111111")
                || pin.equals("00000000") || pin.equals("13572468") || pin.equals("24681357");
    }

    private void onPinComplete(PinMode mode, String pin, String firstPin,
                               TextView head, boolean[] busy, Runnable refreshDots) {
        switch (mode) {
            case SETUP_NEW:
            case CHANGE_NEW:
                if (weakPin(pin)) {
                    toast("⛔ That PIN is too weak. Choose a harder 8-digit PIN.");
                    showPinScreen(mode, null);
                } else {
                    showPinScreen(mode == PinMode.SETUP_NEW
                            ? PinMode.SETUP_CONFIRM : PinMode.CHANGE_CONFIRM, pin);
                }
                break;
            case SETUP_CONFIRM:
                if (!pin.equals(firstPin)) {
                    toast("PINs do not match. Start again.");
                    showPinScreen(PinMode.SETUP_NEW, null);
                } else {
                    createVault(pin);
                }
                break;
            case CHANGE_CONFIRM:
                if (!pin.equals(firstPin)) {
                    toast("PINs do not match. Start again.");
                    showPinScreen(PinMode.CHANGE_NEW, null);
                } else {
                    changePin(pin);
                }
                break;
            case UNLOCK:
                tryUnlockPin(pin, head, busy, refreshDots);
                break;
            case VERIFY:
                verifyCurrentPin(pin, head, busy, refreshDots);
                break;
        }
    }

    private void createVault(String pin) {
        new Thread(() -> {
            try {
                byte[] mk = VaultCrypto.random(32);
                byte[] salt = VaultCrypto.random(32);
                byte[] wrapped = VaultCrypto.wrapWithPin(pin.toCharArray(), salt, mk);
                store.meta = new JSONObject();
                store.meta.put("v", 1);
                store.meta.put("salt", VaultCrypto.b64(salt));
                store.meta.put("pinWrap", VaultCrypto.b64(wrapped));
                store.meta.put("bioEnabled", false);
                store.meta.put("theme", 0);
                store.meta.put("deleteOriginal", false);
                store.meta.put("failCount", 0);
                store.meta.put("lockUntilWall", 0);
                store.meta.put("lockElapsedBase", 0);
                store.meta.put("lockDuration", 0);
                store.meta.put("createdAt", System.currentTimeMillis());
                store.saveMeta();
                store.items.clear();
                store.saveIndex(mk);
                runOnUiThread(() -> {
                    masterKey = mk;
                    offerFingerprintSetup();
                });
            } catch (Exception e) {
                runOnUiThread(() -> { toast("Setup failed: " + e.getMessage());
                        showPinScreen(PinMode.SETUP_NEW, null); });
            }
        }).start();
    }

    private void changePin(String newPin) {
        final byte[] mk = masterKey.clone();
        final int gen = vaultGen;
        new Thread(() -> {
            try {
                byte[] salt = VaultCrypto.random(32);
                byte[] wrapped = VaultCrypto.wrapWithPin(newPin.toCharArray(), salt, mk);
                if (gen != vaultGen) return;   // locked mid-change: abort, PIN untouched
                store.meta.put("salt", VaultCrypto.b64(salt));
                store.meta.put("pinWrap", VaultCrypto.b64(wrapped));
                store.saveMeta();
                runOnUiThread(() -> { toast("✅ PIN changed"); showHome(); });
            } catch (Exception e) {
                runOnUiThread(() -> { toast("PIN change failed"); showHome(); });
            } finally { VaultCrypto.wipe(mk); }
        }).start();
    }

    private void tryUnlockPin(String pin, TextView head, boolean[] busy, Runnable refreshDots) {
        if (store.lockRemainingMs() > 0) { showPinScreen(PinMode.UNLOCK, null); return; }
        new Thread(() -> {
            try {
                byte[] salt = VaultCrypto.unb64(store.meta.getString("salt"));
                byte[] wrapped = VaultCrypto.unb64(store.meta.getString("pinWrap"));
                byte[] mk = VaultCrypto.unwrapWithPin(pin.toCharArray(), salt, wrapped);
                try {
                    store.loadIndex(mk);
                } catch (Exception corrupt) {
                    VaultCrypto.wipe(mk);
                    runOnUiThread(() -> toast(
                            "⚠️ PIN correct but vault index is corrupted. Not counted as wrong PIN."));
                    return;
                }
                store.clearLockAndFails();
                runOnUiThread(() -> { masterKey = mk; showHome(); });
            } catch (Exception wrong) {
                runOnUiThread(() -> onWrongPin(head, busy, refreshDots));
            }
        }).start();
    }

    private void onWrongPin(TextView head, boolean[] busy, Runnable refreshDots) {
        try {
            int fails = store.meta.optInt("failCount", 0) + 1;
            store.meta.put("failCount", fails);
            store.logIntruder("Wrong PIN (attempt " + fails + ")");
            if (fails >= VaultStore.MAX_FAILS_BEFORE_LOCK) {
                store.applyLock();
                toast("🔒 5 wrong PINs — vault locked for 24 hours");
                showPinScreen(PinMode.UNLOCK, null);
                return;
            }
            store.saveMeta();
            int left = VaultStore.MAX_FAILS_BEFORE_LOCK - fails;
            head.setText("❌ Wrong PIN — " + left + " attempt" + (left == 1 ? "" : "s")
                    + " left before 24h lock");
            head.setTextColor(theme.danger);
        } catch (Exception ignored) {}
        busy[0] = false;
        refreshDots.run();
    }

    private void verifyCurrentPin(String pin, TextView head, boolean[] busy, Runnable refreshDots) {
        new Thread(() -> {
            boolean ok = false;
            try {
                byte[] salt = VaultCrypto.unb64(store.meta.getString("salt"));
                byte[] wrapped = VaultCrypto.unb64(store.meta.getString("pinWrap"));
                byte[] mk = VaultCrypto.unwrapWithPin(pin.toCharArray(), salt, wrapped);
                ok = java.security.MessageDigest.isEqual(mk, masterKey);
                VaultCrypto.wipe(mk);
            } catch (Exception ignored) {}
            final boolean okF = ok;
            runOnUiThread(() -> {
                if (!okF) {
                    toast("❌ Wrong current PIN");
                    showHome();
                    return;
                }
                String action = pendingAfterVerify;
                pendingAfterVerify = null;
                if ("change".equals(action)) {
                    showPinScreen(PinMode.CHANGE_NEW, null);
                } else if ("bioOff".equals(action)) {
                    disableBiometric();
                    showHome();
                } else {
                    showHome();
                }
            });
        }).start();
    }

    private void disableBiometric() {
        VaultCrypto.deleteBioKey();
        try {
            store.meta.put("bioEnabled", false);
            store.meta.remove("bioIv");
            store.meta.remove("bioWrap");
            store.saveMeta();
        } catch (Exception ignored) {}
        toast("Fingerprint unlock disabled");
    }

    // ================= fingerprint =================
    private boolean bioEnabled() {
        return store.meta != null && store.meta.optBoolean("bioEnabled", false)
                && VaultCrypto.bioKeyExists();
    }

    private int biometricStatus() {
        try {
            BiometricManager bm = getSystemService(BiometricManager.class);
            if (bm == null) return BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE;
            if (Build.VERSION.SDK_INT >= 30) {
                return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG);
            }
            return bm.canAuthenticate();
        } catch (Exception e) { return BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE; }
    }

    private void offerFingerprintSetup() {
        if (biometricStatus() != BiometricManager.BIOMETRIC_SUCCESS) {
            toast("✅ Vault created. Fingerprint not available/enrolled — PIN unlock active.");
            showHome();
            return;
        }
        secure(new AlertDialog.Builder(this)
                .setTitle("👆 Fingerprint unlock?")
                .setMessage("Bind this vault to your fingerprint using Android Keystore hardware security. PIN always stays as backup.")
                .setPositiveButton("Enable", (d, w) -> enableBiometric())
                .setNegativeButton("Later", (d, w) -> showHome())
                .setCancelable(false)
                .create());
    }

    private void enableBiometric() {
        try {
            VaultCrypto.createBioKey();
            Cipher cipher = VaultCrypto.bioEncryptCipher();
            Executor exec = getMainExecutor();
            BiometricPrompt.Builder pb = new BiometricPrompt.Builder(this)
                    .setTitle("GRIM VAULT")
                    .setSubtitle("Touch the fingerprint sensor to bind this vault")
                    .setNegativeButton("Cancel", exec, (d, w) -> showHome());
            if (Build.VERSION.SDK_INT >= 30) {
                pb.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
            }
            BiometricPrompt prompt = pb.build();
            prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),
                    new CancellationSignal(), exec,
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override public void onAuthenticationSucceeded(
                                BiometricPrompt.AuthenticationResult result) {
                            try {
                                Cipher c = result.getCryptoObject().getCipher();
                                byte[] iv = c.getIV();
                                byte[] ct = c.doFinal(masterKey);
                                store.meta.put("bioIv", VaultCrypto.b64(iv));
                                store.meta.put("bioWrap", VaultCrypto.b64(ct));
                                store.meta.put("bioEnabled", true);
                                store.saveMeta();
                                toast("👆 Fingerprint unlock enabled");
                            } catch (Exception e) {
                                toast("Fingerprint setup failed — PIN still works");
                            }
                            showHome();
                        }
                        @Override public void onAuthenticationError(int code, CharSequence msg) {
                            toast("Fingerprint setup cancelled — PIN still works");
                            showHome();
                        }
                    });
        } catch (Exception e) {
            toast("Fingerprint not supported here — PIN unlock active");
            showHome();
        }
    }

    private void promptBiometricUnlock() {
        if (masterKey != null || store.lockRemainingMs() > 0 || !bioEnabled()) return;
        try {
            byte[] iv = VaultCrypto.unb64(store.meta.getString("bioIv"));
            Cipher cipher = VaultCrypto.bioDecryptCipher(iv);
            Executor exec = getMainExecutor();
            BiometricPrompt.Builder pb = new BiometricPrompt.Builder(this)
                    .setTitle("GRIM VAULT")
                    .setSubtitle("Touch the fingerprint sensor to unlock")
                    .setNegativeButton("Use PIN", exec, (d, w) -> {});
            if (Build.VERSION.SDK_INT >= 30) {
                pb.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
            }
            BiometricPrompt prompt = pb.build();
            prompt.authenticate(new BiometricPrompt.CryptoObject(cipher),
                    new CancellationSignal(), exec,
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override public void onAuthenticationSucceeded(
                                BiometricPrompt.AuthenticationResult result) {
                            try {
                                Cipher c = result.getCryptoObject().getCipher();
                                byte[] mk = c.doFinal(
                                        VaultCrypto.unb64(store.meta.getString("bioWrap")));
                                store.loadIndex(mk);
                                store.clearLockAndFails();
                                masterKey = mk;
                                showHome();
                            } catch (Exception e) {
                                toast("Fingerprint key invalid — unlock with PIN");
                            }
                        }
                        @Override public void onAuthenticationError(int code, CharSequence msg) {
                            if (code == BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT
                                    || code == BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT) {
                                try {
                                    store.logIntruder("Fingerprint lockout");
                                    store.saveMeta();
                                } catch (Exception ignored) {}
                                toast("Fingerprint locked by Android — use PIN");
                            }
                        }
                    });
        } catch (Exception e) {
            toast("Fingerprint key invalid (new fingerprint enrolled?) — use PIN, then re-enable in Settings");
            try {
                store.meta.put("bioEnabled", false);
                store.saveMeta();
            } catch (Exception ignored) {}
        }
    }

    // ================= home =================
    private void showHome() {
        if (masterKey == null) { showPinScreen(PinMode.UNLOCK, null); return; }
        LinearLayout root = baseLayout();
        root.setGravity(Gravity.TOP);
        root.setPadding(dp(18), dp(30), dp(18), dp(14));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        TextView logo = title("🛡 GRIM VAULT", 24);
        logo.setGravity(Gravity.LEFT);
        header.addView(logo, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView lockBtn = pillButton("🔒 Lock", false);
        lockBtn.setOnClickListener(v -> lockVault());
        header.addView(lockBtn);
        root.addView(header);
        TextView tagline = sub(theme.name + " · AES-256-GCM sealed · "
                + store.items.size() + " items · " + fmtSize(store.totalSize())
                + (rooted() ? "\n⚠️ Root detected — vault still encrypted, stay careful" : ""));
        tagline.setGravity(Gravity.LEFT);
        root.addView(tagline);

        // search
        EditText search = new EditText(this);
        search.setHint("🔍 Search vault…");
        search.setHintTextColor(theme.subText);
        search.setTextColor(theme.text);
        search.setText(filterQuery);
        search.setSingleLine(true);
        search.setInputType(InputType.TYPE_CLASS_TEXT);
        search.setBackground(cardBg(theme.card, theme.cardStroke, 24));
        search.setPadding(dp(16), dp(10), dp(16), dp(10));
        root.addView(search);

        // category chips
        HorizontalScrollView chipScroll = new HorizontalScrollView(this);
        chipScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout chips = new LinearLayout(this);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        chips.setPadding(0, dp(12), 0, dp(12));
        for (String cat : new String[]{"All", "Photos", "Videos", "Audio", "Files"}) {
            TextView chip = pillButton(cat, cat.equals(filterCategory));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.setMargins(0, 0, dp(8), 0);
            chip.setLayoutParams(lp);
            chip.setOnClickListener(v -> { filterCategory = cat; showHome(); });
            chips.addView(chip);
        }
        chipScroll.addView(chips);
        root.addView(chipScroll);

        List<VaultStore.Item> visible = visibleItems();
        if (visible.isEmpty()) {
            TextView empty = sub(store.items.isEmpty()
                    ? "🌑 Vault is empty.\nTap Import and pick photos, videos, audio or any file.\nOriginals stay untouched unless you enable auto-delete in Settings."
                    : "Nothing matches this filter.");
            empty.setPadding(0, dp(40), 0, dp(40));
            root.addView(empty, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        } else {
            GridView grid = new GridView(this);
            grid.setNumColumns(2);
            grid.setHorizontalSpacing(dp(12));
            grid.setVerticalSpacing(dp(12));
            grid.setAdapter(new ItemAdapter(visible));
            grid.setOnItemClickListener((p, v, pos, id) -> openItem(visible.get(pos)));
            grid.setOnItemLongClickListener((p, v, pos, id) -> {
                itemMenu(visible.get(pos));
                return true;
            });
            root.addView(grid, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        }

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setPadding(0, dp(12), 0, 0);
        TextView importBtn = pillButton("＋ Import", true);
        importBtn.setOnClickListener(v -> startImport());
        actions.addView(importBtn, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1.4f));
        TextView themeBtn = pillButton("🎨 Themes", false);
        themeBtn.setOnClickListener(v -> themePicker());
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        tlp.setMargins(dp(10), 0, dp(10), 0);
        actions.addView(themeBtn, tlp);
        TextView settingsBtn = pillButton("⚙ Settings", false);
        settingsBtn.setOnClickListener(v -> settingsMenu());
        actions.addView(settingsBtn, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(actions);

        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void afterTextChanged(Editable s) {
                String q = s.toString();
                if (!q.equals(filterQuery)) {
                    filterQuery = q;
                    handler.removeCallbacksAndMessages("search");
                    handler.postDelayed(() -> {
                        if (masterKey != null) showHomeKeepSearch();
                    }, 350);
                }
            }
        });
        setContentView(root);
        if (!filterQuery.isEmpty()) {
            search.requestFocus();
            search.setSelection(search.getText().length());
        }
    }

    private void showHomeKeepSearch() { showHome(); }

    private List<VaultStore.Item> visibleItems() {
        List<VaultStore.Item> out = new ArrayList<>();
        String q = filterQuery.trim().toLowerCase(Locale.US);
        for (int i = store.items.size() - 1; i >= 0; i--) {
            VaultStore.Item it = store.items.get(i);
            if (!filterCategory.equals("All") && !it.category().equals(filterCategory)) continue;
            if (!q.isEmpty() && !it.name.toLowerCase(Locale.US).contains(q)) continue;
            out.add(it);
        }
        return out;
    }

    private String iconFor(VaultStore.Item it) {
        switch (it.category()) {
            case "Photos": return "🖼";
            case "Videos": return "🎬";
            case "Audio": return "🎵";
            default: return "📄";
        }
    }

    private class ItemAdapter extends BaseAdapter {
        private final List<VaultStore.Item> data;
        ItemAdapter(List<VaultStore.Item> d) { data = d; }
        @Override public int getCount() { return data.size(); }
        @Override public Object getItem(int p) { return data.get(p); }
        @Override public long getItemId(int p) { return p; }
        @Override public View getView(int pos, View convert, ViewGroup parent) {
            VaultStore.Item it = data.get(pos);
            LinearLayout card = new LinearLayout(MainActivity.this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setBackground(cardBg(theme.card, theme.cardStroke, 20));
            card.setPadding(dp(12), dp(12), dp(12), dp(12));
            FrameLayout thumbBox = new FrameLayout(MainActivity.this);
            ImageView thumb = new ImageView(MainActivity.this);
            thumb.setScaleType(ImageView.ScaleType.CENTER_CROP);
            thumb.setTag(it.id);
            thumbBox.addView(thumb, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(104)));
            TextView icon = new TextView(MainActivity.this);
            icon.setText(iconFor(it));
            icon.setTextSize(40);
            icon.setGravity(Gravity.CENTER);
            thumbBox.addView(icon, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(104)));
            card.addView(thumbBox);
            TextView name = new TextView(MainActivity.this);
            name.setText(it.name);
            name.setTextColor(theme.text);
            name.setTypeface(Typeface.DEFAULT_BOLD);
            name.setTextSize(13);
            name.setMaxLines(1);
            name.setEllipsize(TextUtils.TruncateAt.END);
            name.setPadding(0, dp(8), 0, 0);
            card.addView(name);
            TextView meta = new TextView(MainActivity.this);
            meta.setText(it.category() + " · " + fmtSize(it.size));
            meta.setTextColor(theme.subText);
            meta.setTextSize(11);
            card.addView(meta);
            if (it.category().equals("Photos") && it.size < 30L * 1024 * 1024) {
                loadThumb(it, thumb, icon);
            }
            return card;
        }
    }

    private void loadThumb(VaultStore.Item it, ImageView thumb, TextView icon) {
        Bitmap cached = thumbCache.get(it.id);
        if (cached != null) {
            thumb.setImageBitmap(cached);
            icon.setVisibility(View.GONE);
            return;
        }
        final byte[] mk = masterKey.clone();
        new Thread(() -> {
            try {
                byte[] plain = VaultCrypto.decryptToBytes(store.encFile(it), mk, 30L * 1024 * 1024);
                BitmapFactory.Options o = new BitmapFactory.Options();
                o.inJustDecodeBounds = true;
                BitmapFactory.decodeByteArray(plain, 0, plain.length, o);
                int sample = 1;
                while (o.outWidth / sample > 400 || o.outHeight / sample > 400) sample *= 2;
                o.inJustDecodeBounds = false;
                o.inSampleSize = sample;
                Bitmap bmp = BitmapFactory.decodeByteArray(plain, 0, plain.length, o);
                VaultCrypto.wipe(plain);
                if (bmp != null) runOnUiThread(() -> {
                    thumbCache.put(it.id, bmp);
                    if (it.id.equals(thumb.getTag())) {
                        thumb.setImageBitmap(bmp);
                        icon.setVisibility(View.GONE);
                    }
                });
            } catch (Exception ignored) {
            } finally { VaultCrypto.wipe(mk); }
        }).start();
    }

    // ================= import =================
    private void startImport() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        suppressAutoLock = true;
        try {
            startActivityForResult(intent, REQ_IMPORT);
        } catch (Exception e) {
            suppressAutoLock = false;
            toast("No file picker found on this device");
        }
    }

    @Override protected void onActivityResult(int req, int result, Intent data) {
        super.onActivityResult(req, result, data);
        if (result != RESULT_OK || data == null) return;
        if (req == REQ_IMPORT) {
            List<Uri> uris = new ArrayList<>();
            if (data.getClipData() != null) {
                for (int i = 0; i < data.getClipData().getItemCount(); i++) {
                    uris.add(data.getClipData().getItemAt(i).getUri());
                }
            } else if (data.getData() != null) {
                uris.add(data.getData());
            }
            if (!uris.isEmpty()) importUris(uris);
        } else if (req == REQ_RESTORE && pendingRestore != null && data.getData() != null) {
            restoreTo(pendingRestore, data.getData());
            pendingRestore = null;
        }
    }

    private void importUris(List<Uri> uris) {
        toast("🔐 Encrypting " + uris.size() + " file(s) into vault…");
        final byte[] mk = masterKey.clone();
        final int gen = vaultGen;
        new Thread(() -> {
            int ok = 0, fail = 0, delFail = 0;
            java.util.List<VaultStore.Item> added = new java.util.ArrayList<>();
            for (Uri uri : uris) {
                if (gen != vaultGen) break;   // locked mid-import: stop, roll back below
                try {
                    String name = queryName(uri);
                    String mime = getContentResolver().getType(uri);
                    if (mime == null) mime = "application/octet-stream";
                    String id = UUID.randomUUID().toString();
                    File enc = new File(store.dir, id + ".enc");
                    long size;
                    try (InputStream in = getContentResolver().openInputStream(uri)) {
                        if (in == null) throw new Exception("cannot open");
                        size = VaultCrypto.encryptStream(in, enc, mk);
                    }
                    VaultStore.Item it = new VaultStore.Item();
                    it.id = id; it.name = name; it.mime = mime;
                    it.encName = enc.getName(); it.size = size;
                    it.addedAt = System.currentTimeMillis();
                    synchronized (store) {
                        if (gen != vaultGen) {
                            VaultCrypto.shred(enc);
                            break;
                        }
                        store.items.add(it);
                        added.add(it);
                        store.saveIndex(mk);
                    }
                    ok++;
                    if (store.meta.optBoolean("deleteOriginal", false)) {
                        try {
                            if (!DocumentsContract.deleteDocument(getContentResolver(), uri)) delFail++;
                        } catch (Exception e) { delFail++; }
                    }
                } catch (Exception e) {
                    fail++;
                }
            }
            if (gen != vaultGen) {
                // Vault locked during import: roll back partial adds, never write index.
                synchronized (store) {
                    for (VaultStore.Item it : added) {
                        store.items.remove(it);
                        VaultCrypto.shred(store.encFile(it));
                    }
                }
                VaultCrypto.wipe(mk);
                runOnUiThread(() -> toast("🔒 Import cancelled by lock — nothing half-saved"));
                return;
            }
            VaultCrypto.wipe(mk);
            final int okF = ok, failF = fail, delFailF = delFail;
            runOnUiThread(() -> {
                toast("✅ " + okF + " sealed in vault"
                        + (failF > 0 ? " · ❌ " + failF + " failed" : "")
                        + (delFailF > 0 ? " · ⚠️ " + delFailF + " original(s) NOT deleted by Android" : ""));
                if (masterKey != null) showHome();
            });
        }).start();
    }

    private String queryName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int i = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (i >= 0 && c.getString(i) != null) return c.getString(i);
            }
        } catch (Exception ignored) {}
        String seg = uri.getLastPathSegment();
        return seg == null ? "file" : seg;
    }

    // ================= viewer & item actions =================
    private File decryptToCache(VaultStore.Item it, byte[] mk) throws Exception {
        File dir = new File(getCacheDir(), "view");
        //noinspection ResultOfMethodCallIgnored
        dir.mkdirs();
        String ext = "";
        int dot = it.name.lastIndexOf('.');
        if (dot > 0 && it.name.length() - dot <= 6) ext = it.name.substring(dot);
        File out = new File(dir, it.id + ext);   // opaque: no original filename in cache
        try (OutputStream os = new FileOutputStream(out)) {
            VaultCrypto.decryptToStream(store.encFile(it), os, mk);
        }
        return out;
    }

    private void openItem(VaultStore.Item it) {
        stopAudio();
        LinearLayout root = baseLayout();
        root.setGravity(Gravity.TOP);
        root.setPadding(dp(18), dp(28), dp(18), dp(14));
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        TextView back = pillButton("← Back", false);
        back.setOnClickListener(v -> { stopAudio(); shredDir(new File(getCacheDir(), "view")); showHome(); });
        header.addView(back);
        TextView name = title(it.name, 16);
        name.setGravity(Gravity.LEFT);
        name.setMaxLines(2);
        name.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams nlp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        nlp.setMargins(dp(12), 0, 0, 0);
        header.addView(name, nlp);
        root.addView(header);
        root.addView(sub(it.category() + " · " + fmtSize(it.size) + " · "
                + new SimpleDateFormat("dd MMM yyyy, hh:mm a", Locale.US)
                        .format(new Date(it.addedAt))));

        FrameLayout stage = new FrameLayout(this);
        stage.setBackground(cardBg(theme.card, theme.cardStroke, 20));
        TextView loading = sub("🔓 Decrypting…");
        stage.addView(loading, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT,
                Gravity.CENTER));
        root.addView(stage, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setPadding(0, dp(12), 0, 0);
        TextView share = pillButton("↗ Share", true);
        share.setOnClickListener(v -> shareItem(it));
        actions.addView(share, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView restore = pillButton("⤓ Restore", false);
        restore.setOnClickListener(v -> startRestore(it));
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        rlp.setMargins(dp(10), 0, dp(10), 0);
        actions.addView(restore, rlp);
        TextView del = pillButton("🗑 Delete", false);
        del.setTextColor(theme.danger);
        del.setOnClickListener(v -> confirmDelete(it));
        actions.addView(del, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(actions);
        setContentView(root);

        final byte[] mk = masterKey.clone();
        new Thread(() -> {
            try {
                if (it.category().equals("Photos")) {
                    byte[] plain = VaultCrypto.decryptToBytes(store.encFile(it), mk, 60L * 1024 * 1024);
                    BitmapFactory.Options o = new BitmapFactory.Options();
                    o.inJustDecodeBounds = true;
                    BitmapFactory.decodeByteArray(plain, 0, plain.length, o);
                    int sample = 1;
                    while (o.outWidth / sample > 1600 || o.outHeight / sample > 1600) sample *= 2;
                    o.inJustDecodeBounds = false;
                    o.inSampleSize = sample;
                    Bitmap bmp = BitmapFactory.decodeByteArray(plain, 0, plain.length, o);
                    VaultCrypto.wipe(plain);
                    runOnUiThread(() -> {
                        stage.removeAllViews();
                        ImageView iv = new ImageView(this);
                        iv.setImageBitmap(bmp);
                        iv.setScaleType(ImageView.ScaleType.FIT_CENTER);
                        stage.addView(iv, new FrameLayout.LayoutParams(
                                ViewGroup.LayoutParams.MATCH_PARENT,
                                ViewGroup.LayoutParams.MATCH_PARENT));
                    });
                } else if (it.category().equals("Videos")) {
                    File f = decryptToCache(it, mk);
                    runOnUiThread(() -> {
                        stage.removeAllViews();
                        VideoView vv = new VideoView(this);
                        MediaController mc = new MediaController(this);
                        mc.setAnchorView(vv);
                        vv.setMediaController(mc);
                        vv.setVideoPath(f.getAbsolutePath());
                        stage.addView(vv, new FrameLayout.LayoutParams(
                                ViewGroup.LayoutParams.MATCH_PARENT,
                                ViewGroup.LayoutParams.MATCH_PARENT, Gravity.CENTER));
                        vv.setOnPreparedListener(mp -> vv.start());
                    });
                } else if (it.category().equals("Audio")) {
                    File f = decryptToCache(it, mk);
                    runOnUiThread(() -> {
                        stage.removeAllViews();
                        LinearLayout box = new LinearLayout(this);
                        box.setOrientation(LinearLayout.VERTICAL);
                        box.setGravity(Gravity.CENTER);
                        box.addView(title("🎵", 72));
                        TextView playBtn = pillButton("▶ Play", true);
                        playBtn.setOnClickListener(v -> toggleAudio(f, playBtn));
                        box.addView(playBtn);
                        stage.addView(box, new FrameLayout.LayoutParams(
                                ViewGroup.LayoutParams.MATCH_PARENT,
                                ViewGroup.LayoutParams.MATCH_PARENT, Gravity.CENTER));
                    });
                } else {
                    runOnUiThread(() -> loading.setText(
                            "📄 " + it.name + "\n\nUse Restore to save a decrypted copy,\nor Share to send it."));
                }
            } catch (Exception e) {
                runOnUiThread(() -> loading.setText("❌ Decrypt failed — file may be corrupted"));
            } finally { VaultCrypto.wipe(mk); }
        }).start();
    }

    private void toggleAudio(File f, TextView btn) {
        try {
            if (audioPlayer != null && audioPlayer.isPlaying()) {
                audioPlayer.pause();
                btn.setText("▶ Play");
                return;
            }
            if (audioPlayer == null) {
                audioPlayer = new MediaPlayer();
                audioPlayer.setDataSource(f.getAbsolutePath());
                audioPlayer.prepare();
                audioPlayer.setOnCompletionListener(mp -> btn.setText("▶ Play"));
            }
            audioPlayer.start();
            btn.setText("⏸ Pause");
        } catch (Exception e) {
            toast("Audio playback failed");
        }
    }

    private void stopAudio() {
        if (audioPlayer != null) {
            try { audioPlayer.stop(); } catch (Exception ignored) {}
            audioPlayer.release();
            audioPlayer = null;
        }
    }

    private void itemMenu(VaultStore.Item it) {
        secure(new AlertDialog.Builder(this)
                .setTitle(it.name)
                .setItems(new String[]{"Open", "Share decrypted copy",
                        "Restore decrypted copy", "Delete from vault"}, (d, w) -> {
                    switch (w) {
                        case 0: openItem(it); break;
                        case 1: shareItem(it); break;
                        case 2: startRestore(it); break;
                        case 3: confirmDelete(it); break;
                    }
                })
                .create());
    }

    private void shareItem(VaultStore.Item it) {
        final byte[] mk = masterKey.clone();
        new Thread(() -> {
            try {
                File dir = new File(getCacheDir(), "share");
                //noinspection ResultOfMethodCallIgnored
                dir.mkdirs();
                String safe = it.name.replaceAll("[^A-Za-z0-9._-]", "_");
                File out = new File(dir, safe);
                try (OutputStream os = new FileOutputStream(out)) {
                    VaultCrypto.decryptToStream(store.encFile(it), os, mk);
                }
                Uri uri = Uri.parse("content://com.mirzacyberhub.grimvault.provider/" + safe);
                Intent send = new Intent(Intent.ACTION_SEND);
                send.setType(it.mime);
                send.putExtra(Intent.EXTRA_STREAM, uri);
                send.setClipData(android.content.ClipData.newUri(
                        getContentResolver(), it.name, uri));
                send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                runOnUiThread(() -> {
                    suppressAutoLock = true;
                    startActivity(Intent.createChooser(send, "Share decrypted copy"));
                });
            } catch (Exception e) {
                runOnUiThread(() -> toast("Share failed: " + e.getMessage()));
            } finally { VaultCrypto.wipe(mk); }
        }).start();
    }

    private void startRestore(VaultStore.Item it) {
        pendingRestore = it;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType(it.mime);
        intent.putExtra(Intent.EXTRA_TITLE, it.name);
        suppressAutoLock = true;
        try {
            startActivityForResult(intent, REQ_RESTORE);
        } catch (Exception e) {
            suppressAutoLock = false;
            toast("No file picker found");
        }
    }

    private void restoreTo(VaultStore.Item it, Uri dest) {
        final byte[] mk = masterKey.clone();
        new Thread(() -> {
            try (OutputStream os = getContentResolver().openOutputStream(dest)) {
                if (os == null) throw new Exception("cannot open destination");
                VaultCrypto.decryptToStream(store.encFile(it), os, mk);
                runOnUiThread(() -> toast("✅ Restored decrypted copy"));
            } catch (Exception e) {
                runOnUiThread(() -> toast("Restore failed: " + e.getMessage()));
            } finally { VaultCrypto.wipe(mk); }
        }).start();
    }

    private void confirmDelete(VaultStore.Item it) {
        secure(new AlertDialog.Builder(this)
                .setTitle("🗑 Delete forever?")
                .setMessage(it.name + "\n\nThe encrypted file will be overwritten and removed. This cannot be undone.")
                .setPositiveButton("Delete", (d, w) -> {
                    final byte[] mk = masterKey.clone();
                    final int gen = vaultGen;
                    new Thread(() -> {
                        try {
                            if (gen != vaultGen) return;
                            VaultCrypto.shred(store.encFile(it));
                            synchronized (store) {
                                store.items.remove(it);
                                if (gen == vaultGen) store.saveIndex(mk);
                            }
                            runOnUiThread(() -> { toast("🗑 Deleted"); showHome(); });
                        } catch (Exception ignored) {
                        } finally { VaultCrypto.wipe(mk); }
                    }).start();
                })
                .setNegativeButton("Cancel", null)
                .create());
    }

    // ================= themes & settings =================
    private void themePicker() {
        String[] names = new String[Theme.ALL.length];
        for (int i = 0; i < Theme.ALL.length; i++) {
            names[i] = (Theme.ALL[i] == theme ? "● " : "○ ") + Theme.ALL[i].name;
        }
        secure(new AlertDialog.Builder(this)
                .setTitle("🎨 Premium themes")
                .setItems(names, (d, w) -> {
                    theme = Theme.ALL[w];
                    try {
                        store.meta.put("theme", w);
                        store.saveMeta();
                    } catch (Exception ignored) {}
                    showHome();
                })
                .create());
    }

    private void settingsMenu() {
        boolean bio = bioEnabled();
        boolean delOrig = store.meta.optBoolean("deleteOriginal", false);
        String[] items = {
                "🔑 Change 8-digit PIN",
                bio ? "👆 Fingerprint: ON (tap to disable)" : "👆 Fingerprint: OFF (tap to enable)",
                delOrig ? "🧹 Delete original after import: ON" : "🧹 Delete original after import: OFF",
                "🕵 Intruder log",
                "🛡 Security design",
                "ℹ About GRIM VAULT"
        };
        secure(new AlertDialog.Builder(this)
                .setTitle("⚙ Settings")
                .setItems(items, (d, w) -> {
                    switch (w) {
                        case 0: pendingAfterVerify = "change"; showPinScreen(PinMode.VERIFY, null); break;
                        case 1:
                            if (bio) {
                                pendingAfterVerify = "bioOff";
                                showPinScreen(PinMode.VERIFY, null);
                            } else if (biometricStatus() == BiometricManager.BIOMETRIC_SUCCESS) {
                                enableBiometric();
                            } else {
                                toast("Enroll a fingerprint in phone Settings first");
                            }
                            break;
                        case 2:
                            try {
                                store.meta.put("deleteOriginal", !delOrig);
                                store.saveMeta();
                                toast(!delOrig
                                        ? "🧹 Originals will be deleted after import (where Android allows)"
                                        : "Originals will be kept after import");
                            } catch (Exception ignored) {}
                            break;
                        case 3: intruderLog(); break;
                        case 4: securityInfo(); break;
                        case 5: about(); break;
                    }
                })
                .create());
    }

    private void intruderLog() {
        JSONArray log = store.meta.optJSONArray("intruderLog");
        StringBuilder sb = new StringBuilder();
        if (log == null || log.length() == 0) {
            sb.append("No failed attempts recorded. 🌑");
        } else {
            SimpleDateFormat fmt = new SimpleDateFormat("dd MMM, hh:mm a", Locale.US);
            for (int i = log.length() - 1; i >= 0; i--) {
                JSONObject e = log.optJSONObject(i);
                if (e != null) {
                    sb.append("• ").append(fmt.format(new Date(e.optLong("t"))))
                      .append(" — ").append(e.optString("what")).append("\n");
                }
            }
        }
        secure(new AlertDialog.Builder(this)
                .setTitle("🕵 Intruder log")
                .setMessage(sb.toString())
                .setPositiveButton("OK", null)
                .create());
    }

    private void securityInfo() {
        secure(new AlertDialog.Builder(this)
                .setTitle("🛡 Security design")
                .setMessage(
                        "• AES-256-GCM encryption, unique key per file\n"
                        + "• Master key wrapped by 8-digit PIN (PBKDF2-HMAC-SHA256, 600,000 rounds)\n"
                        + "• Fingerprint wrap in Android Keystore hardware; new fingerprint enrolment invalidates it\n"
                        + "• 5th wrong PIN = 24h lock; lock state HMAC-signed against tampering\n"
                        + "• No internet permission, no backup, screenshots blocked, auto-lock\n"
                        + "• Filenames encrypted too — locked vault leaks nothing\n\n"
                        + "Honest limits: no app is impossible to reverse-engineer. "
                        + "Protection comes from keys that never exist inside the APK. "
                        + "Forget the PIN and fingerprint fails = data is unrecoverable, by design. "
                        + "Keep your phone lock strong and never share your PIN.")
                .setPositiveButton("Understood", null)
                .create());
    }

    private void about() {
        secure(new AlertDialog.Builder(this)
                .setTitle("🛡 GRIM VAULT v1.1")
                .setMessage("Built for Mirza Cyber Hub — Tecno Spark 20 Pro+.\n"
                        + "Secret locker for photos, videos, audio and files.\n\n"
                        + "ENGINEER THE IMPOSSIBLE ♾️")
                .setPositiveButton("OK", null)
                .create());
    }

    private void shredDir(File dir) {
        File[] files = dir.listFiles();
        if (files != null) for (File f : files) VaultCrypto.shred(f);
    }
}
