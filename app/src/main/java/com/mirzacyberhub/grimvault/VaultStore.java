package com.mirzacyberhub.grimvault;

import android.content.Context;
import android.os.SystemClock;
import android.provider.Settings;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Vault metadata + encrypted index.
 * meta.json holds only wrapped keys and settings — never a usable key.
 * The item index (names, types, sizes) is AES-256-GCM encrypted with the
 * master key, so filenames leak nothing when the vault is locked.
 */
public final class VaultStore {
    public static final int MAX_FAILS_BEFORE_LOCK = 5;      // 5th wrong try -> lock
    public static final long LOCK_DURATION_MS = 24L * 60 * 60 * 1000;

    public final File dir;          // filesDir/vault
    private final File metaFile;
    private final File indexFile;
    public JSONObject meta;

    public static final class Item {
        public String id, name, mime, encName;
        public long size, addedAt;
        public String category() {
            if (mime == null) return "Files";
            if (mime.startsWith("image/")) return "Photos";
            if (mime.startsWith("video/")) return "Videos";
            if (mime.startsWith("audio/")) return "Audio";
            return "Files";
        }
    }

    public final List<Item> items = new ArrayList<>();

    private final Context appCtx;

    public VaultStore(Context ctx) {
        appCtx = ctx.getApplicationContext();
        dir = new File(ctx.getFilesDir(), "vault");
        //noinspection ResultOfMethodCallIgnored
        dir.mkdirs();
        metaFile = new File(dir, "meta.json");
        indexFile = new File(dir, "index.enc");
    }

    public boolean isSetup() { return metaFile.exists(); }

    public void loadMeta() throws Exception {
        byte[] raw = readAll(metaFile);
        meta = new JSONObject(new String(raw, StandardCharsets.UTF_8));
    }

    public void saveMeta() throws Exception {
        // Sign the lock state every save so tampering is detectable. Fail closed.
        String sig = VaultCrypto.signLockState(lockStateString());
        if (sig == null || sig.isEmpty()) throw new Exception("lock-state signing failed");
        meta.put("lockSig", sig);
        writeAll(metaFile, meta.toString().getBytes(StandardCharsets.UTF_8));
    }

    private String lockStateString() {
        return meta.optInt("failCount", 0) + "|" + meta.optLong("lockUntilWall", 0)
                + "|" + meta.optLong("lockElapsedBase", 0) + "|" + meta.optLong("lockDuration", 0)
                + "|" + meta.optInt("lockBootCount", -1);
    }

    public int bootCount() {
        try {
            return Settings.Global.getInt(appCtx.getContentResolver(),
                    Settings.Global.BOOT_COUNT, -1);
        } catch (Exception e) { return -1; }
    }

    /** True if the phone rebooted since the lock was set (clock-forward bypass guard). */
    public boolean lockBootChanged() {
        int stored = meta.optInt("lockBootCount", -1);
        int now = bootCount();
        return stored != -1 && now != -1 && stored != now
                && meta.optLong("lockUntilWall", 0) > 0;
    }

    /** True if the stored lock state was edited outside the app. */
    public boolean lockStateTampered() {
        return !VaultCrypto.verifyLockState(lockStateString(), meta.optString("lockSig", ""));
    }

    /** Milliseconds of lock remaining (0 = not locked). Clock-change resistant. */
    public long lockRemainingMs() {
        long untilWall = meta.optLong("lockUntilWall", 0);
        if (untilWall == 0) return 0;
        long wallRemaining = untilWall - System.currentTimeMillis();
        long base = meta.optLong("lockElapsedBase", 0);
        long duration = meta.optLong("lockDuration", LOCK_DURATION_MS);
        long elapsedNow = SystemClock.elapsedRealtime();
        long monoRemaining = 0;
        if (base > 0 && elapsedNow >= base) {
            monoRemaining = duration - (elapsedNow - base);
        }
        return Math.max(0, Math.max(wallRemaining, monoRemaining));
    }

    public void applyLock() throws Exception {
        meta.put("lockUntilWall", System.currentTimeMillis() + LOCK_DURATION_MS);
        meta.put("lockElapsedBase", SystemClock.elapsedRealtime());
        meta.put("lockDuration", LOCK_DURATION_MS);
        meta.put("lockBootCount", bootCount());
        saveMeta();
    }

    public void clearLockAndFails() throws Exception {
        meta.put("failCount", 0);
        meta.put("lockUntilWall", 0);
        meta.put("lockElapsedBase", 0);
        meta.put("lockDuration", 0);
        meta.put("lockBootCount", -1);
        saveMeta();
    }

    public void logIntruder(String what) {
        try {
            JSONArray log = meta.optJSONArray("intruderLog");
            if (log == null) log = new JSONArray();
            JSONObject e = new JSONObject();
            e.put("t", System.currentTimeMillis());
            e.put("what", what);
            log.put(e);
            while (log.length() > 50) log.remove(0);
            meta.put("intruderLog", log);
        } catch (Exception ignored) {}
    }

    // ---------- encrypted index ----------
    public void loadIndex(byte[] masterKey) throws Exception {
        items.clear();
        if (!indexFile.exists()) return;
        byte[] plain = VaultCrypto.decryptBlob(masterKey, readAll(indexFile));
        JSONArray arr = new JSONArray(new String(plain, StandardCharsets.UTF_8));
        VaultCrypto.wipe(plain);
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.getJSONObject(i);
            Item it = new Item();
            it.id = o.getString("id");
            it.name = o.getString("name");
            it.mime = o.optString("mime", "application/octet-stream");
            it.encName = o.getString("enc");
            it.size = o.optLong("size", 0);
            it.addedAt = o.optLong("added", 0);
            items.add(it);
        }
    }

    public void saveIndex(byte[] masterKey) throws Exception {
        JSONArray arr = new JSONArray();
        for (Item it : items) {
            JSONObject o = new JSONObject();
            o.put("id", it.id); o.put("name", it.name); o.put("mime", it.mime);
            o.put("enc", it.encName); o.put("size", it.size); o.put("added", it.addedAt);
            arr.put(o);
        }
        byte[] plain = arr.toString().getBytes(StandardCharsets.UTF_8);
        byte[] blob = VaultCrypto.encryptBlob(masterKey, plain);
        VaultCrypto.wipe(plain);
        writeAll(indexFile, blob);
    }

    public File encFile(Item it) { return new File(dir, it.encName); }

    public long totalSize() {
        long s = 0;
        for (Item it : items) s += it.size;
        return s;
    }

    static byte[] readAll(File f) throws Exception {
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] b = new byte[(int) f.length()];
            int off = 0;
            while (off < b.length) {
                int r = in.read(b, off, b.length - off);
                if (r == -1) break;
                off += r;
            }
            return b;
        }
    }

    static void writeAll(File f, byte[] data) throws Exception {
        File tmp = new File(f.getParentFile(), f.getName() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(data);
            out.getFD().sync();
        }
        if (!tmp.renameTo(f)) {
            try (FileOutputStream out = new FileOutputStream(f)) {
                out.write(data);
                out.getFD().sync();
            }
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }
}
