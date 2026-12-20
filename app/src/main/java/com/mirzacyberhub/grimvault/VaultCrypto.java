package com.mirzacyberhub.grimvault;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * GRIM VAULT cryptography core.
 *
 * Design (no key material ever lives in the APK):
 *  - A random 256-bit Master Key (MK) encrypts the index and wraps per-file keys.
 *  - MK copy #1: wrapped by a KEK derived from the 8-digit PIN
 *    (PBKDF2-HMAC-SHA256, 600,000 iterations, 32-byte random salt) via AES-256-GCM.
 *  - MK copy #2: wrapped by an Android Keystore AES-256 key that requires a
 *    strong biometric for every use (CryptoObject) and is invalidated when a
 *    new fingerprint is enrolled. The key never leaves secure hardware/TEE.
 *  - Every file gets its own random 256-bit key (wrapped by MK) and is stored
 *    as AES-256-GCM chunks of 256 KiB, each chunk with a unique nonce and
 *    AAD binding header + chunk index + final-chunk flag (tamper/truncation
 *    of any chunk is detected).
 *  - The failed-attempt / 24h-lock state is HMAC-SHA256 signed with a
 *    non-exportable Keystore key, so editing the meta file to reset the
 *    counter is detected and triggers the lock instead.
 */
public final class VaultCrypto {
    private VaultCrypto() {}

    public static final int PBKDF2_ITERATIONS = 600_000;
    private static final int CHUNK = 256 * 1024;
    private static final byte[] MAGIC = {'G', 'R', 'I', 'M', 'V', 'L', 'T', '1'};
    private static final String BIO_ALIAS = "grimvault_bio_wrap";
    private static final String LOCK_ALIAS = "grimvault_lock_hmac";
    private static final SecureRandom RNG = new SecureRandom();

    // ---------- helpers ----------
    public static byte[] random(int n) { byte[] b = new byte[n]; RNG.nextBytes(b); return b; }
    public static String b64(byte[] b) { return Base64.encodeToString(b, Base64.NO_WRAP); }
    public static byte[] unb64(String s) { return Base64.decode(s, Base64.NO_WRAP); }
    public static void wipe(byte[] b) { if (b != null) Arrays.fill(b, (byte) 0); }
    public static void wipe(char[] c) { if (c != null) Arrays.fill(c, '\0'); }

    public static String sha256Hex(byte[] data) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder();
            for (byte x : d) sb.append(String.format("%02x", x));
            return sb.toString();
        } catch (Exception e) { return ""; }
    }

    private static Cipher gcm(int mode, byte[] key, byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        return c;
    }

    /** AES-256-GCM encrypt small blob. Returns iv(12) || ciphertext+tag. */
    public static byte[] encryptBlob(byte[] key, byte[] plain) throws Exception {
        byte[] iv = random(12);
        byte[] ct = gcm(Cipher.ENCRYPT_MODE, key, iv).doFinal(plain);
        byte[] out = new byte[12 + ct.length];
        System.arraycopy(iv, 0, out, 0, 12);
        System.arraycopy(ct, 0, out, 12, ct.length);
        return out;
    }

    public static byte[] decryptBlob(byte[] key, byte[] blob) throws Exception {
        byte[] iv = Arrays.copyOfRange(blob, 0, 12);
        return gcm(Cipher.DECRYPT_MODE, key, iv)
                .doFinal(blob, 12, blob.length - 12);
    }

    // ---------- PIN wrap of the master key ----------
    public static byte[] deriveKek(char[] pin, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(pin, salt, PBKDF2_ITERATIONS, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
        } finally { spec.clearPassword(); }
    }

    /** Returns wrapped MK blob (iv||ct) for the given PIN + salt. */
    public static byte[] wrapWithPin(char[] pin, byte[] salt, byte[] masterKey) throws Exception {
        byte[] kek = deriveKek(pin, salt);
        try { return encryptBlob(kek, masterKey); } finally { wipe(kek); }
    }

    /** Throws AEADBadTagException if the PIN is wrong. */
    public static byte[] unwrapWithPin(char[] pin, byte[] salt, byte[] wrapped) throws Exception {
        byte[] kek = deriveKek(pin, salt);
        try { return decryptBlob(kek, wrapped); } finally { wipe(kek); }
    }

    // ---------- Biometric Keystore wrap ----------
    public static void createBioKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(BIO_ALIAS)) ks.deleteEntry(BIO_ALIAS);
        KeyGenerator gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(
                BIO_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true);
        if (Build.VERSION.SDK_INT >= 30) {
            b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        }
        gen.init(b.build());
        gen.generateKey();
    }

    public static boolean bioKeyExists() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            return ks.containsAlias(BIO_ALIAS);
        } catch (Exception e) { return false; }
    }

    public static void deleteBioKey() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(BIO_ALIAS)) ks.deleteEntry(BIO_ALIAS);
        } catch (Exception ignored) {}
    }

    /** Cipher for BiometricPrompt CryptoObject (encrypt = enrol wrap). */
    public static Cipher bioEncryptCipher() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        SecretKey key = (SecretKey) ks.getKey(BIO_ALIAS, null);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key);
        return c;
    }

    /** Cipher for BiometricPrompt CryptoObject (decrypt = unlock). */
    public static Cipher bioDecryptCipher(byte[] iv) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        SecretKey key = (SecretKey) ks.getKey(BIO_ALIAS, null);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return c;
    }

    // ---------- Lock-state HMAC (tamper-evident failed-attempt counter) ----------
    private static SecretKey lockKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (!ks.containsAlias(LOCK_ALIAS)) {
            KeyGenerator gen = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore");
            gen.init(new KeyGenParameterSpec.Builder(LOCK_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setKeySize(256).build());
            gen.generateKey();
        }
        return (SecretKey) ks.getKey(LOCK_ALIAS, null);
    }

    public static String signLockState(String state) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(lockKey());
            return b64(mac.doFinal(state.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) { return ""; }
    }

    public static boolean verifyLockState(String state, String sig) {
        if (sig == null || sig.isEmpty()) return false;
        String expected = signLockState(state);
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                sig.getBytes(StandardCharsets.UTF_8));
    }

    // ---------- Chunked file encryption ----------
    /**
     * File format:
     *  MAGIC(8) | wrappedFileKeyLen(2, BE) | wrappedFileKey | baseNonce(8) |
     *  then per chunk: ctLen(4, BE) | ciphertext+tag
     * Chunk nonce = baseNonce(8) || chunkIndex(4, BE).
     * Chunk AAD   = MAGIC || chunkIndex(4) || finalFlag(1).
     */
    public static long encryptStream(InputStream in, File outFile, byte[] masterKey) throws Exception {
        byte[] fileKey = random(32);
        byte[] wrapped = encryptBlob(masterKey, fileKey);
        byte[] baseNonce = random(8);
        long total = 0;
        try (FileOutputStream out = new FileOutputStream(outFile)) {
            out.write(MAGIC);
            out.write((wrapped.length >> 8) & 0xFF);
            out.write(wrapped.length & 0xFF);
            out.write(wrapped);
            out.write(baseNonce);
            byte[] buf = new byte[CHUNK];
            byte[] next = new byte[CHUNK];
            int curLen = readFully(in, buf);
            int index = 0;
            while (true) {
                int nextLen = (curLen == CHUNK) ? readFully(in, next) : -1;
                boolean last = nextLen <= 0;
                byte[] nonce = nonce(baseNonce, index);
                Cipher c = gcm(Cipher.ENCRYPT_MODE, fileKey, nonce);
                c.updateAAD(aad(index, last));
                byte[] ct = c.doFinal(buf, 0, Math.max(curLen, 0));
                writeInt(out, ct.length);
                out.write(ct);
                total += Math.max(curLen, 0);
                if (last) break;
                byte[] tmp = buf; buf = next; next = tmp;
                curLen = nextLen;
                index++;
            }
            out.getFD().sync();
        } finally { wipe(fileKey); }
        return total;
    }

    public static long decryptToStream(File inFile, OutputStream out, byte[] masterKey) throws Exception {
        try (FileInputStream in = new FileInputStream(inFile)) {
            byte[] magic = readN(in, 8);
            if (!Arrays.equals(magic, MAGIC)) throw new IOException("bad vault file");
            int wlen = (readByte(in) << 8) | readByte(in);
            byte[] wrapped = readN(in, wlen);
            byte[] fileKey = decryptBlob(masterKey, wrapped);
            byte[] baseNonce = readN(in, 8);
            long remaining = inFile.length() - (8 + 2 + wlen + 8);
            long total = 0;
            int index = 0;
            try {
                while (true) {
                    int ctLen = readIntOrEof(in);
                    if (ctLen < 0) throw new IOException("truncated vault file");
                    if (ctLen > CHUNK + 16) throw new IOException("corrupt chunk size");
                    byte[] ct = readN(in, ctLen);
                    remaining -= 4L + ctLen;
                    boolean last = remaining == 0;
                    if (remaining < 0) throw new IOException("corrupt vault file");
                    Cipher c = gcm(Cipher.DECRYPT_MODE, fileKey, nonce(baseNonce, index));
                    c.updateAAD(aad(index, last));
                    byte[] pt = c.doFinal(ct);
                    out.write(pt);
                    total += pt.length;
                    wipe(pt);
                    if (last) break;
                    index++;
                }
            } finally { wipe(fileKey); }
            out.flush();
            return total;
        }
    }

    public static byte[] decryptToBytes(File inFile, byte[] masterKey, long maxBytes) throws Exception {
        if (inFile.length() > maxBytes + 1024 * 1024) throw new IOException("too large for memory");
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        decryptToStream(inFile, bos, masterKey);
        return bos.toByteArray();
    }

    private static byte[] nonce(byte[] base, int index) {
        byte[] n = new byte[12];
        System.arraycopy(base, 0, n, 0, 8);
        n[8] = (byte) (index >>> 24); n[9] = (byte) (index >>> 16);
        n[10] = (byte) (index >>> 8); n[11] = (byte) index;
        return n;
    }

    private static byte[] aad(int index, boolean last) {
        byte[] a = new byte[MAGIC.length + 5];
        System.arraycopy(MAGIC, 0, a, 0, MAGIC.length);
        int o = MAGIC.length;
        a[o] = (byte) (index >>> 24); a[o + 1] = (byte) (index >>> 16);
        a[o + 2] = (byte) (index >>> 8); a[o + 3] = (byte) index;
        a[o + 4] = (byte) (last ? 1 : 0);
        return a;
    }

    private static int readFully(InputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            int r = in.read(buf, off, buf.length - off);
            if (r == -1) break;
            off += r;
        }
        return off == 0 ? -1 : off;
    }

    private static byte[] readN(InputStream in, int n) throws IOException {
        byte[] b = new byte[n];
        int off = 0;
        while (off < n) {
            int r = in.read(b, off, n - off);
            if (r == -1) throw new IOException("unexpected EOF");
            off += r;
        }
        return b;
    }

    private static int readByte(InputStream in) throws IOException {
        int r = in.read();
        if (r == -1) throw new IOException("unexpected EOF");
        return r;
    }

    private static void writeInt(OutputStream out, int v) throws IOException {
        out.write((v >>> 24) & 0xFF); out.write((v >>> 16) & 0xFF);
        out.write((v >>> 8) & 0xFF); out.write(v & 0xFF);
    }

    private static int readIntOrEof(InputStream in) throws IOException {
        int a = in.read();
        if (a == -1) return -1;
        return (a << 24) | (readByte(in) << 16) | (readByte(in) << 8) | readByte(in);
    }

    /** Best-effort overwrite then delete (flash wear-levelling limits apply). */
    public static void shred(File f) {
        try {
            if (f.exists()) {
                long len = f.length();
                try (FileOutputStream out = new FileOutputStream(f)) {
                    byte[] zeros = new byte[8192];
                    long left = len;
                    while (left > 0) {
                        int w = (int) Math.min(zeros.length, left);
                        out.write(zeros, 0, w);
                        left -= w;
                    }
                    out.getFD().sync();
                }
            }
        } catch (Exception ignored) {}
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }
}
