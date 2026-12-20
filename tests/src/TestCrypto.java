import com.mirzacyberhub.grimvault.VaultCrypto;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public class TestCrypto {
    static int passed = 0, failed = 0;
    static void check(String name, boolean ok) {
        System.out.println((ok ? "PASS " : "FAIL ") + name);
        if (ok) passed++; else failed++;
    }
    public static void main(String[] a) throws Exception {
        byte[] mk = VaultCrypto.random(32);
        byte[] salt = VaultCrypto.random(32);

        // PIN wrap roundtrip + wrong PIN rejection (PBKDF2 600k)
        long t0 = System.currentTimeMillis();
        byte[] wrapped = VaultCrypto.wrapWithPin("84729163".toCharArray(), salt, mk);
        byte[] back = VaultCrypto.unwrapWithPin("84729163".toCharArray(), salt, wrapped);
        check("pin wrap roundtrip", Arrays.equals(mk, back));
        System.out.println("pbkdf2 wrap+unwrap ms=" + (System.currentTimeMillis() - t0));
        boolean wrongRejected = false;
        try { VaultCrypto.unwrapWithPin("84729164".toCharArray(), salt, wrapped); }
        catch (Exception e) { wrongRejected = true; }
        check("wrong pin rejected", wrongRejected);

        // blob roundtrip + tamper
        byte[] blob = VaultCrypto.encryptBlob(mk, "secret index".getBytes("UTF-8"));
        check("blob roundtrip", "secret index".equals(
                new String(VaultCrypto.decryptBlob(mk, blob), "UTF-8")));
        blob[blob.length - 1] ^= 1;
        boolean tamper = false;
        try { VaultCrypto.decryptBlob(mk, blob); } catch (Exception e) { tamper = true; }
        check("blob tamper detected", tamper);

        // file roundtrips: empty, small, exact chunk, multi-chunk (1.3MB)
        int[] sizes = {0, 1, 1000, 256 * 1024, 256 * 1024 + 1, 1300 * 1024};
        for (int size : sizes) {
            byte[] data = VaultCrypto.random(size);
            File enc = File.createTempFile("gvx", ".enc");
            long n = VaultCrypto.encryptStream(new ByteArrayInputStream(data), enc, mk);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            long m = VaultCrypto.decryptToStream(enc, out, mk);
            check("file roundtrip " + size, n == size && m == size
                    && Arrays.equals(data, out.toByteArray()));
            // plaintext must not appear in ciphertext file
            byte[] raw = Files.readAllBytes(enc.toPath());
            boolean leaks = size >= 64 && contains(raw, Arrays.copyOf(data, 64));
            check("no plaintext leak " + size, !leaks);
            enc.delete();
        }

        // chunk tamper + truncation + wrong master key
        byte[] data = VaultCrypto.random(600 * 1024);
        File enc = File.createTempFile("gvx", ".enc");
        VaultCrypto.encryptStream(new ByteArrayInputStream(data), enc, mk);
        byte[] raw = Files.readAllBytes(enc.toPath());
        byte[] tampered = raw.clone(); tampered[tampered.length - 10] ^= 1;
        File f2 = File.createTempFile("gvx", ".enc"); Files.write(f2.toPath(), tampered);
        boolean t2 = false;
        try { VaultCrypto.decryptToStream(f2, new ByteArrayOutputStream(), mk); }
        catch (Exception e) { t2 = true; }
        check("chunk tamper detected", t2);

        File f3 = File.createTempFile("gvx", ".enc");
        Files.write(f3.toPath(), Arrays.copyOf(raw, raw.length - 100));
        boolean t3 = false;
        try { VaultCrypto.decryptToStream(f3, new ByteArrayOutputStream(), mk); }
        catch (Exception e) { t3 = true; }
        check("truncation detected", t3);

        boolean t4 = false;
        try { VaultCrypto.decryptToStream(enc, new ByteArrayOutputStream(), VaultCrypto.random(32)); }
        catch (Exception e) { t4 = true; }
        check("wrong master key rejected", t4);

        // same plaintext twice -> different ciphertext (random keys/nonces)
        File e1 = File.createTempFile("gvx", ".enc"), e2 = File.createTempFile("gvx", ".enc");
        VaultCrypto.encryptStream(new ByteArrayInputStream(data), e1, mk);
        VaultCrypto.encryptStream(new ByteArrayInputStream(data), e2, mk);
        check("ciphertext randomized", !Arrays.equals(
                Files.readAllBytes(e1.toPath()), Files.readAllBytes(e2.toPath())));

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
    static boolean contains(byte[] hay, byte[] needle) {
        outer:
        for (int i = 0; i <= hay.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++)
                if (hay[i + j] != needle[j]) continue outer;
            return true;
        }
        return false;
    }
}
