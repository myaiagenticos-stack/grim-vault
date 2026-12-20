package android.security.keystore;
import java.security.spec.AlgorithmParameterSpec;
public class KeyGenParameterSpec implements AlgorithmParameterSpec {
    public static class Builder {
        public Builder(String alias, int purposes) {}
        public Builder setBlockModes(String... m) { return this; }
        public Builder setEncryptionPaddings(String... p) { return this; }
        public Builder setKeySize(int s) { return this; }
        public Builder setUserAuthenticationRequired(boolean b) { return this; }
        public Builder setInvalidatedByBiometricEnrollment(boolean b) { return this; }
        public Builder setUserAuthenticationParameters(int t, int type) { return this; }
        public KeyGenParameterSpec build() { return new KeyGenParameterSpec(); }
    }
}
