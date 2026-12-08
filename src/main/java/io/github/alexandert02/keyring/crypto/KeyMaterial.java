package io.github.alexandert02.keyring.crypto;

import javax.crypto.SecretKey;

/** Material used to construct an encryptor without exposing values through string representations. */
public sealed interface KeyMaterial permits KeyMaterial.Secret, KeyMaterial.Password {

    record Secret(SecretKey key) implements KeyMaterial {
        @Override
        public String toString() {
            return "Secret[redacted]";
        }
    }

    record Password(String password, String salt) implements KeyMaterial {
        @Override
        public String toString() {
            return "Password[redacted]";
        }
    }
}
