package io.github.alexandert02.keyring.crypto;

import java.security.MessageDigest;
import java.util.Arrays;

import static java.util.Objects.requireNonNull;

/** Material used to construct an encryptor without exposing values through string representations. */
public sealed interface KeyMaterial permits KeyMaterial.Secret, KeyMaterial.Password {

    /** Raw secret key bytes. Each {@link EncryptionAlgorithm} decides which key lengths it accepts. */
    record Secret(byte[] key) implements KeyMaterial {

        public Secret {
            key = requireNonNull(key).clone();
        }

        @Override
        public byte[] key() {
            return key.clone();
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Secret secret && MessageDigest.isEqual(key, secret.key);
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(key);
        }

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
