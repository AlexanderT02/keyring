package io.github.alexandert02.keyring.ring;

import io.github.alexandert02.keyring.crypto.KeyMaterial;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Identifies a key's algorithm and material without keeping the material itself. Reloads compare fingerprints to
 * detect changed keys and to reuse encryptors of unchanged ones.
 */
final class KeyFingerprint {

    private KeyFingerprint() {
    }

    static String of(String algorithm, KeyMaterial material) {
        MessageDigest digest = sha256();
        digest.update(algorithm.getBytes(StandardCharsets.UTF_8));
        digest.update((byte) 0);
        switch (material) {
            case KeyMaterial.Secret(var key) -> digest.update(key);
            case KeyMaterial.Password(var password, var salt) -> {
                digest.update(password.getBytes(StandardCharsets.UTF_8));
                digest.update((byte) 0);
                digest.update(HexFormat.of().parseHex(salt));
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        }
        catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }
}
