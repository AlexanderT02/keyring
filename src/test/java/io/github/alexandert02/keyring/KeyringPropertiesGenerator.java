package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import org.jspecify.annotations.Nullable;

final class KeyringPropertiesGenerator {

    KeyringProperties defaultValues() {
        return new KeyringProperties(Duration.ofMinutes(5), Duration.ofDays(7), Map.of());
    }

    KeyringProperties withRings(Map<String, KeyringProperties.Ring> rings) {
        return new KeyringProperties(null, null, rings);
    }

    KeyringProperties.Ring ring(Map<Integer, KeyringProperties.Key> keys) {
        return ring(false, null, keys);
    }

    KeyringProperties.Ring ring(boolean primary, @Nullable Duration maxCiphertextLifetime,
                                Map<Integer, KeyringProperties.Key> keys) {
        return new KeyringProperties.Ring(primary, maxCiphertextLifetime, keys);
    }

    KeyringProperties.Key secretKey(int marker) {
        return secretKey(marker, null, null);
    }

    KeyringProperties.Key secretKey(int marker, @Nullable Instant activeFrom, @Nullable Instant decryptUntil) {
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte) marker);
        return new KeyringProperties.Key("aes-gcm", Base64.getEncoder().encodeToString(bytes),
                null, null, activeFrom, decryptUntil);
    }

    String secretProperty(String ring, int keyId) {
        return "keyring.rings." + ring + ".keys." + keyId + ".secret=" + secretKey(keyId).secret();
    }

    String primaryProperty(String ring) {
        return "keyring.rings." + ring + ".primary=true";
    }

    String algorithmProperty(String ring, int keyId, String algorithm) {
        return "keyring.rings." + ring + ".keys." + keyId + ".algorithm=" + algorithm;
    }
}
