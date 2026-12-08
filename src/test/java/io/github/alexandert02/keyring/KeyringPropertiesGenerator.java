package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

final class KeyringPropertiesGenerator {

    KeyringProperties defaultValues() {
        return new KeyringProperties(Duration.ofMinutes(5), Duration.ofDays(7), Map.of());
    }

    KeyringProperties.Key secretKey(int marker, Instant activeFrom, Instant decryptUntil) {
        byte[] bytes = new byte[32];
        java.util.Arrays.fill(bytes, (byte) marker);
        return new KeyringProperties.Key("aes-gcm", Base64.getEncoder().encodeToString(bytes),
                null, null, activeFrom, decryptUntil);
    }
}
