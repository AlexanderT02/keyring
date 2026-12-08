package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
import io.github.alexandert02.keyring.crypto.KeyringEncryptor;
import io.github.alexandert02.keyring.metrics.NoOpKeyringMetrics;
import io.github.alexandert02.keyring.health.KeyringHealthIndicator;
import io.github.alexandert02.keyring.ring.KeyringReloader;
import io.github.alexandert02.keyring.ring.RingValidator;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class KeyringHealthIndicatorTests {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");

    @Test
    void reportsLocalReloadAndActiveKeyState() {
        // Given: a ring loaded in this instance and an unused scheduled reloader.
        var clock = new MutableClock(NOW);
        var generator = new KeyringPropertiesGenerator();
        var state = new RingValidator(new EncryptionAlgorithms(
                List.of(EncryptionAlgorithm.aesGcm(), EncryptionAlgorithm.aesCbc())))
                .validate("customer", generator.ring(Map.of(3, generator.secretKey(3))),
                        null, NOW, Duration.ofDays(7)).requireValid();
        var encryptor = new KeyringEncryptor("customer", state, clock, new NoOpKeyringMetrics());
        var reloader = new KeyringReloader(List.of(encryptor), Map::of,
                new RingValidator(new EncryptionAlgorithms(
                        List.of(EncryptionAlgorithm.aesGcm(), EncryptionAlgorithm.aesCbc()))),
                new NoOpKeyringMetrics(), clock, Duration.ZERO, Duration.ofDays(7));

        // When: this instance reports health.
        var health = new KeyringHealthIndicator(List.of(encryptor), reloader, clock).health();

        // Then: status identifies its last loaded state and active key.
        assertThat(health.getDetails()).containsEntry("lastSuccessfulReload", NOW)
                .containsEntry("activeKeys", Map.of("customer", 3))
                .doesNotContainKeys("lastReloadAttempt", "lastReloadSuccessful");
    }
}
