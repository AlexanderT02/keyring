package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
import io.github.alexandert02.keyring.metrics.MicrometerKeyringMetrics;
import io.github.alexandert02.keyring.ring.RingState;
import io.github.alexandert02.keyring.ring.RingValidator;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class MicrometerKeyringMetricsTests {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private final KeyringPropertiesGenerator generator = new KeyringPropertiesGenerator();
    private final RingValidator validator = new RingValidator(new EncryptionAlgorithms(
            List.of(EncryptionAlgorithm.aesGcm(), EncryptionAlgorithm.aesCbc())));

    @Test
    void replacesKnownKeyGaugesOnReload() {
        // Given: a registry with two loaded keys.
        MutableClock clock = new MutableClock(NOW);
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        MicrometerKeyringMetrics metrics = new MicrometerKeyringMetrics(registry, clock);
        metrics.updateKnownKeys("customer", state(Map.of(
                1, generator.secretKey(1, null, null),
                2, generator.secretKey(2, NOW.plus(Duration.ofHours(1)), null))));

        // When: the old key is removed after a reload.
        metrics.updateKnownKeys("customer", state(Map.of(2, generator.secretKey(2, null, null))));

        // Then: only the current key remains in the known-key gauge.
        assertThat(registry.find("keyring.key.known").tag("ring", "customer").meters())
                .extracting(meter -> meter.getId().getTag("key"))
                .containsExactly("2");
    }

    @Test
    void recordsCountersWithDistinctTags() {
        // Given: a registry and metrics instance.
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        MicrometerKeyringMetrics metrics = new MicrometerKeyringMetrics(registry, new MutableClock(NOW));

        // When: operations and a rejection are recorded.
        metrics.recordEncrypt("customer", 1, "aes-gcm");
        metrics.recordDecrypt("customer", 1, "aes-gcm");
        metrics.recordRejected("customer", "malformed");

        // Then: all three meters have the expected tags and counts.
        assertThat(List.of(
                registry.get("keyring.encrypt").tag("key", "1").counter().count(),
                registry.get("keyring.decrypt").tag("algorithm", "aes-gcm").counter().count(),
                registry.get("keyring.decrypt.rejected").tag("reason", "malformed").counter().count()))
                .containsExactly(1.0, 1.0, 1.0);
    }

    private RingState state(Map<Integer, KeyringProperties.Key> keys) {
        return validator.validate("customer", new KeyringProperties.Ring(false, null, keys),
                null, NOW, Duration.ofDays(7)).requireValid();
    }
}
