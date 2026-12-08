package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
import io.github.alexandert02.keyring.crypto.KeyringEncryptor;
import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.metrics.NoOpKeyringMetrics;
import io.github.alexandert02.keyring.ring.KeyringReloader;
import io.github.alexandert02.keyring.ring.RingSnapshot;
import io.github.alexandert02.keyring.ring.RingValidator;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class KeyringReloaderTests {

    private static final Instant START = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant SWITCH = Instant.parse("2026-01-02T00:00:00Z");

    private final KeyringPropertiesGenerator generator = new KeyringPropertiesGenerator();
    private final RingValidator validator = new RingValidator(new EncryptionAlgorithms(
            List.of(EncryptionAlgorithm.aesGcm(), EncryptionAlgorithm.aesCbc())));

    @Test
    void swapsAValidState() {
        // Given: a running ring and a source with a scheduled successor.
        MutableClock clock = new MutableClock(START);
        KeyringProperties.KeySet initial = ring(Map.of(1, generator.secretKey(1)));
        AtomicReference<Map<String, KeyringProperties.KeySet>> definitions = new AtomicReference<>(Map.of("customer", initial));
        KeyringEncryptor encryptor = encryptor(initial, clock);
        KeyringReloader reloader = reloader(encryptor, definitions, clock, new NoOpKeyringMetrics());
        definitions.set(Map.of("customer", ring(Map.of(
                1, generator.secretKey(1),
                2, generator.secretKey(2, SWITCH, null)))));

        // When: the new source is loaded and the switch time arrives.
        reloader.reload();
        clock.set(SWITCH);
        byte[] packed = Base64.getDecoder().decode(encryptor.encrypt("value"));

        // Then: the existing bean uses the successor key.
        assertThat(Byte.toUnsignedInt(packed[1])).isEqualTo(2);
    }

    @Test
    void keepsPreviousStateAfterInvalidReload() {
        // Given: a running ring and a source that changed existing key material.
        MutableClock clock = new MutableClock(START);
        KeyringProperties.KeySet initial = ring(Map.of(1, generator.secretKey(1)));
        AtomicReference<Map<String, KeyringProperties.KeySet>> definitions = new AtomicReference<>(Map.of("customer", initial));
        KeyringEncryptor encryptor = encryptor(initial, clock);
        RecordingMetrics metrics = new RecordingMetrics();
        KeyringReloader reloader = reloader(encryptor, definitions, clock, metrics);
        RingSnapshot original = encryptor.snapshot();
        definitions.set(Map.of("customer", ring(Map.of(1, generator.secretKey(2)))));

        // When: reloading validates the new source.
        boolean success = reloader.reload();

        // Then: the old state survives and the failure is recorded.
        assertThat(List.of(success, encryptor.snapshot() == original, metrics.failedReloads))
                .containsExactly(false, true, 1);
    }

    @Test
    void reportsReloadTimestampsAndOutcome() {
        // Given: a reloader with a valid initial key state.
        MutableClock clock = new MutableClock(START);
        KeyringProperties.KeySet initial = ring(Map.of(1, generator.secretKey(1)));
        AtomicReference<Map<String, KeyringProperties.KeySet>> definitions = new AtomicReference<>(Map.of("customer", initial));
        KeyringEncryptor encryptor = encryptor(initial, clock);
        KeyringReloader reloader = reloader(encryptor, definitions, clock, new NoOpKeyringMetrics());

        // When: a reload succeeds and a later reload fails.
        reloader.reload();
        clock.set(SWITCH);
        definitions.set(Map.of());
        reloader.reload();

        // Then: status retains the last success time and reports the latest attempt.
        assertThat(reloader.status()).isEqualTo(new KeyringReloader.ReloadStatus(SWITCH, START, false));
    }

    private KeyringProperties.KeySet ring(Map<Integer, KeyringProperties.KeyDefinition> keys) {
        return generator.ring(keys);
    }

    private KeyringEncryptor encryptor(KeyringProperties.KeySet ring, MutableClock clock) {
        RingSnapshot state = validator.validate("customer", ring, null, clock.instant(), Duration.ofDays(7)).requireValid();
        return new KeyringEncryptor("customer", state, clock, new NoOpKeyringMetrics(),
                CiphertextEncoding.BASE64);
    }

    private KeyringReloader reloader(KeyringEncryptor encryptor,
                                     AtomicReference<Map<String, KeyringProperties.KeySet>> definitions,
                                     MutableClock clock, KeyringMetrics metrics) {
        return new KeyringReloader(List.of(encryptor), definitions::get, validator, metrics, clock,
                Duration.ZERO, Duration.ofDays(7));
    }

    private static final class RecordingMetrics extends NoOpKeyringMetrics {
        private int failedReloads;

        @Override
        public void recordReload(boolean success) {
            if (!success) {
                failedReloads++;
            }
        }
    }
}
