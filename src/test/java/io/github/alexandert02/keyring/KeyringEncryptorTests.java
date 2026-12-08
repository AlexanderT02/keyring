package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
import io.github.alexandert02.keyring.crypto.InvalidCiphertextException;
import io.github.alexandert02.keyring.crypto.KeyringEncryptor;
import io.github.alexandert02.keyring.metrics.NoOpKeyringMetrics;
import io.github.alexandert02.keyring.ring.RingState;
import io.github.alexandert02.keyring.ring.RingValidator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class KeyringEncryptorTests {

    private static final Instant START = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant SWITCH = Instant.parse("2026-01-02T00:00:00Z");

    private final KeyringPropertiesGenerator generator = new KeyringPropertiesGenerator();
    private final RingValidator validator = new RingValidator(new EncryptionAlgorithms(
            List.of(EncryptionAlgorithm.aesGcm(), EncryptionAlgorithm.aesCbc())));

    @Test
    void roundTripsTextWithSecret() {
        // Given: a ring with one active secret key.
        MutableClock clock = new MutableClock(START);
        KeyringEncryptor encryptor = encryptor(clock, Map.of(1, generator.secretKey(1, null, null)), null);
        String expected = "token value";

        // When: text is encrypted and then decrypted.
        String actual = encryptor.decrypt(encryptor.encrypt(expected));

        // Then: the original text is recovered.
        assertThat(actual).isEqualTo(expected);
    }

    @Test
    void switchesKeyExactlyAtActiveFrom() {
        // Given: a future key is loaded in advance.
        MutableClock clock = new MutableClock(START);
        KeyringEncryptor encryptor = encryptor(clock, Map.of(
                1, generator.secretKey(1, null, null),
                2, generator.secretKey(2, SWITCH, null)), null);

        // When: the clock reaches the activation time.
        clock.set(SWITCH);
        byte[] packed = Base64.getUrlDecoder().decode(encryptor.encrypt("value"));

        // Then: encryption uses the new key ID.
        assertThat(Byte.toUnsignedInt(packed[1])).isEqualTo(2);
    }

    @Test
    void rejectsExpiredKey() {
        // Given: a ciphertext encrypted before rotation.
        MutableClock clock = new MutableClock(START);
        KeyringEncryptor encryptor = encryptor(clock, Map.of(
                1, generator.secretKey(1, null, SWITCH.plus(Duration.ofDays(1))),
                2, generator.secretKey(2, SWITCH, null)), Duration.ofDays(1));
        String ciphertext = encryptor.encrypt("value");

        // When: the old key reaches decrypt-until.
        clock.set(SWITCH.plus(Duration.ofDays(1)));

        // Then: its ciphertext is rejected with the expired-key reason.
        assertThatThrownBy(() -> encryptor.decrypt(ciphertext))
                .isInstanceOf(InvalidCiphertextException.class)
                .extracting("reason")
                .isEqualTo("expired_key");
    }

    @Test
    void roundTripsBytes() {
        // Given: a ring with one active secret key.
        MutableClock clock = new MutableClock(START);
        KeyringEncryptor encryptor = encryptor(clock, Map.of(1, generator.secretKey(1, null, null)), null);
        byte[] expected = "bytes".getBytes(StandardCharsets.UTF_8);

        // When: bytes are encrypted and decrypted.
        byte[] actual = encryptor.decrypt(encryptor.encrypt(expected));

        // Then: the original bytes are recovered.
        assertThat(actual).isEqualTo(expected);
    }

    private KeyringEncryptor encryptor(MutableClock clock, Map<Integer, KeyringProperties.Key> keys,
                                       Duration lifetime) {
        RingState state = validator.validate("customer", new KeyringProperties.Ring(true, lifetime, keys),
                null, clock.instant(), Duration.ofDays(7)).requireValid();
        return new KeyringEncryptor("customer", state, clock, new NoOpKeyringMetrics());
    }
}
