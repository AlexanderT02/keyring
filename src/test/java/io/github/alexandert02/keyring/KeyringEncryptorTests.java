package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.Ciphertext;
import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
import io.github.alexandert02.keyring.crypto.InvalidCiphertextException;
import io.github.alexandert02.keyring.crypto.KeyringEncryptor;
import io.github.alexandert02.keyring.crypto.KeyMaterial;
import io.github.alexandert02.keyring.metrics.NoOpKeyringMetrics;
import io.github.alexandert02.keyring.ring.RingSnapshot;
import io.github.alexandert02.keyring.ring.RingValidator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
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
        KeyringEncryptor encryptor = encryptor(clock, Map.of(1, generator.secretKey(1)), null);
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
                1, generator.secretKey(1),
                2, generator.secretKey(2, SWITCH, null)), null);

        // When: the clock reaches the activation time.
        clock.set(SWITCH);
        Ciphertext ciphertext = Ciphertext.decode(encryptor.encrypt("value").getBytes(StandardCharsets.US_ASCII));

        // Then: encryption uses the new key ID.
        assertThat(ciphertext.keyId()).isEqualTo(2);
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
        KeyringEncryptor encryptor = encryptor(clock, Map.of(1, generator.secretKey(1)), null);
        byte[] expected = "bytes".getBytes(StandardCharsets.UTF_8);

        // When: bytes are encrypted and decrypted.
        byte[] actual = encryptor.decrypt(encryptor.encrypt(expected));

        // Then: the original bytes are recovered.
        assertThat(actual).isEqualTo(expected);
    }

    @Test
    void emitsStandardBase64ByDefault() {
        // Given: an encryptor using the default ciphertext encoding.
        KeyringEncryptor encryptor = encryptor(new MutableClock(START),
                Map.of(1, generator.secretKey(1)), null);

        // When: a value is encrypted.
        byte[] ciphertext = encryptor.encrypt(new byte[0]);

        // Then: the output declares standard Base64 directly.
        assertThat(new String(ciphertext, StandardCharsets.US_ASCII)).startsWith("b64:");
    }

    @Test
    void decodesCiphertextWithTheSelectedEncoding() {
        // Given: a Base64URL value containing URL-specific alphabet characters.
        byte[] ciphertext = "-_8".getBytes(StandardCharsets.US_ASCII);

        // When: it is decoded for decryption.
        byte[] actual = CiphertextEncoding.BASE64_URL.decode(ciphertext);

        // Then: Base64URL decoding follows the selected enum value.
        assertThat(actual).containsExactly((byte) 0xfb, (byte) 0xff);
    }

    @Test
    void roundTripsWithConfiguredBase64UrlEncoding() {
        // Given: an encryptor configured to use Base64URL for its wire format.
        KeyringEncryptor encryptor = encryptor(new MutableClock(START),
                Map.of(1, keyWithEncoding(1, CiphertextEncoding.BASE64_URL)), null);

        // When: ciphertext is encrypted and decrypted with that configuration.
        String actual = encryptor.decrypt(encryptor.encrypt("token value"));

        // Then: the configured codec handles both directions.
        assertThat(actual).isEqualTo("token value");
    }

    @Test
    void rejectsCiphertextUsingAnUnconfiguredEncoding() {
        // Given: ciphertext represented with the Base64URL alphabet.
        byte[] ciphertext = "-_8".getBytes(StandardCharsets.US_ASCII);

        // When: standard Base64 is configured.
        // Then: the wrong wire format is rejected instead of guessed.
        assertThatThrownBy(() -> CiphertextEncoding.BASE64.decode(ciphertext))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void selectsLatestNonExpiredKey() {
        // Given: a newer key that expires while an older key remains decryptable.
        MutableClock clock = new MutableClock(START);
        KeyringEncryptor encryptor = encryptor(clock, Map.of(
                1, generator.secretKey(1),
                2, generator.secretKey(2, SWITCH, SWITCH.plus(Duration.ofHours(1)))), Duration.ofHours(1));

        // When: encryption happens after the newer key expires.
        clock.set(SWITCH.plus(Duration.ofHours(1)));
        Ciphertext ciphertext = Ciphertext.decode(encryptor.encrypt("value").getBytes(StandardCharsets.US_ASCII));

        // Then: the ring selects the latest key that is still eligible.
        assertThat(ciphertext.keyId()).isEqualTo(1);
    }

    @Test
    void decryptsOldKeyBeforeExpiry() {
        // Given: ciphertext created before the successor becomes active.
        MutableClock clock = new MutableClock(START);
        KeyringEncryptor encryptor = encryptor(clock, Map.of(
                1, generator.secretKey(1, null, SWITCH.plus(Duration.ofHours(1))),
                2, generator.secretKey(2, SWITCH, null)), Duration.ofHours(1));
        String ciphertext = encryptor.encrypt("old value");

        // When: decryption happens after the switch but before decrypt-until.
        clock.set(SWITCH.plus(Duration.ofMinutes(30)));
        String actual = encryptor.decrypt(ciphertext);

        // Then: the old ciphertext remains readable.
        assertThat(actual).isEqualTo("old value");
    }

    @Test
    void rejectsCiphertextAfterKeyRemoval() {
        // Given: ciphertext made with a key that is later removed.
        MutableClock clock = new MutableClock(START);
        KeyringEncryptor encryptor = encryptor(clock, Map.of(1, generator.secretKey(1)), null);
        String ciphertext = encryptor.encrypt("value");
        encryptor.replaceSnapshot(encryptor(clock, Map.of(2, generator.secretKey(2)), null).snapshot());

        // When: the ciphertext is decrypted after the key is gone.
        // Then: the key is reported as unknown.
        assertThatThrownBy(() -> encryptor.decrypt(ciphertext))
                .isInstanceOf(InvalidCiphertextException.class)
                .extracting("reason")
                .isEqualTo("unknown_key");
    }

    @Test
    void roundTripsTextWithPasswordAndSalt() {
        // Given: a GCM key derived from a password and salt.
        MutableClock clock = new MutableClock(START);
        KeyringProperties.KeyDefinition key = new KeyringProperties.KeyDefinition("aes-gcm",
                new KeyringProperties.KeyDefinition.Material(null, "password",
                        "00112233445566778899aabbccddeeff"), CiphertextEncoding.BASE64, null, null);
        KeyringEncryptor encryptor = encryptor(clock, Map.of(1, key), null);

        // When: text is encrypted and decrypted.
        String actual = encryptor.decrypt(encryptor.encrypt("password value"));

        // Then: the original text is recovered.
        assertThat(actual).isEqualTo("password value");
    }

    @Test
    void decryptsLegacyCbcAlongsideActiveGcm() {
        // Given: a decrypt-only CBC key and an active GCM key in the same ring.
        MutableClock clock = new MutableClock(START);
        String salt = "00112233445566778899aabbccddeeff";
        KeyringProperties.KeyDefinition legacy = new KeyringProperties.KeyDefinition("aes-cbc",
                new KeyringProperties.KeyDefinition.Material(null, "password", salt),
                CiphertextEncoding.BASE64, START.plus(Duration.ofDays(1)), null);
        KeyringEncryptor encryptor = encryptor(clock, Map.of(
                1, generator.secretKey(1), 2, legacy), null);
        byte[] encrypted = EncryptionAlgorithm.aesCbc().create(new KeyMaterial.Password("password", salt))
                .encrypt("legacy".getBytes(StandardCharsets.UTF_8));
        byte[] packed = new byte[encrypted.length + 2];
        packed[0] = 1;
        packed[1] = 2;
        System.arraycopy(encrypted, 0, packed, 2, encrypted.length);

        // When: the CBC ciphertext is decrypted before its active-from.
        String actual = encryptor.decrypt(Base64.getUrlEncoder().withoutPadding().encodeToString(packed));

        // Then: the legacy value is recovered.
        assertThat(actual).isEqualTo("legacy");
    }

    @ParameterizedTest
    @CsvSource({"'', malformed", "!, malformed", "AgEBAQ, unknown_version", "AQMBAQ, unknown_key"})
    void rejectsMalformedOrUnknownCiphertext(String ciphertext, String expectedReason) {
        // Given: a ring with one active key.
        KeyringEncryptor encryptor = encryptor(new MutableClock(START),
                Map.of(1, generator.secretKey(1)), null);

        // When: an invalid ciphertext is decrypted.
        // Then: its specific rejection reason is reported.
        assertThatThrownBy(() -> encryptor.decrypt(ciphertext))
                .isInstanceOf(InvalidCiphertextException.class)
                .extracting("reason")
                .isEqualTo(expectedReason);
    }

    @Test
    void rejectsTamperedCiphertext() {
        // Given: a valid encrypted value with an altered authentication tag.
        KeyringEncryptor encryptor = encryptor(new MutableClock(START),
                Map.of(1, generator.secretKey(1)), null);
        Ciphertext original = Ciphertext.decode(encryptor.encrypt("value".getBytes(StandardCharsets.UTF_8)));
        byte[] encrypted = original.encryptedBytes();
        encrypted[encrypted.length - 1] ^= 1;
        byte[] ciphertext = new Ciphertext(original.encoding(), original.keyId(), encrypted).encode();

        // When: the altered value is decrypted.
        // Then: authentication fails.
        assertThatThrownBy(() -> encryptor.decrypt(ciphertext))
                .isInstanceOf(InvalidCiphertextException.class)
                .extracting("reason")
                .isEqualTo("authentication_failed");
    }

    private KeyringEncryptor encryptor(MutableClock clock, Map<Integer, KeyringProperties.KeyDefinition> keys,
                                       Duration lifetime) {
        RingSnapshot state = validator.validate("customer", generator.ring(true, lifetime, keys),
                null, clock.instant(), Duration.ofDays(7)).requireValid();
        return new KeyringEncryptor("customer", state, clock, new NoOpKeyringMetrics());
    }

    private KeyringProperties.KeyDefinition keyWithEncoding(int marker, CiphertextEncoding encoding) {
        KeyringProperties.KeyDefinition key = generator.secretKey(marker);
        return new KeyringProperties.KeyDefinition(key.algorithm(), key.material(), encoding,
                key.activeFrom(), key.decryptUntil());
    }
}
