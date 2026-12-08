package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
import io.github.alexandert02.keyring.ring.RingState;
import io.github.alexandert02.keyring.ring.RingValidator;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;

class RingValidatorTests {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant LATER = NOW.plus(Duration.ofHours(1));
    private static final KeyringPropertiesGenerator GENERATOR = new KeyringPropertiesGenerator();
    private final RingValidator validator = new RingValidator(new EncryptionAlgorithms(
            List.of(EncryptionAlgorithm.aesGcm(), EncryptionAlgorithm.aesCbc())));

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidConfigurations")
    void rejectsInvalidConfiguration(String description, Map<Integer, KeyringProperties.Key> keys,
                                     Duration lifetime, String expectedPath) {
        // Given: a ring that violates one validation rule.
        KeyringProperties.Ring ring = new KeyringProperties.Ring(false, lifetime, keys);

        // When: the ring is validated.
        List<String> errors = validator.validate("customer", ring, null, NOW, Duration.ofDays(7)).errors();

        // Then: the error identifies the offending property.
        assertThat(errors).anyMatch(error -> error.contains(expectedPath));
    }

    static Stream<Arguments> invalidConfigurations() {
        KeyringProperties.Key valid = GENERATOR.secretKey(1, null, null);
        KeyringProperties.Key second = GENERATOR.secretKey(2, LATER, null);
        return Stream.of(
                Arguments.of("key ID", Map.of(256, valid), null, "keys.256"),
                Arguments.of("missing material", Map.of(1, key(null, null, null, null, null, null)),
                        null, "keys.1"),
                Arguments.of("both materials", Map.of(1, key("aes-gcm", valid.secret(), "password",
                        "0011223344556677", null, null)), null, "keys.1"),
                Arguments.of("invalid Base64", Map.of(1, key("aes-gcm", "!", null, null, null, null)),
                        null, "keys.1.secret"),
                Arguments.of("short secret", Map.of(1, key("aes-gcm", "AA==", null, null, null, null)),
                        null, "keys.1.secret"),
                Arguments.of("invalid salt", Map.of(1, key("aes-gcm", null, "password", "xy", null, null)),
                        null, "keys.1.salt"),
                Arguments.of("short salt", Map.of(1, key("aes-gcm", null, "password", "0011", null, null)),
                        null, "keys.1.salt"),
                Arguments.of("unknown algorithm", Map.of(1, key("unknown", valid.secret(), null, null,
                        null, null)), null, "keys.1.algorithm"),
                Arguments.of("duplicate activation", Map.of(1, valid, 2, GENERATOR.secretKey(2, null, null)),
                        null, "keys.2.active-from"),
                Arguments.of("invalid expiry", Map.of(1, GENERATOR.secretKey(1, null, Instant.EPOCH)),
                        Duration.ofHours(1), "keys.1.decrypt-until"),
                Arguments.of("decrypt-only ring", Map.of(2, key("aes-cbc", null, "password",
                        "0011223344556677", null, null)), null, "keys.2.algorithm"),
                Arguments.of("no active key", Map.of(1, second), null, "keyring.rings.customer"),
                Arguments.of("missing lifetime", Map.of(1, GENERATOR.secretKey(1, null, LATER), 2, second),
                        null, "max-ciphertext-lifetime"),
                Arguments.of("short overlap", Map.of(1, GENERATOR.secretKey(1, null, LATER), 2, second),
                        Duration.ofHours(1), "keys.1.decrypt-until"));
    }

    @Test
    void rejectsChangedMaterialOnReload() {
        // Given: an existing key ID with a different secret in the source.
        RingState previous = validator.validate("customer", ring(Map.of(1,
                GENERATOR.secretKey(1, null, null))), null, NOW, Duration.ofDays(7)).requireValid();

        // When: the new definition is validated against the loaded state.
        List<String> errors = validator.validate("customer", ring(Map.of(1,
                GENERATOR.secretKey(2, null, null))), previous, NOW, Duration.ofDays(7)).errors();

        // Then: the changed key ID is rejected.
        assertThat(errors).anyMatch(error -> error.contains("keyring.rings.customer.keys.1"));
    }

    @Test
    void rejectsChangedAlgorithmOnReload() {
        // Given: an existing key ID whose algorithm changes in the source.
        KeyringProperties.Key original = key("aes-gcm", null, "password", "0011223344556677",
                null, null);
        RingState previous = validator.validate("customer", ring(Map.of(1, original)), null,
                NOW, Duration.ofDays(7)).requireValid();
        KeyringProperties.Key changed = key("aes-cbc", null, "password", "0011223344556677",
                null, null);

        // When: the new definition is validated against the loaded state.
        List<String> errors = validator.validate("customer", ring(Map.of(1, changed)), previous,
                NOW, Duration.ofDays(7)).errors();

        // Then: changing the algorithm of an existing ID is rejected.
        assertThat(errors).anyMatch(error -> error.contains("keyring.rings.customer.keys.1"));
    }

    @Test
    void warnsBeforeAnActiveKeyExpires() {
        // Given: a key that expires without a successor in the warning window.
        KeyringProperties.Ring ring = new KeyringProperties.Ring(false, Duration.ofHours(1),
                Map.of(1, GENERATOR.secretKey(1, null, LATER)));

        // When: the ring is validated.
        List<String> warnings = validator.validate("customer", ring, null, NOW,
                Duration.ofDays(1)).warnings();

        // Then: the impending gap is reported.
        assertThat(warnings).containsExactly("keyring.rings.customer will have no active key within warn-before");
    }

    @Test
    void warnsWhenAnUnexpiredKeyDisappears() {
        // Given: a loaded key that is absent from the source on reload.
        RingState previous = validator.validate("customer", ring(Map.of(1,
                GENERATOR.secretKey(1, null, null))), null, NOW, Duration.ofDays(7)).requireValid();

        // When: a new key replaces it in the source.
        List<String> warnings = validator.validate("customer", ring(Map.of(2,
                GENERATOR.secretKey(2, null, null))), previous, NOW, Duration.ofDays(7)).warnings();

        // Then: the old key's removal is reported.
        assertThat(warnings).anyMatch(warning -> warning.contains("keys.1 disappeared"));
    }

    private static KeyringProperties.Ring ring(Map<Integer, KeyringProperties.Key> keys) {
        return new KeyringProperties.Ring(false, null, keys);
    }

    private static KeyringProperties.Key key(String algorithm, String secret, String password, String salt,
                                             Instant activeFrom, Instant decryptUntil) {
        return new KeyringProperties.Key(algorithm, secret, password, salt, activeFrom, decryptUntil);
    }
}
