package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
import io.github.alexandert02.keyring.ring.RingSnapshot;
import io.github.alexandert02.keyring.ring.RingValidator;
import io.github.alexandert02.keyring.ring.ValidationIssue;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;
import static java.util.Objects.requireNonNullElse;

class RingValidatorTests {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant LATER = NOW.plus(Duration.ofHours(1));
    private static final KeyringPropertiesGenerator GENERATOR = new KeyringPropertiesGenerator();
    private final RingValidator validator = new RingValidator(new EncryptionAlgorithms(
            List.of(EncryptionAlgorithm.aesGcm(), EncryptionAlgorithm.aesCbc())));

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidConfigurations")
    void rejectsInvalidConfiguration(String description, Map<Integer, KeyringProperties.KeyDefinition> keys,
                                     Duration lifetime, PropertyPath expectedPath) {
        // Given: a ring that violates one validation rule.
        KeyringProperties.KeySet ring = GENERATOR.ring(false, lifetime, keys);

        // When: the ring is validated.
        List<ValidationIssue> errors = validator.validate("customer", ring, null, NOW, Duration.ofDays(7)).errors();

        // Then: the error identifies the offending property.
        assertThat(errors).anyMatch(error -> error.path().equals(expectedPath));
    }

    static Stream<Arguments> invalidConfigurations() {
        KeyringProperties.KeyDefinition valid = GENERATOR.secretKey(1);
        KeyringProperties.KeyDefinition second = GENERATOR.secretKey(2, LATER, null);
        return Stream.of(
                Arguments.of("key ID", Map.of(256, valid), null, PropertyPath.keyring("customer").key(256)),
                Arguments.of("missing material", Map.of(1, key(null, null, null, null, null, null)),
                        null, PropertyPath.keyring("customer").key(1).material()),
                Arguments.of("both materials", Map.of(1, key("aes-gcm", valid.material().secret(), "password",
                        "0011223344556677", null, null)), null, PropertyPath.keyring("customer").key(1).material()),
                Arguments.of("invalid Base64", Map.of(1, key("aes-gcm", "!", null, null, null, null)),
                        null, PropertyPath.keyring("customer").key(1).material().secret()),
                Arguments.of("short secret", Map.of(1, key("aes-gcm", "AA==", null, null, null, null)),
                        null, PropertyPath.keyring("customer").key(1).material().secret()),
                Arguments.of("invalid salt", Map.of(1, key("aes-gcm", null, "password", "xy", null, null)),
                        null, PropertyPath.keyring("customer").key(1).material().salt()),
                Arguments.of("short salt", Map.of(1, key("aes-gcm", null, "password", "0011", null, null)),
                        null, PropertyPath.keyring("customer").key(1).material().salt()),
                Arguments.of("unknown algorithm", Map.of(1, key("unknown", valid.material().secret(), null, null,
                        null, null)), null, PropertyPath.keyring("customer").key(1).algorithm()),
                Arguments.of("duplicate activation", Map.of(1, valid, 2, GENERATOR.secretKey(2)),
                        null, PropertyPath.keyring("customer").key(2).activeFrom()),
                Arguments.of("invalid expiry", Map.of(1, GENERATOR.secretKey(1, null, Instant.EPOCH)),
                        Duration.ofHours(1), PropertyPath.keyring("customer").key(1).decryptUntil()),
                Arguments.of("decrypt-only ring", Map.of(2, key("aes-cbc", null, "password",
                        "0011223344556677", null, null)), null,
                        PropertyPath.keyring("customer").key(2).algorithm()),
                Arguments.of("no active key", Map.of(1, second), null, PropertyPath.keyring("customer")),
                Arguments.of("missing lifetime", Map.of(1, GENERATOR.secretKey(1, null, LATER), 2, second),
                        null, PropertyPath.keyring("customer").maxCiphertextLifetime()),
                Arguments.of("short overlap", Map.of(1, GENERATOR.secretKey(1, null, LATER), 2, second),
                        Duration.ofHours(1), PropertyPath.keyring("customer").key(1).decryptUntil()));
    }

    @Test
    void rejectsChangedMaterialOnReload() {
        // Given: an existing key ID with a different secret in the source.
        RingSnapshot previous = validator.validate("customer", ring(Map.of(1,
                GENERATOR.secretKey(1))), null, NOW, Duration.ofDays(7)).requireValid();

        // When: the new definition is validated against the loaded state.
        List<ValidationIssue> errors = validator.validate("customer", ring(Map.of(1,
                GENERATOR.secretKey(2))), previous, NOW, Duration.ofDays(7)).errors();

        // Then: the changed key ID is rejected.
        assertThat(errors).anyMatch(error -> error.path().value()
                .contains(PropertyPath.keyring("customer").key(1).toString()));
    }

    @Test
    void rejectsChangedAlgorithmOnReload() {
        // Given: an existing key ID whose algorithm changes in the source.
        KeyringProperties.KeyDefinition original = key("aes-gcm", null, "password", "0011223344556677",
                null, null);
        RingSnapshot previous = validator.validate("customer", ring(Map.of(1, original)), null,
                NOW, Duration.ofDays(7)).requireValid();
        KeyringProperties.KeyDefinition changed = key("aes-cbc", null, "password", "0011223344556677",
                null, null);

        // When: the new definition is validated against the loaded state.
        List<ValidationIssue> errors = validator.validate("customer", ring(Map.of(1, changed)), previous,
                NOW, Duration.ofDays(7)).errors();

        // Then: changing the algorithm of an existing ID is rejected.
        assertThat(errors).anyMatch(error -> error.path().value()
                .contains(PropertyPath.keyring("customer").key(1).toString()));
    }

    @Test
    void warnsBeforeAnActiveKeyExpires() {
        // Given: a key that expires without a successor in the warning window.
        KeyringProperties.KeySet ring = GENERATOR.ring(false, Duration.ofHours(1),
                Map.of(1, GENERATOR.secretKey(1, null, LATER)));

        // When: the ring is validated.
        List<ValidationIssue> warnings = validator.validate("customer", ring, null, NOW,
                Duration.ofDays(1)).warnings();

        // Then: the impending gap is reported.
        assertThat(warnings).containsExactly(new ValidationIssue(PropertyPath.keyring("customer"),
                "will have no active key within warn-before"));
    }

    @Test
    void warnsWhenAnUnexpiredKeyDisappears() {
        // Given: a loaded key that is absent from the source on reload.
        RingSnapshot previous = validator.validate("customer", ring(Map.of(1,
                GENERATOR.secretKey(1))), null, NOW, Duration.ofDays(7)).requireValid();

        // When: a new key replaces it in the source.
        List<ValidationIssue> warnings = validator.validate("customer", ring(Map.of(2,
                GENERATOR.secretKey(2))), previous, NOW, Duration.ofDays(7)).warnings();

        // Then: the old key's removal is reported.
        assertThat(warnings).containsExactly(new ValidationIssue(PropertyPath.keyring("customer").key(1),
                "disappeared before decrypt-until"));
    }

    private static KeyringProperties.KeySet ring(Map<Integer, KeyringProperties.KeyDefinition> keys) {
        return GENERATOR.ring(keys);
    }

    private static KeyringProperties.KeyDefinition key(@Nullable String algorithm, @Nullable String secret,
                                                       @Nullable String password, @Nullable String salt,
                                                       @Nullable Instant activeFrom, @Nullable Instant decryptUntil) {
        return new KeyringProperties.KeyDefinition(requireNonNullElse(algorithm, "aes-gcm"),
                new KeyringProperties.KeyDefinition.Material(secret, password, salt), activeFrom, decryptUntil);
    }
}
