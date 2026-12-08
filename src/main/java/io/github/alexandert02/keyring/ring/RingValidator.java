package io.github.alexandert02.keyring.ring;

import io.github.alexandert02.keyring.config.KeyringConfigurationException;
import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.config.KeyringProperties.KeyDefinition;
import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.config.ValidationIssue;
import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
import io.github.alexandert02.keyring.crypto.InvalidKeyMaterialException;
import io.github.alexandert02.keyring.crypto.KeyMaterial;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import org.jspecify.annotations.Nullable;
import org.springframework.security.crypto.encrypt.BytesEncryptor;

import static java.util.Objects.isNull;
import static java.util.Objects.nonNull;
import static java.util.Objects.requireNonNullElse;

/**
 * Turns the configuration of one ring into a validated {@link RingSnapshot}.
 *
 * <p>Validation runs in two phases:
 * <ol>
 *     <li><b>Keys:</b> each key definition is checked on its own. Its algorithm must exist, its material must be
 *     well-formed, and the algorithm must accept the material. Valid keys become snapshot entries.</li>
 *     <li><b>Ring:</b> the entries are checked together, for example for an active key, overlapping lifetimes, and
 *     unchanged keys compared with the {@code previous} snapshot (see {@link RingLifecycleRules}).</li>
 * </ol>
 * All problems are collected instead of stopping at the first one, so a single run reports everything to fix.
 */
public final class RingValidator {

    private static final int MIN_SALT_BYTES = 8;

    private final EncryptionAlgorithms algorithms;

    public RingValidator(EncryptionAlgorithms algorithms) {
        this.algorithms = algorithms;
    }

    public Result validate(String name, KeyringProperties.KeySet ring, @Nullable RingSnapshot previous,
                           Instant now, Duration warnBefore) {
        PropertyPath.RingPath path = PropertyPath.keyring().rings().ring(name);
        List<ValidationIssue> errors = new ArrayList<>();

        // Phase 1: validate each key on its own.
        List<RingSnapshot.Entry> entries = new ArrayList<>();
        new TreeMap<>(ring.keys()).forEach((id, key) ->
                entry(id, key, path.keys().key(id), previous, errors).ifPresent(entries::add));

        // Phase 2: validate the keys together as a ring.
        RingSnapshot snapshot = new RingSnapshot(name, ring.maxCiphertextLifetime(), entries);
        RingLifecycleRules.Result lifecycle = RingLifecycleRules.check(snapshot, previous, now, warnBefore);
        errors.addAll(lifecycle.errors());

        return new Result(errors, lifecycle.warnings(), errors.isEmpty() ? Optional.of(snapshot) : Optional.empty());
    }

    private Optional<RingSnapshot.Entry> entry(int id, KeyDefinition key, PropertyPath.KeyPath path,
                                               @Nullable RingSnapshot previous, List<ValidationIssue> errors) {
        Optional<EncryptionAlgorithm> algorithm = algorithm(key.algorithm(), path, errors);
        Optional<KeyMaterial> material = material(key.material(), path.material(), errors);
        if (algorithm.isEmpty() || material.isEmpty()) {
            return Optional.empty();
        }
        String fingerprint = KeyFingerprint.of(key.algorithm(), material.get());
        return encryptor(algorithm.get(), material.get(), fingerprint, id, path, previous, errors)
                .map(encryptor -> new RingSnapshot.Entry(id, key.algorithm(), algorithm.get().decryptOnly(),
                        requireNonNullElse(key.ciphertextEncoding(), CiphertextEncoding.BASE64), encryptor,
                        requireNonNullElse(key.activeFrom(), Instant.EPOCH), key.decryptUntil(), fingerprint));
    }

    /** Step 1: the configured algorithm must be registered. */
    private Optional<EncryptionAlgorithm> algorithm(String name, PropertyPath.KeyPath path,
                                                    List<ValidationIssue> errors) {
        Optional<EncryptionAlgorithm> algorithm = algorithms.find(name);
        if (algorithm.isEmpty()) {
            errors.add(new ValidationIssue(path.algorithm(), "is unknown; available algorithms: " + algorithms.names()));
        }
        return algorithm;
    }

    /** Step 2: exactly one kind of material must be configured, and it must be well-formed. */
    private static Optional<KeyMaterial> material(KeyDefinition.Material configured, PropertyPath.MaterialPath path,
                                                  List<ValidationIssue> errors) {
        String secret = configured.secret();
        String password = configured.password();
        String salt = configured.salt();
        if (nonNull(secret) && isNull(password) && isNull(salt)) {
            return secret(secret, path, errors);
        }
        if (isNull(secret) && nonNull(password) && nonNull(salt)) {
            return password(password, salt, path, errors);
        }
        errors.add(new ValidationIssue(path, "must have either secret or password and salt"));
        return Optional.empty();
    }

    private static Optional<KeyMaterial> secret(String secret, PropertyPath.MaterialPath path,
                                                List<ValidationIssue> errors) {
        try {
            return Optional.of(new KeyMaterial.Secret(Base64.getDecoder().decode(secret)));
        }
        catch (IllegalArgumentException ex) {
            errors.add(new ValidationIssue(path.secret(), "must be valid Base64"));
            return Optional.empty();
        }
    }

    private static Optional<KeyMaterial> password(String password, String salt, PropertyPath.MaterialPath path,
                                                  List<ValidationIssue> errors) {
        byte[] decodedSalt;
        try {
            decodedSalt = HexFormat.of().parseHex(salt);
        }
        catch (IllegalArgumentException ex) {
            errors.add(new ValidationIssue(path.salt(), "must be valid hex"));
            return Optional.empty();
        }
        if (decodedSalt.length < MIN_SALT_BYTES) {
            errors.add(new ValidationIssue(path.salt(), "must contain at least " + MIN_SALT_BYTES + " bytes of hex"));
            return Optional.empty();
        }
        return Optional.of(new KeyMaterial.Password(password, salt));
    }

    /**
     * Step 3: the algorithm must accept the material. An unchanged key reuses its encryptor from the previous
     * snapshot, so expensive key derivation does not run on every reload.
     */
    private static Optional<BytesEncryptor> encryptor(EncryptionAlgorithm algorithm, KeyMaterial material,
                                                      String fingerprint, int id, PropertyPath.KeyPath path,
                                                      @Nullable RingSnapshot previous, List<ValidationIssue> errors) {
        Optional<BytesEncryptor> unchanged = Optional.ofNullable(previous)
                .flatMap(snapshot -> snapshot.findKey(id))
                .filter(entry -> entry.fingerprint().equals(fingerprint))
                .map(RingSnapshot.Entry::encryptor);
        if (unchanged.isPresent()) {
            return unchanged;
        }
        try {
            return Optional.of(algorithm.create(material));
        }
        catch (InvalidKeyMaterialException ex) {
            PropertyPath materialPath = switch (material) {
                case KeyMaterial.Secret _ -> path.material().secret();
                case KeyMaterial.Password _ -> path.material().password();
            };
            errors.add(new ValidationIssue(materialPath, ex.getMessage()));
        }
        catch (RuntimeException ex) {
            // Other exception messages may contain key material.
            errors.add(new ValidationIssue(path.algorithm(), "cannot use the configured key material"));
        }
        return Optional.empty();
    }

    public record Result(List<ValidationIssue> errors, List<ValidationIssue> warnings,
                         Optional<RingSnapshot> snapshot) {

        public Result {
            errors = List.copyOf(errors);
            warnings = List.copyOf(warnings);
            if (errors.isEmpty() != snapshot.isPresent()) {
                throw new IllegalArgumentException("A snapshot must be present exactly when validation succeeds");
            }
        }

        public RingSnapshot requireValid() {
            return snapshot.orElseThrow(() -> new KeyringConfigurationException(errors));
        }
    }
}
