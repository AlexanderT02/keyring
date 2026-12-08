package io.github.alexandert02.keyring.ring;

import io.github.alexandert02.keyring.config.KeyringConfigurationException;
import io.github.alexandert02.keyring.config.ValidationIssue;
import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
import io.github.alexandert02.keyring.crypto.InvalidKeyMaterialException;
import io.github.alexandert02.keyring.crypto.KeyMaterial;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import org.jspecify.annotations.Nullable;
import org.springframework.security.crypto.encrypt.BytesEncryptor;

import static java.util.Objects.isNull;
import static java.util.Objects.nonNull;
import static java.util.Objects.requireNonNullElse;

public final class RingValidator {

    private final EncryptionAlgorithms algorithms;

    public RingValidator(EncryptionAlgorithms algorithms) {
        this.algorithms = algorithms;
    }

    public Result validate(String name, KeyringProperties.KeySet ring, @Nullable RingSnapshot previous,
                           Instant now, Duration warnBefore) {
        PropertyPath.RingPath path = PropertyPath.keyring().rings().ring(name);
        List<ValidationIssue> errors = new ArrayList<>();
        Map<Integer, RingSnapshot.Entry> entries = new LinkedHashMap<>();

        for (Map.Entry<Integer, KeyringProperties.KeyDefinition> definition : new TreeMap<>(ring.keys()).entrySet()) {
            int id = definition.getKey();
            PropertyPath.KeyPath keyPath = path.keys().key(id);
            KeyringProperties.KeyDefinition key = definition.getValue();
            Instant start = requireNonNullElse(key.activeFrom(), Instant.EPOCH);
            String algorithmName = key.algorithm();
            Optional<EncryptionAlgorithm> configuredAlgorithm = algorithms.find(algorithmName);
            if (configuredAlgorithm.isEmpty()) {
                errors.add(new ValidationIssue(keyPath.algorithm(),
                        "is unknown; available algorithms: " + algorithms.names()));
                continue;
            }
            EncryptionAlgorithm algorithm = configuredAlgorithm.orElseThrow();
            KeyMaterial material = material(key, keyPath, errors);
            if (isNull(material)) {
                continue;
            }
            String fingerprint = fingerprint(algorithmName, material);
            Optional<BytesEncryptor> encryptor = reusableEncryptor(previous, id, fingerprint)
                    .or(() -> createEncryptor(algorithm, material, keyPath, errors));
            if (encryptor.isEmpty()) {
                continue;
            }
            entries.put(id, new RingSnapshot.Entry(id, algorithmName, algorithm.decryptOnly(),
                    requireNonNullElse(key.ciphertextEncoding(), CiphertextEncoding.BASE64),
                    encryptor.orElseThrow(), start, key.decryptUntil(), fingerprint));
        }

        RingSnapshot snapshot = new RingSnapshot(name, ring.maxCiphertextLifetime(), entries.values());
        RingSnapshot.LifecycleResult lifecycle = snapshot.validate(previous, now, warnBefore);
        errors.addAll(lifecycle.errors());
        return new Result(errors, lifecycle.warnings(), errors.isEmpty() ? Optional.of(snapshot) : Optional.empty());
    }

    private static @Nullable KeyMaterial material(KeyringProperties.KeyDefinition key, PropertyPath.KeyPath path,
                                                  List<ValidationIssue> errors) {
        KeyringProperties.KeyDefinition.Material configured = key.material();
        PropertyPath.MaterialPath materialPath = path.material();
        String secret = configured.secret();
        String password = configured.password();
        String salt = configured.salt();
        if (nonNull(secret) && isNull(password) && isNull(salt)) {
            try {
                return new KeyMaterial.Secret(Base64.getDecoder().decode(secret));
            }
            catch (IllegalArgumentException ex) {
                errors.add(new ValidationIssue(materialPath.secret(), "must be valid Base64"));
                return null;
            }
        }
        if (isNull(secret) && nonNull(password) && nonNull(salt)) {
            try {
                byte[] decoded = HexFormat.of().parseHex(salt);
                if (decoded.length < 8) {
                    errors.add(new ValidationIssue(materialPath.salt(),
                            "must contain at least 8 bytes of hex"));
                    return null;
                }
                return new KeyMaterial.Password(password, salt);
            }
            catch (IllegalArgumentException ex) {
                errors.add(new ValidationIssue(materialPath.salt(), "must be valid hex"));
                return null;
            }
        }
        errors.add(new ValidationIssue(materialPath, "must have either secret or password and salt"));
        return null;
    }

    private static Optional<BytesEncryptor> createEncryptor(EncryptionAlgorithm algorithm, KeyMaterial material,
                                                            PropertyPath.KeyPath path, List<ValidationIssue> errors) {
        try {
            return Optional.of(algorithm.create(material));
        }
        catch (InvalidKeyMaterialException ex) {
            errors.add(new ValidationIssue(materialPath(path, material), ex.getMessage()));
        }
        catch (RuntimeException ex) {
            // Other exception messages may contain key material.
            errors.add(new ValidationIssue(path.algorithm(), "cannot use the configured key material"));
        }
        return Optional.empty();
    }

    /** Reuses an unchanged key's encryptor, so expensive key derivation does not run on every reload. */
    private static Optional<BytesEncryptor> reusableEncryptor(@Nullable RingSnapshot previous, int id,
                                                              String fingerprint) {
        return Optional.ofNullable(previous)
                .flatMap(snapshot -> snapshot.findKey(id))
                .filter(entry -> entry.fingerprint().equals(fingerprint))
                .map(RingSnapshot.Entry::encryptor);
    }

    private static PropertyPath materialPath(PropertyPath.KeyPath path, KeyMaterial material) {
        return switch (material) {
            case KeyMaterial.Secret _ -> path.material().secret();
            case KeyMaterial.Password _ -> path.material().password();
        };
    }

    private static String fingerprint(String algorithm, KeyMaterial material) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(algorithm.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            switch (material) {
                case KeyMaterial.Secret(var key) -> digest.update(key);
                case KeyMaterial.Password(var password, var salt) -> {
                    digest.update(password.getBytes(StandardCharsets.UTF_8));
                    digest.update((byte) 0);
                    digest.update(HexFormat.of().parseHex(salt));
                }
            }
            return HexFormat.of().formatHex(digest.digest());
        }
        catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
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
