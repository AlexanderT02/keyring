package io.github.alexandert02.keyring.ring;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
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
import java.util.Objects;
import java.util.TreeSet;
import javax.crypto.spec.SecretKeySpec;
import org.jspecify.annotations.Nullable;

public final class RingValidator {

    private final EncryptionAlgorithms algorithms;

    public RingValidator(EncryptionAlgorithms algorithms) {
        this.algorithms = algorithms;
    }

    public Result validate(String name, KeyringProperties.Ring ring, @Nullable RingState previous,
                           Instant now, Duration warnBefore) {
        String path = "keyring.rings." + name;
        List<String> errors = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        Map<Integer, RingState.Entry> entries = new LinkedHashMap<>();
        Map<Instant, Integer> starts = new LinkedHashMap<>();

        for (Map.Entry<Integer, KeyringProperties.Key> definition : ring.keys().entrySet()) {
            int id = definition.getKey();
            String keyPath = path + ".keys." + id;
            KeyringProperties.Key key = definition.getValue();
            if (id < 0 || id > 255) {
                errors.add(keyPath + " must have an ID from 0 to 255");
                continue;
            }
            Instant start = Objects.requireNonNullElse(key.activeFrom(), Instant.EPOCH);
            if (Objects.nonNull(key.decryptUntil()) && !key.decryptUntil().isAfter(start)) {
                errors.add(keyPath + ".decrypt-until must be after active-from");
            }
            Integer duplicate = starts.putIfAbsent(start, id);
            if (Objects.nonNull(duplicate)) {
                errors.add(keyPath + ".active-from duplicates " + path + ".keys." + duplicate + ".active-from");
            }
            String algorithmName = Objects.requireNonNullElse(key.algorithm(), "aes-gcm");
            EncryptionAlgorithm algorithm = algorithms.get(algorithmName);
            if (Objects.isNull(algorithm)) {
                errors.add(keyPath + ".algorithm is unknown; available algorithms: " + algorithms.names());
                continue;
            }
            KeyMaterial material = material(key, keyPath, errors);
            if (Objects.isNull(material)) {
                continue;
            }
            String fingerprint = fingerprint(algorithmName, material);
            if (Objects.nonNull(previous) && previous.keys().containsKey(id)
                    && !previous.keys().get(id).fingerprint().equals(fingerprint)) {
                errors.add(keyPath + " cannot change algorithm or key material on reload");
            }
            try {
                entries.put(id, new RingState.Entry(id, algorithmName, algorithm.decryptOnly(),
                        algorithm.create(material), start, key.decryptUntil(), fingerprint));
            }
            catch (RuntimeException ex) {
                errors.add(keyPath + ".algorithm cannot use the configured key material");
            }
        }

        if (ring.keys().values().stream().anyMatch(key -> Objects.nonNull(key.decryptUntil()))) {
            if (Objects.isNull(ring.maxCiphertextLifetime()) || ring.maxCiphertextLifetime().isNegative()
                    || ring.maxCiphertextLifetime().isZero()) {
                errors.add(path + ".max-ciphertext-lifetime must be positive when decrypt-until is set");
            }
        }

        RingState state = new RingState(entries);
        if (Objects.isNull(state.activeAt(now))) {
            errors.add(path + " has no active key");
        }

        List<RingState.Entry> ordered = state.orderedKeys();
        for (int i = 0; i < ordered.size(); i++) {
            RingState.Entry key = ordered.get(i);
            if (i + 1 < ordered.size() && Objects.nonNull(key.decryptUntil())
                    && Objects.nonNull(ring.maxCiphertextLifetime())) {
                Instant requiredUntil = ordered.get(i + 1).activeFrom().plus(ring.maxCiphertextLifetime());
                if (key.decryptUntil().isBefore(requiredUntil)) {
                    errors.add(path + ".keys." + key.id() + ".decrypt-until must be at least "
                            + requiredUntil + " to cover max-ciphertext-lifetime");
                }
            }
        }

        TreeSet<Instant> boundaries = new TreeSet<>();
        boundaries.add(now);
        boundaries.add(now.plus(warnBefore));
        for (RingState.Entry entry : ordered) {
            boundaries.add(entry.activeFrom());
            if (Objects.nonNull(entry.decryptUntil())) {
                boundaries.add(entry.decryptUntil());
            }
        }
        for (Instant boundary : boundaries) {
            RingState.Entry active = state.activeAt(boundary);
            if (Objects.nonNull(active) && active.decryptOnly()) {
                errors.add(path + ".keys." + active.id() + ".algorithm is decrypt-only and would become active");
            }
            if (!boundary.isBefore(now) && !boundary.isAfter(now.plus(warnBefore)) && Objects.isNull(active)) {
                warnings.add(path + " will have no active key within warn-before");
            }
        }

        if (Objects.nonNull(previous)) {
            for (RingState.Entry old : previous.keys().values()) {
                if (!entries.containsKey(old.id()) && (Objects.isNull(old.decryptUntil())
                        || old.decryptUntil().isAfter(now))) {
                    warnings.add(path + ".keys." + old.id() + " disappeared before decrypt-until");
                }
            }
        }
        return new Result(List.copyOf(errors), List.copyOf(warnings), state);
    }

    private static @Nullable KeyMaterial material(KeyringProperties.Key key, String path, List<String> errors) {
        boolean hasSecret = Objects.nonNull(key.secret());
        boolean hasPassword = Objects.nonNull(key.password());
        boolean hasSalt = Objects.nonNull(key.salt());
        if (hasSecret == (hasPassword || hasSalt) || hasPassword != hasSalt) {
            errors.add(path + " must have either secret or password and salt");
            return null;
        }
        if (hasSecret) {
            try {
                byte[] decoded = Base64.getDecoder().decode(key.secret());
                if (decoded.length != 32) {
                    errors.add(path + ".secret must decode to exactly 32 bytes");
                    return null;
                }
                return new KeyMaterial.Secret(new SecretKeySpec(decoded, "AES"));
            }
            catch (IllegalArgumentException ex) {
                errors.add(path + ".secret must be valid Base64");
                return null;
            }
        }
        try {
            byte[] decoded = HexFormat.of().parseHex(key.salt());
            if (decoded.length < 8) {
                errors.add(path + ".salt must contain at least 8 bytes of hex");
                return null;
            }
            return new KeyMaterial.Password(key.password(), key.salt());
        }
        catch (IllegalArgumentException ex) {
            errors.add(path + ".salt must be valid hex");
            return null;
        }
    }

    private static String fingerprint(String algorithm, KeyMaterial material) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(algorithm.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            switch (material) {
                case KeyMaterial.Secret secret -> digest.update(secret.key().getEncoded());
                case KeyMaterial.Password password -> {
                    digest.update(password.password().getBytes(StandardCharsets.UTF_8));
                    digest.update((byte) 0);
                    digest.update(HexFormat.of().parseHex(password.salt()));
                }
            }
            return HexFormat.of().formatHex(digest.digest());
        }
        catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }

    public record Result(List<String> errors, List<String> warnings, RingState state) {

        public RingState requireValid() {
            if (!errors.isEmpty()) {
                throw new KeyringConfigurationException(String.join("; ", errors));
            }
            return state;
        }
    }
}
