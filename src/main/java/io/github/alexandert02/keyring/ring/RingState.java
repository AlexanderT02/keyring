package io.github.alexandert02.keyring.ring;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import org.jspecify.annotations.Nullable;
import org.springframework.security.crypto.encrypt.BytesEncryptor;

import static java.util.Objects.isNull;
import static java.util.Objects.nonNull;

public final class RingState {

    private final Map<Integer, Entry> byId;
    private final List<Entry> keys;
    private final List<Entry> encryptionKeys;

    RingState(Collection<Entry> entries) {
        Map<Integer, Entry> indexed = new HashMap<>();
        for (Entry entry : entries) {
            if (nonNull(indexed.putIfAbsent(entry.id(), entry))) {
                throw new IllegalArgumentException("Duplicate key ID: " + entry.id());
            }
        }
        byId = Map.copyOf(indexed);
        keys = indexed.values().stream()
                .sorted(Comparator.comparing(Entry::activeFrom).thenComparingInt(Entry::id))
                .toList();
        encryptionKeys = keys.stream().filter(key -> !key.decryptOnly()).toList();
    }

    public @Nullable Entry key(int id) {
        return byId.get(id);
    }

    public List<Entry> keys() {
        return keys;
    }

    public @Nullable Entry activeAt(Instant now) {
        for (Entry key : encryptionKeys.reversed()) {
            if (key.canEncryptAt(now)) {
                return key;
            }
        }
        return null;
    }

    public LifecycleResult validateLifecycle(String path, @Nullable RingState previous, Instant now,
                                             @Nullable Duration maxCiphertextLifetime, Duration warnBefore) {
        List<String> errors = new ArrayList<>();
        List<String> warnings = new ArrayList<>();

        validateKeyTimelines(path, errors);
        validateEncryptionCoverage(path, now, maxCiphertextLifetime, errors);
        if (hasGapWithin(now, warnBefore)) {
            warnings.add(path + " will have no active key within warn-before");
        }
        if (nonNull(previous)) {
            validateReload(path, previous, now, errors, warnings);
        }
        return new LifecycleResult(errors, warnings);
    }

    private void validateKeyTimelines(String path, List<String> errors) {
        for (int i = 0; i < keys.size(); i++) {
            Entry key = keys.get(i);
            @Nullable Instant decryptUntil = key.decryptUntil();
            if (key.id() < 0 || key.id() > 255) {
                errors.add(path + ".keys." + key.id() + " must have an ID from 0 to 255");
            }
            if (nonNull(decryptUntil) && !decryptUntil.isAfter(key.activeFrom())) {
                errors.add(path + ".keys." + key.id() + ".decrypt-until must be after active-from");
            }
            if (i > 0 && key.activeFrom().equals(keys.get(i - 1).activeFrom())) {
                errors.add(path + ".keys." + key.id() + ".active-from duplicates " + path
                        + ".keys." + keys.get(i - 1).id() + ".active-from");
            }
        }
    }

    private void validateEncryptionCoverage(String path, Instant now,
                                            @Nullable Duration maxCiphertextLifetime, List<String> errors) {
        if (keys.stream().anyMatch(key -> nonNull(key.decryptUntil()))
                && (isNull(maxCiphertextLifetime) || maxCiphertextLifetime.isNegative()
                || maxCiphertextLifetime.isZero())) {
            errors.add(path + ".max-ciphertext-lifetime must be positive when decrypt-until is set");
        }
        if (isNull(activeAt(now))) {
            errors.add(path + " has no active key");
        }
        if (encryptionKeys.isEmpty()) {
            for (Entry key : keys) {
                errors.add(path + ".keys." + key.id() + ".algorithm is decrypt-only and cannot encrypt");
            }
        }
        if (nonNull(maxCiphertextLifetime) && maxCiphertextLifetime.isPositive()) {
            for (int i = 0; i + 1 < encryptionKeys.size(); i++) {
                Entry key = encryptionKeys.get(i);
                @Nullable Instant decryptUntil = key.decryptUntil();
                if (nonNull(decryptUntil)) {
                    Instant requiredUntil = encryptionKeys.get(i + 1).activeFrom()
                            .plus(maxCiphertextLifetime);
                    if (decryptUntil.isBefore(requiredUntil)) {
                        errors.add(path + ".keys." + key.id() + ".decrypt-until must be at least "
                                + requiredUntil + " to cover max-ciphertext-lifetime");
                    }
                }
            }
        }
    }

    private boolean hasGapWithin(Instant now, Duration warnBefore) {
        Instant warningHorizon = now.plus(warnBefore);
        TreeSet<Instant> boundaries = new TreeSet<>();
        boundaries.add(now);
        boundaries.add(warningHorizon);
        for (Entry key : keys) {
            boundaries.add(key.activeFrom());
            if (nonNull(key.decryptUntil())) {
                boundaries.add(key.decryptUntil());
            }
        }
        return boundaries.stream()
                .filter(boundary -> !boundary.isBefore(now) && !boundary.isAfter(warningHorizon))
                .anyMatch(boundary -> isNull(activeAt(boundary)));
    }

    private void validateReload(String path, RingState previous, Instant now,
                                List<String> errors, List<String> warnings) {
        for (Entry current : keys) {
            @Nullable Entry old = previous.key(current.id());
            if (nonNull(old) && !old.fingerprint().equals(current.fingerprint())) {
                errors.add(path + ".keys." + current.id()
                        + " cannot change algorithm or key material on reload");
            }
        }
        for (Entry old : previous.keys()) {
            if (isNull(key(old.id())) && old.canDecryptAt(now)) {
                warnings.add(path + ".keys." + old.id() + " disappeared before decrypt-until");
            }
        }
    }

    @Override
    public String toString() {
        return "RingState[keyIds=" + byId.keySet() + "]";
    }

    public record Entry(int id, String algorithm, boolean decryptOnly, BytesEncryptor encryptor,
                        Instant activeFrom, @Nullable Instant decryptUntil, String fingerprint) {

        public boolean canEncryptAt(Instant now) {
            return !decryptOnly && !activeFrom.isAfter(now) && canDecryptAt(now);
        }

        public boolean canDecryptAt(Instant now) {
            return isNull(decryptUntil) || decryptUntil.isAfter(now);
        }

        @Override
        public String toString() {
            return "Entry[id=" + id + ", algorithm=" + algorithm + "]";
        }
    }

    public record LifecycleResult(List<String> errors, List<String> warnings) {

        public LifecycleResult {
            errors = List.copyOf(errors);
            warnings = List.copyOf(warnings);
        }
    }
}
