package io.github.alexandert02.keyring.ring;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SequencedMap;
import java.util.TreeSet;
import org.jspecify.annotations.Nullable;
import org.springframework.security.crypto.encrypt.BytesEncryptor;

import static java.util.Objects.isNull;
import static java.util.Objects.nonNull;

public final class RingSnapshot {

    private final String path;
    private final @Nullable Duration maxCiphertextLifetime;
    private final SequencedMap<Integer, Entry> keys;

    RingSnapshot(String name, @Nullable Duration maxCiphertextLifetime, Collection<Entry> entries) {
        path = "keyring.rings." + name;
        this.maxCiphertextLifetime = maxCiphertextLifetime;
        Map<Integer, Entry> indexed = new HashMap<>();
        for (Entry entry : entries) {
            if (nonNull(indexed.putIfAbsent(entry.id(), entry))) {
                throw new IllegalArgumentException("Duplicate key ID: " + entry.id());
            }
        }
        SequencedMap<Integer, Entry> ordered = new LinkedHashMap<>();
        indexed.values().stream()
                .sorted(Comparator.comparing(Entry::activeFrom).thenComparingInt(Entry::id))
                .forEach(entry -> ordered.put(entry.id(), entry));
        keys = Collections.unmodifiableSequencedMap(ordered);
    }

    public Optional<Entry> findKey(int id) {
        return Optional.ofNullable(keys.get(id));
    }

    public Collection<Entry> keys() {
        return keys.values();
    }

    public Optional<Entry> activeKeyAt(Instant now) {
        for (Entry key : keys.reversed().values()) {
            if (key.canEncryptAt(now)) {
                return Optional.of(key);
            }
        }
        return Optional.empty();
    }

    LifecycleResult validate(@Nullable RingSnapshot previous, Instant now, Duration warnBefore) {
        List<String> errors = new ArrayList<>();
        List<String> warnings = new ArrayList<>();

        validateKeyTimelines(errors);
        validateEncryptionCoverage(now, errors);
        if (hasGapWithin(now, warnBefore)) {
            warnings.add(path + " will have no active key within warn-before");
        }
        if (nonNull(previous)) {
            validateReload(previous, now, errors, warnings);
        }
        return new LifecycleResult(errors, warnings);
    }

    private void validateKeyTimelines(List<String> errors) {
        @Nullable Entry previous = null;
        for (Entry key : keys.values()) {
            Instant decryptUntil = key.decryptUntil();
            if (key.id() < 0 || key.id() > 255) {
                errors.add(path + ".keys." + key.id() + " must have an ID from 0 to 255");
            }
            if (nonNull(decryptUntil) && !decryptUntil.isAfter(key.activeFrom())) {
                errors.add(path + ".keys." + key.id() + ".decrypt-until must be after active-from");
            }
            if (nonNull(previous) && key.activeFrom().equals(previous.activeFrom())) {
                errors.add(path + ".keys." + key.id() + ".active-from duplicates " + path
                        + ".keys." + previous.id() + ".active-from");
            }
            previous = key;
        }
    }

    private void validateEncryptionCoverage(Instant now, List<String> errors) {
        if (keys.values().stream().anyMatch(key -> nonNull(key.decryptUntil()))
                && (isNull(maxCiphertextLifetime) || maxCiphertextLifetime.isNegative()
                || maxCiphertextLifetime.isZero())) {
            errors.add(path + ".max-ciphertext-lifetime must be positive when decrypt-until is set");
        }
        if (activeKeyAt(now).isEmpty()) {
            errors.add(path + " has no active key");
        }
        if (keys.values().stream().allMatch(Entry::decryptOnly)) {
            for (Entry key : keys.values()) {
                errors.add(path + ".keys." + key.id() + ".algorithm is decrypt-only and cannot encrypt");
            }
        }
        if (nonNull(maxCiphertextLifetime) && maxCiphertextLifetime.isPositive()) {
            @Nullable Entry previous = null;
            for (Entry key : keys.values()) {
                if (key.decryptOnly()) {
                    continue;
                }
                Instant decryptUntil = nonNull(previous) ? previous.decryptUntil() : null;
                if (nonNull(previous) && nonNull(decryptUntil)) {
                    Instant requiredUntil = key.activeFrom().plus(maxCiphertextLifetime);
                    if (decryptUntil.isBefore(requiredUntil)) {
                        errors.add(path + ".keys." + previous.id() + ".decrypt-until must be at least "
                                + requiredUntil + " to cover max-ciphertext-lifetime");
                    }
                }
                previous = key;
            }
        }
    }

    private boolean hasGapWithin(Instant now, Duration warnBefore) {
        Instant warningHorizon = now.plus(warnBefore);
        TreeSet<Instant> boundaries = new TreeSet<>();
        boundaries.add(now);
        boundaries.add(warningHorizon);
        for (Entry key : keys.values()) {
            boundaries.add(key.activeFrom());
            if (nonNull(key.decryptUntil())) {
                boundaries.add(key.decryptUntil());
            }
        }
        return boundaries.stream()
                .filter(boundary -> !boundary.isBefore(now) && !boundary.isAfter(warningHorizon))
                .anyMatch(boundary -> activeKeyAt(boundary).isEmpty());
    }

    private void validateReload(RingSnapshot previous, Instant now,
                                List<String> errors, List<String> warnings) {
        for (Entry current : keys.values()) {
            if (previous.findKey(current.id())
                    .filter(old -> !old.fingerprint().equals(current.fingerprint())).isPresent()) {
                errors.add(path + ".keys." + current.id()
                        + " cannot change algorithm or key material on reload");
            }
        }
        for (Entry old : previous.keys()) {
            if (findKey(old.id()).isEmpty() && old.canDecryptAt(now)) {
                warnings.add(path + ".keys." + old.id() + " disappeared before decrypt-until");
            }
        }
    }

    @Override
    public String toString() {
        return "RingSnapshot[keyIds=" + keys.keySet() + "]";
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
