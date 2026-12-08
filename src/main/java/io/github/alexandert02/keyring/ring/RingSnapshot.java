package io.github.alexandert02.keyring.ring;

import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.SequencedMap;
import org.jspecify.annotations.Nullable;
import org.springframework.security.crypto.encrypt.BytesEncryptor;

import static java.util.Objects.isNull;
import static java.util.Objects.nonNull;

/** An immutable, validated set of keys of one ring, ordered by activation time. */
public final class RingSnapshot {

    private final PropertyPath.RingPath path;
    private final @Nullable Duration maxCiphertextLifetime;
    private final SequencedMap<Integer, Entry> keys;

    RingSnapshot(String name, @Nullable Duration maxCiphertextLifetime, Collection<Entry> entries) {
        path = PropertyPath.keyring().rings().ring(name);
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

    PropertyPath.RingPath path() {
        return path;
    }

    @Nullable Duration maxCiphertextLifetime() {
        return maxCiphertextLifetime;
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

    @Override
    public String toString() {
        return "RingSnapshot[keyIds=" + keys.keySet() + "]";
    }

    public record Entry(int id, String algorithm, boolean decryptOnly, CiphertextEncoding ciphertextEncoding,
                        BytesEncryptor encryptor,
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
}
