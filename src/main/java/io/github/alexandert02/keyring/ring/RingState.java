package io.github.alexandert02.keyring.ring;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.springframework.security.crypto.encrypt.BytesEncryptor;

public final class RingState {

    private final Map<Integer, Entry> keys;

    public RingState(Map<Integer, Entry> keys) {
        this.keys = Map.copyOf(keys);
    }

    public @Nullable Entry key(int id) {
        return keys.get(id);
    }

    public List<Entry> entries() {
        return List.copyOf(keys.values());
    }

    public @Nullable Entry activeAt(Instant now) {
        return keys.values().stream()
                .filter(key -> !key.decryptOnly())
                .filter(key -> !key.activeFrom().isAfter(now))
                .filter(key -> Objects.isNull(key.decryptUntil()) || key.decryptUntil().isAfter(now))
                .max(Comparator.comparing(Entry::activeFrom))
                .orElse(null);
    }

    public List<Entry> orderedKeys() {
        return keys.values().stream().sorted(Comparator.comparing(Entry::activeFrom)).toList();
    }

    @Override
    public String toString() {
        return "RingState[keyIds=" + keys.keySet() + "]";
    }

    public record Entry(int id, String algorithm, boolean decryptOnly, BytesEncryptor encryptor,
                        Instant activeFrom, @Nullable Instant decryptUntil, String fingerprint) {

        @Override
        public String toString() {
            return "Entry[id=" + id + ", algorithm=" + algorithm + "]";
        }
    }
}
