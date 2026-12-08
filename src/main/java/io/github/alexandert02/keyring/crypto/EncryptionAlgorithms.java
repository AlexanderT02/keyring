package io.github.alexandert02.keyring.crypto;

import io.github.alexandert02.keyring.ring.KeyringConfigurationException;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

import static java.util.Objects.nonNull;

public final class EncryptionAlgorithms {

    private final Map<String, EncryptionAlgorithm> algorithms;

    public EncryptionAlgorithms(Collection<EncryptionAlgorithm> provided) {
        Map<String, EncryptionAlgorithm> byName = new LinkedHashMap<>();
        for (EncryptionAlgorithm algorithm : provided) {
            if (nonNull(byName.putIfAbsent(algorithm.name(), algorithm))) {
                throw new KeyringConfigurationException("Duplicate encryption algorithm: " + algorithm.name());
            }
        }
        algorithms = Map.copyOf(byName);
    }

    public @Nullable EncryptionAlgorithm get(String name) {
        return algorithms.get(name);
    }

    public Set<String> names() {
        return algorithms.keySet();
    }
}
