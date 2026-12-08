package io.github.alexandert02.keyring.crypto;

import io.github.alexandert02.keyring.ring.KeyringConfigurationException;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import static java.util.Objects.nonNull;
import static java.util.Objects.requireNonNull;

public final class EncryptionAlgorithms {

    private final Map<String, EncryptionAlgorithm> algorithms;
    private final Set<String> names;

    public EncryptionAlgorithms(Collection<EncryptionAlgorithm> provided) {
        requireNonNull(provided);
        Map<String, EncryptionAlgorithm> byName = new LinkedHashMap<>();
        for (EncryptionAlgorithm algorithm : provided) {
            EncryptionAlgorithm registered = requireNonNull(algorithm);
            String name = requireNonNull(registered.name());
            if (name.isBlank()) {
                throw new KeyringConfigurationException("Encryption algorithm names must not be blank");
            }
            if (nonNull(byName.putIfAbsent(name, registered))) {
                throw new KeyringConfigurationException("Duplicate encryption algorithm: " + name);
            }
        }
        algorithms = Collections.unmodifiableMap(byName);
        names = Collections.unmodifiableSet(new TreeSet<>(byName.keySet()));
    }

    public Optional<EncryptionAlgorithm> find(String name) {
        return Optional.ofNullable(algorithms.get(requireNonNull(name)));
    }

    public Set<String> names() {
        return names;
    }
}
