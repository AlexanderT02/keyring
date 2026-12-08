package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.crypto.CiphertextEncoding;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.jspecify.annotations.Nullable;

import static java.util.Objects.nonNull;
import static java.util.Objects.requireNonNullElse;

final class KeyringPropertiesGenerator {

    KeyringProperties defaultValues() {
        return new KeyringProperties(Duration.ofMinutes(5), Duration.ofDays(7), Map.of());
    }

    Builder builder() {
        return new Builder();
    }

    KeyringProperties.KeySet ring(Map<Integer, KeyringProperties.KeyDefinition> keys) {
        return ring(false, null, keys);
    }

    KeyringProperties.KeySet ring(boolean primary, @Nullable Duration maxCiphertextLifetime,
                                Map<Integer, KeyringProperties.KeyDefinition> keys) {
        return new KeyringProperties.KeySet(primary, maxCiphertextLifetime, keys);
    }

    KeyringProperties.KeyDefinition secretKey(int marker) {
        return secretKey(marker, null, null);
    }

    KeyringProperties.KeyDefinition secretKey(int marker, @Nullable Instant activeFrom, @Nullable Instant decryptUntil) {
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte) marker);
        return new KeyringProperties.KeyDefinition("aes-gcm",
                new KeyringProperties.KeyDefinition.Material(Base64.getEncoder().encodeToString(bytes), null, null),
                CiphertextEncoding.BASE64, activeFrom, decryptUntil);
    }

    final class Builder {

        private final Map<String, RingBuilder> rings = new LinkedHashMap<>();
        Builder ring(String name, Consumer<RingBuilder> configure) {
            RingBuilder ring = new RingBuilder();
            configure.accept(ring);
            rings.put(name, ring);
            return this;
        }

        KeyringProperties build() {
            Map<String, KeyringProperties.KeySet> builtRings = new LinkedHashMap<>();
            rings.forEach((name, ring) -> builtRings.put(name, ring.build()));
            KeyringProperties defaults = defaultValues();
            return new KeyringProperties(defaults.reloadInterval(), defaults.warnBefore(), builtRings);
        }

        String[] propertyValues() {
            List<String> values = new ArrayList<>();
            rings.forEach((name, builder) -> {
                KeyringProperties.KeySet ring = builder.build();
                PropertyPath.RingPath ringPath = PropertyPath.keyring().rings().ring(name);
                values.add(ringPath.primary() + "=" + ring.primary());
                addIfPresent(values, ringPath.maxCiphertextLifetime(), ring.maxCiphertextLifetime());
                ring.keys().forEach((id, key) -> {
                    PropertyPath.KeyPath keyPath = ringPath.keys().key(id);
                    addIfPresent(values, keyPath.algorithm(), key.algorithm());
                    if (key.ciphertextEncoding() != CiphertextEncoding.BASE64) {
                        addIfPresent(values, keyPath.ciphertextEncoding(), key.ciphertextEncoding().name()
                                .toLowerCase(java.util.Locale.ROOT).replace('_', '-'));
                    }
                    addIfPresent(values, keyPath.material().secret(), key.material().secret());
                    addIfPresent(values, keyPath.material().password(), key.material().password());
                    addIfPresent(values, keyPath.material().salt(), key.material().salt());
                    addIfPresent(values, keyPath.activeFrom(), key.activeFrom());
                    addIfPresent(values, keyPath.decryptUntil(), key.decryptUntil());
                });
            });
            return values.toArray(String[]::new);
        }

        private void addIfPresent(List<String> values, PropertyPath path, @Nullable Object value) {
            if (nonNull(value)) {
                values.add(path + "=" + value);
            }
        }
    }

    final class RingBuilder {

        private boolean primary;
        private @Nullable Duration maxCiphertextLifetime;
        private final Map<Integer, KeyringProperties.KeyDefinition> keys = new LinkedHashMap<>();

        RingBuilder primary() {
            primary = true;
            return this;
        }

        RingBuilder maxCiphertextLifetime(Duration lifetime) {
            maxCiphertextLifetime = lifetime;
            return this;
        }

        RingBuilder secretKey(int id) {
            return key(id, key -> key.secret(id));
        }

        RingBuilder key(int id, Consumer<KeyBuilder> configure) {
            KeyBuilder key = new KeyBuilder();
            configure.accept(key);
            return key(id, key.build());
        }

        RingBuilder key(int id, KeyringProperties.KeyDefinition key) {
            keys.put(id, key);
            return this;
        }

        KeyringProperties.KeySet build() {
            return new KeyringProperties.KeySet(primary, maxCiphertextLifetime, keys);
        }
    }

    final class KeyBuilder {

        private @Nullable String algorithm;
        private @Nullable String secret;
        private @Nullable String password;
        private @Nullable String salt;
        private @Nullable Instant activeFrom;
        private @Nullable Instant decryptUntil;
        private CiphertextEncoding ciphertextEncoding = CiphertextEncoding.BASE64;

        KeyBuilder algorithm(String value) {
            algorithm = value;
            return this;
        }

        KeyBuilder ciphertextEncoding(CiphertextEncoding value) {
            ciphertextEncoding = value;
            return this;
        }

        KeyBuilder secret(int marker) {
            return secret(secretKey(marker).material().secret());
        }

        KeyBuilder secret(String value) {
            secret = value;
            return this;
        }

        KeyBuilder password(String value) {
            password = value;
            return this;
        }

        KeyBuilder salt(String value) {
            salt = value;
            return this;
        }

        KeyBuilder activeFrom(Instant value) {
            activeFrom = value;
            return this;
        }

        KeyBuilder decryptUntil(Instant value) {
            decryptUntil = value;
            return this;
        }

        KeyringProperties.KeyDefinition build() {
            return new KeyringProperties.KeyDefinition(requireNonNullElse(algorithm, "aes-gcm"),
                    new KeyringProperties.KeyDefinition.Material(secret, password, salt), ciphertextEncoding,
                    activeFrom, decryptUntil);
        }
    }
}
