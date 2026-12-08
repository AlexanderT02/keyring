package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;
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

final class KeyringPropertiesGenerator {

    KeyringProperties defaultValues() {
        return new KeyringProperties(Duration.ofMinutes(5), Duration.ofDays(7), CiphertextEncoding.BASE64, Map.of());
    }

    Builder builder() {
        return new Builder();
    }

    KeyringProperties.Ring ring(Map<Integer, KeyringProperties.Key> keys) {
        return ring(false, null, keys);
    }

    KeyringProperties.Ring ring(boolean primary, @Nullable Duration maxCiphertextLifetime,
                                Map<Integer, KeyringProperties.Key> keys) {
        return new KeyringProperties.Ring(primary, maxCiphertextLifetime, keys);
    }

    KeyringProperties.Key secretKey(int marker) {
        return secretKey(marker, null, null);
    }

    KeyringProperties.Key secretKey(int marker, @Nullable Instant activeFrom, @Nullable Instant decryptUntil) {
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte) marker);
        return new KeyringProperties.Key("aes-gcm", Base64.getEncoder().encodeToString(bytes),
                null, null, activeFrom, decryptUntil);
    }

    final class Builder {

        private final Map<String, RingBuilder> rings = new LinkedHashMap<>();
        private CiphertextEncoding encoding = CiphertextEncoding.BASE64;

        Builder ciphertextEncoding(CiphertextEncoding value) {
            encoding = value;
            return this;
        }

        Builder ring(String name, Consumer<RingBuilder> configure) {
            RingBuilder ring = new RingBuilder();
            configure.accept(ring);
            rings.put(name, ring);
            return this;
        }

        KeyringProperties build() {
            Map<String, KeyringProperties.Ring> builtRings = new LinkedHashMap<>();
            rings.forEach((name, ring) -> builtRings.put(name, ring.build()));
            KeyringProperties defaults = defaultValues();
            return new KeyringProperties(defaults.reloadInterval(), defaults.warnBefore(), encoding, builtRings);
        }

        String[] propertyValues() {
            List<String> values = new ArrayList<>();
            values.add("keyring.ciphertext-encoding=" + encoding.name().toLowerCase(java.util.Locale.ROOT)
                    .replace('_', '-'));
            rings.forEach((name, builder) -> {
                KeyringProperties.Ring ring = builder.build();
                String ringPath = "keyring.rings." + name;
                values.add(ringPath + ".primary=" + ring.primary());
                addIfPresent(values, ringPath + ".max-ciphertext-lifetime", ring.maxCiphertextLifetime());
                ring.keys().forEach((id, key) -> {
                    String keyPath = ringPath + ".keys." + id;
                    addIfPresent(values, keyPath + ".algorithm", key.algorithm());
                    addIfPresent(values, keyPath + ".secret", key.secret());
                    addIfPresent(values, keyPath + ".password", key.password());
                    addIfPresent(values, keyPath + ".salt", key.salt());
                    addIfPresent(values, keyPath + ".active-from", key.activeFrom());
                    addIfPresent(values, keyPath + ".decrypt-until", key.decryptUntil());
                });
            });
            return values.toArray(String[]::new);
        }

        private void addIfPresent(List<String> values, String path, @Nullable Object value) {
            if (nonNull(value)) {
                values.add(path + "=" + value);
            }
        }
    }

    final class RingBuilder {

        private boolean primary;
        private @Nullable Duration maxCiphertextLifetime;
        private final Map<Integer, KeyringProperties.Key> keys = new LinkedHashMap<>();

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

        RingBuilder key(int id, KeyringProperties.Key key) {
            keys.put(id, key);
            return this;
        }

        KeyringProperties.Ring build() {
            return new KeyringProperties.Ring(primary, maxCiphertextLifetime, keys);
        }
    }

    final class KeyBuilder {

        private @Nullable String algorithm;
        private @Nullable String secret;
        private @Nullable String password;
        private @Nullable String salt;
        private @Nullable Instant activeFrom;
        private @Nullable Instant decryptUntil;

        KeyBuilder algorithm(String value) {
            algorithm = value;
            return this;
        }

        KeyBuilder secret(int marker) {
            return secret(secretKey(marker).secret());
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

        KeyringProperties.Key build() {
            return new KeyringProperties.Key(algorithm, secret, password, salt, activeFrom, decryptUntil);
        }
    }
}
