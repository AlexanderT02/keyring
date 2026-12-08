package io.github.alexandert02.keyring.config;

import static java.util.Objects.requireNonNull;

/** A composable path to a value in the keyring configuration. */
public record PropertyPath(String value) {

    public PropertyPath {
        requireNonNull(value);
    }

    public static PropertyPath keyring(String name) {
        return new PropertyPath("keyring").rings().entry(name);
    }

    public PropertyPath rings() {
        return property("rings");
    }

    public PropertyPath keys() {
        return property("keys");
    }

    public PropertyPath key(int id) {
        return keys().entry(id);
    }

    public PropertyPath algorithm() {
        return property("algorithm");
    }

    public PropertyPath material() {
        return property("material");
    }

    public PropertyPath secret() {
        return property("secret");
    }

    public PropertyPath salt() {
        return property("salt");
    }

    public PropertyPath activeFrom() {
        return property("active-from");
    }

    public PropertyPath decryptUntil() {
        return property("decrypt-until");
    }

    public PropertyPath maxCiphertextLifetime() {
        return property("max-ciphertext-lifetime");
    }

    public PropertyPath property(String name) {
        return new PropertyPath(value + "." + requireNonNull(name));
    }

    public PropertyPath entry(Object key) {
        return new PropertyPath(value + "." + requireNonNull(key));
    }

    @Override
    public String toString() {
        return value;
    }
}
