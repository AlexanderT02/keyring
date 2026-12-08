package io.github.alexandert02.keyring.config;

import static java.util.Objects.requireNonNull;

/** A composable path to a value in the keyring configuration. */
public record PropertyPath(String value) {

    public PropertyPath {
        requireNonNull(value);
    }

    public static PropertyPath keyring(String name) {
        return keyring().rings().appendEntry(name);
    }

    public static PropertyPath keyring() {
        return new PropertyPath("keyring");
    }

    public static PropertyPath keyrings() {
        return keyring().rings();
    }

    public PropertyPath rings() {
        return appendProperty("rings");
    }

    public PropertyPath keys() {
        return appendProperty("keys");
    }

    public PropertyPath key(int id) {
        return keys().appendEntry(id);
    }

    public PropertyPath algorithm() {
        return appendProperty("algorithm");
    }

    public PropertyPath primary() {
        return appendProperty("primary");
    }

    public PropertyPath material() {
        return appendProperty("material");
    }

    public PropertyPath secret() {
        return appendProperty("secret");
    }

    public PropertyPath password() {
        return appendProperty("password");
    }

    public PropertyPath salt() {
        return appendProperty("salt");
    }

    public PropertyPath activeFrom() {
        return appendProperty("active-from");
    }

    public PropertyPath decryptUntil() {
        return appendProperty("decrypt-until");
    }

    public PropertyPath maxCiphertextLifetime() {
        return appendProperty("max-ciphertext-lifetime");
    }

    public PropertyPath ciphertextEncoding() {
        return appendProperty("ciphertext-encoding");
    }

    public PropertyPath reloadInterval() {
        return appendProperty("reload-interval");
    }

    public PropertyPath warnBefore() {
        return appendProperty("warn-before");
    }

    private PropertyPath appendProperty(String name) {
        return new PropertyPath(value + "." + requireNonNull(name));
    }

    private PropertyPath appendEntry(Object key) {
        return new PropertyPath(value + "." + requireNonNull(key));
    }

    @Override
    public String toString() {
        return value;
    }
}
