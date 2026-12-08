package io.github.alexandert02.keyring.config;

import org.jspecify.annotations.Nullable;

import static java.util.Objects.isNull;
import static java.util.Objects.requireNonNull;

/** A typed node in the keyring configuration property tree. */
public abstract sealed class PropertyPath {

    private final @Nullable PropertyPath parent;
    private final String segment;

    private PropertyPath(String root) {
        parent = null;
        segment = requireNonNull(root);
    }

    private PropertyPath(PropertyPath parent, String segment) {
        this.parent = requireNonNull(parent);
        this.segment = requireNonNull(segment);
    }

    public static KeyringPath keyring() {
        return new KeyringPath();
    }

    public final String value() {
        return isNull(parent) ? segment : parent.value() + "." + segment;
    }

    @Override
    public final String toString() {
        return value();
    }

    @Override
    public final boolean equals(Object other) {
        return this == other || other instanceof PropertyPath path && value().equals(path.value());
    }

    @Override
    public final int hashCode() {
        return value().hashCode();
    }

    public static final class KeyringPath extends PropertyPath {

        private KeyringPath() {
            super("keyring");
        }

        public RingsPath rings() {
            return new RingsPath(this);
        }

        public ValuePath ciphertextEncoding() {
            return new ValuePath(this, "ciphertext-encoding");
        }

        public ValuePath reloadInterval() {
            return new ValuePath(this, "reload-interval");
        }

        public ValuePath warnBefore() {
            return new ValuePath(this, "warn-before");
        }
    }

    public static final class RingsPath extends PropertyPath {

        private RingsPath(PropertyPath parent) {
            super(parent, "rings");
        }

        public RingPath ring(String name) {
            return new RingPath(this, name);
        }
    }

    public static final class RingPath extends PropertyPath {

        private RingPath(PropertyPath parent, String name) {
            super(parent, name);
        }

        public KeysPath keys() {
            return new KeysPath(this);
        }

        public ValuePath primary() {
            return new ValuePath(this, "primary");
        }

        public ValuePath maxCiphertextLifetime() {
            return new ValuePath(this, "max-ciphertext-lifetime");
        }
    }

    public static final class KeysPath extends PropertyPath {

        private KeysPath(PropertyPath parent) {
            super(parent, "keys");
        }

        public KeyPath key(int id) {
            return new KeyPath(this, id);
        }
    }

    public static final class KeyPath extends PropertyPath {

        private KeyPath(PropertyPath parent, int id) {
            super(parent, Integer.toString(id));
        }

        public ValuePath algorithm() {
            return new ValuePath(this, "algorithm");
        }

        public MaterialPath material() {
            return new MaterialPath(this);
        }

        public ValuePath activeFrom() {
            return new ValuePath(this, "active-from");
        }

        public ValuePath decryptUntil() {
            return new ValuePath(this, "decrypt-until");
        }
    }

    public static final class MaterialPath extends PropertyPath {

        private MaterialPath(PropertyPath parent) {
            super(parent, "material");
        }

        public ValuePath secret() {
            return new ValuePath(this, "secret");
        }

        public ValuePath password() {
            return new ValuePath(this, "password");
        }

        public ValuePath salt() {
            return new ValuePath(this, "salt");
        }
    }

    public static final class ValuePath extends PropertyPath {

        private ValuePath(PropertyPath parent, String name) {
            super(parent, name);
        }
    }
}
