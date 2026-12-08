package io.github.alexandert02.keyring.crypto;

import static java.util.Objects.requireNonNull;

/**
 * Signals that key material does not fit an {@link EncryptionAlgorithm}. The message is reported next to the
 * property path of the material, so it must describe the problem without containing key material.
 */
public class InvalidKeyMaterialException extends IllegalArgumentException {

    public InvalidKeyMaterialException(String message) {
        super(requireNonNull(message));
    }

    @Override
    public String getMessage() {
        return requireNonNull(super.getMessage());
    }
}
