package io.github.alexandert02.keyring.crypto;

public class InvalidCiphertextException extends RuntimeException {

    private final String reason;

    public InvalidCiphertextException(String reason) {
        super("Invalid ciphertext: " + reason);
        this.reason = reason;
    }

    public String reason() {
        return reason;
    }
}
