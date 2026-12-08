package io.github.alexandert02.keyring.ring;

public class KeyringConfigurationException extends RuntimeException {

    public KeyringConfigurationException(String message) {
        super(message);
    }

    public KeyringConfigurationException(String message, Throwable cause) {
        super(message, cause);
    }
}
