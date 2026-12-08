package io.github.alexandert02.keyring;

public class KeyringConfigurationException extends RuntimeException {

    public KeyringConfigurationException(String message) {
        super(message);
    }

    public KeyringConfigurationException(String message, Throwable cause) {
        super(message, cause);
    }
}
