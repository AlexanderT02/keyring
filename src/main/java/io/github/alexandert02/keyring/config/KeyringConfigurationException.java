package io.github.alexandert02.keyring.config;

import java.util.List;

import static java.util.Objects.requireNonNull;

public class KeyringConfigurationException extends RuntimeException {

    private final List<ValidationIssue> issues;

    public KeyringConfigurationException(String message) {
        super(message);
        issues = List.of();
    }

    public KeyringConfigurationException(String message, Throwable cause) {
        super(message, cause);
        issues = List.of();
    }

    public KeyringConfigurationException(List<ValidationIssue> issues) {
        super(String.join("; ", requireNonNull(issues).stream().map(ValidationIssue::toString).toList()));
        this.issues = List.copyOf(issues);
    }

    public List<ValidationIssue> issues() {
        return issues;
    }
}
