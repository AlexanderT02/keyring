package io.github.alexandert02.keyring.config;

import java.util.List;

import static java.util.stream.Collectors.joining;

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
        List<ValidationIssue> copy = List.copyOf(issues);
        super(copy.stream().map(ValidationIssue::toString).collect(joining("; ")));
        this.issues = copy;
    }

    public List<ValidationIssue> issues() {
        return issues;
    }
}
