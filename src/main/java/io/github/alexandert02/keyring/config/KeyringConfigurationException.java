package io.github.alexandert02.keyring.config;

import java.util.List;

import static java.util.stream.Collectors.joining;

/** Signals invalid keyring configuration; {@link #issues()} lists each problem with its property path. */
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
        super(describe(copy));
        this.issues = copy;
    }

    private static String describe(List<ValidationIssue> issues) {
        String heading = issues.size() == 1 ? "Invalid keyring configuration (1 problem):"
                : "Invalid keyring configuration (" + issues.size() + " problems):";
        return issues.stream().map(issue -> "  - " + issue).collect(joining("\n", heading + "\n", ""));
    }

    public List<ValidationIssue> issues() {
        return issues;
    }
}
