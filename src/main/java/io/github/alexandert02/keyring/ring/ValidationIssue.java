package io.github.alexandert02.keyring.ring;

import io.github.alexandert02.keyring.config.PropertyPath;

import static java.util.Objects.requireNonNull;

/** One validation error or warning associated with a configuration path. */
public record ValidationIssue(PropertyPath path, String message) {

    public ValidationIssue {
        requireNonNull(path);
        requireNonNull(message);
    }

    @Override
    public String toString() {
        return path + " " + message;
    }
}
