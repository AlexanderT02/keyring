package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringConfigurationException;
import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.config.ValidationIssue;
import java.util.List;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class KeyringReloaderFailureMessageTests {

    @Test
    void includesValidationIssues() {
        // Given: a validation failure that identifies the affected property path.
        KeyringConfigurationException failure = new KeyringConfigurationException(List.of(
                new ValidationIssue(PropertyPath.keyring().rings().ring("customer"), "has no active key")));

        // When: the reload failure is described for the log.
        String actual = KeyringReloader.failureMessage(failure);

        // Then: operators can see what is wrong with the new configuration.
        assertThat(actual).endsWith("keyring.rings.customer has no active key");
    }

    @Test
    void omitsMessagesOfOtherExceptions() {
        // Given: a source failure whose message contains key material.
        IllegalStateException failure = new IllegalStateException("secret=private-key");

        // When: the reload failure is described for the log.
        String actual = KeyringReloader.failureMessage(failure);

        // Then: only the exception type is reported.
        assertThat(actual).isEqualTo(
                "Keyring reload failed with java.lang.IllegalStateException; previous keys remain loaded");
    }
}
