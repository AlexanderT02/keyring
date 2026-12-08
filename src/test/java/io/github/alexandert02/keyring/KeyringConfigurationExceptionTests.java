package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringConfigurationException;
import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.config.ValidationIssue;
import java.util.List;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class KeyringConfigurationExceptionTests {

    @Test
    void listsEveryIssueOnItsOwnLine() {
        // Given: two problems in different properties.
        PropertyPath.RingPath ring = PropertyPath.keyring().rings().ring("customer");
        List<ValidationIssue> issues = List.of(
                new ValidationIssue(ring.keys().key(1).material().secret(), "must be valid Base64"),
                new ValidationIssue(ring, "has no active key"));

        // When: the exception describes them.
        String actual = new KeyringConfigurationException(issues).getMessage();

        // Then: the message counts the problems and lists one per line.
        assertThat(actual).isEqualTo("""
                Invalid keyring configuration (2 problems):
                  - keyring.rings.customer.keys.1.material.secret must be valid Base64
                  - keyring.rings.customer has no active key""");
    }
}
