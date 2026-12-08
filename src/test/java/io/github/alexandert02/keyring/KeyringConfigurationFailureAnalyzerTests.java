package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.autoconfigure.KeyringConfigurationFailureAnalyzer;
import io.github.alexandert02.keyring.config.KeyringConfigurationException;
import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.config.ValidationIssue;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.BeanCreationException;
import org.springframework.boot.diagnostics.FailureAnalysis;

import static org.assertj.core.api.Assertions.assertThat;

class KeyringConfigurationFailureAnalyzerTests {

    @Test
    void describesTheNestedConfigurationProblem() {
        // Given: a startup failure caused by an invalid ring.
        KeyringConfigurationException cause = new KeyringConfigurationException(List.of(
                new ValidationIssue(PropertyPath.keyring().rings().ring("customer"), "has no active key")));
        BeanCreationException failure = new BeanCreationException("customerEncryptor", "creation failed", cause);

        // When: Spring Boot analyzes the failure.
        FailureAnalysis analysis = new KeyringConfigurationFailureAnalyzer().analyze(failure);

        // Then: the description lists the problem instead of the bean creation chain.
        assertThat(analysis.getDescription()).isEqualTo("""
                Invalid keyring configuration (1 problem):
                  - keyring.rings.customer has no active key""");
    }
}
