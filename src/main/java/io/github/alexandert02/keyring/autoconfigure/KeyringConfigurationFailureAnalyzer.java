package io.github.alexandert02.keyring.autoconfigure;

import io.github.alexandert02.keyring.config.KeyringConfigurationException;
import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/** Reports invalid keyring configuration at startup as a readable list of properties to fix. */
public class KeyringConfigurationFailureAnalyzer extends AbstractFailureAnalyzer<KeyringConfigurationException> {

    static final String ACTION = """
            Update the listed keyring properties. Every problem names the affected property path. \
            Key rotation and validation rules are described in the keyring README.""";

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, KeyringConfigurationException cause) {
        return new FailureAnalysis(cause.getMessage(), ACTION, cause);
    }
}
