package io.github.alexandert02.keyring.demo;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

@ExtendWith(OutputCaptureExtension.class)
class InvalidKeyringStartupTests {

    @Test
    void explainsInvalidConfiguration(CapturedOutput output) {
        // Given: a key whose secret is not valid Base64.
        String invalidSecret = "--keyring.rings.customer.keys.1.material.secret=not-base64!";

        // When: the application starts.
        catchThrowable(() -> new SpringApplicationBuilder(DemoApplication.class).run(invalidSecret));

        // Then: Spring Boot reports the offending property instead of a bare stack trace.
        assertThat(output).contains("APPLICATION FAILED TO START", "Invalid keyring configuration",
                "  - keyring.rings.customer.keys.1.material.secret must be valid Base64");
    }
}
