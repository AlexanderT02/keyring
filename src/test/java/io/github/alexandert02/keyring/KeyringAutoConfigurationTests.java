package io.github.alexandert02.keyring;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class KeyringAutoConfigurationTests {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(KeyringAutoConfiguration.class));
    private final KeyringPropertiesGenerator generator = new KeyringPropertiesGenerator();

    @Test
    void startsWithoutConfiguration() {
        // Given: no keyring properties are configured.
        KeyringProperties expected = generator.defaultValues();

        // When: auto-configuration creates the application context.
        contextRunner.run(context -> {
            KeyringProperties actual = context.getBean(KeyringProperties.class);

            // Then: the defaults are bound.
            assertThat(actual).isEqualTo(expected);
        });
    }
}
