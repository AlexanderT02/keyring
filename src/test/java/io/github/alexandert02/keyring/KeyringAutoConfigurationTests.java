package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringAutoConfiguration;
import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.KeyringEncryptor;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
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

    @Test
    void registersOneEncryptorPerRing() {
        // Given: two configured rings.
        String secret = generator.secretKey(1, Instant.EPOCH, null).secret();
        ApplicationContextRunner configured = contextRunner.withPropertyValues(
                "keyring.rings.customer.keys.1.secret=" + secret,
                "keyring.rings.payment.keys.1.secret=" + secret);

        // When: auto-configuration creates the application context.
        configured.run(context -> {
            var actual = context.getBeansOfType(KeyringEncryptor.class).keySet();

            // Then: each ring has a named encryptor.
            assertThat(actual).containsExactlyInAnyOrder("customerEncryptor", "paymentEncryptor");
        });
    }

    @Test
    void marksConfiguredPrimaryRing() {
        // Given: two configured rings and one primary ring.
        String secret = generator.secretKey(1, Instant.EPOCH, null).secret();
        ApplicationContextRunner configured = contextRunner.withPropertyValues(
                "keyring.rings.customer.primary=true",
                "keyring.rings.customer.keys.1.secret=" + secret,
                "keyring.rings.payment.keys.1.secret=" + secret);

        // When: an encryptor is injected without a qualifier.
        configured.run(context -> {
            String actual = context.getBean(KeyringEncryptor.class).ring();

            // Then: the primary ring is selected.
            assertThat(actual).isEqualTo("customer");
        });
    }
}
