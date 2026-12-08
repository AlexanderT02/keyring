package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringAutoConfiguration;
import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.KeyringEncryptor;
import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.metrics.MicrometerKeyringMetrics;
import io.github.alexandert02.keyring.metrics.NoOpKeyringMetrics;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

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

    @Test
    void usesMicrometerWhenRegistryIsAvailable() {
        // Given: a MeterRegistry and one configured ring.
        String secret = generator.secretKey(1, Instant.EPOCH, null).secret();
        ApplicationContextRunner configured = contextRunner
                .withConfiguration(AutoConfigurations.of(MicrometerKeyringMetrics.Configuration.class))
                .withUserConfiguration(RegistryConfiguration.class)
                .withPropertyValues("keyring.rings.customer.keys.1.secret=" + secret);

        // When: the configured ring encrypts a value.
        configured.run(context -> {
            context.getBean(KeyringEncryptor.class).encrypt("value");
            MeterRegistry registry = context.getBean(MeterRegistry.class);

            // Then: Micrometer records the operation.
            assertThat(registry.get("keyring.encrypt").counter().count()).isEqualTo(1);
        });
    }

    @Test
    void usesNoOpMetricsWithoutMicrometer() {
        // Given: Micrometer is absent from the application classpath.
        ApplicationContextRunner configured = contextRunner
                .withConfiguration(AutoConfigurations.of(MicrometerKeyringMetrics.Configuration.class))
                .withClassLoader(new FilteredClassLoader(MeterRegistry.class));

        // When: the context starts.
        configured.run(context -> {
            KeyringMetrics actual = context.getBean(KeyringMetrics.class);

            // Then: no-op metrics are selected.
            assertThat(actual).isInstanceOf(NoOpKeyringMetrics.class);
        });
    }

    @Configuration(proxyBeanMethods = false)
    static class RegistryConfiguration {

        @Bean
        MeterRegistry meterRegistry() {
            return new SimpleMeterRegistry();
        }
    }
}
