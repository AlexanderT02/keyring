package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringAutoConfiguration;
import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.KeyringEncryptor;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.metrics.MicrometerKeyringMetrics;
import io.github.alexandert02.keyring.metrics.NoOpKeyringMetrics;
import io.github.alexandert02.keyring.source.KeyringSource;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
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
    void createsNoEncryptorWithoutRings() {
        // Given: no ring is configured.
        // When: auto-configuration creates the application context.
        contextRunner.run(context -> {
            Map<String, KeyringEncryptor> actual = context.getBeansOfType(KeyringEncryptor.class);

            // Then: no encryptor bean is registered.
            assertThat(actual).isEmpty();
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
        String secret = generator.secretKey(1, Instant.EPOCH, null).secret();
        ApplicationContextRunner configured = contextRunner
                .withConfiguration(AutoConfigurations.of(MicrometerKeyringMetrics.Configuration.class))
                .withClassLoader(new FilteredClassLoader(MeterRegistry.class))
                .withPropertyValues("keyring.rings.customer.keys.1.secret=" + secret);

        // When: the context starts and encrypts a value.
        configured.run(context -> {
            String actual = context.getBean(KeyringEncryptor.class).decrypt(
                    context.getBean(KeyringEncryptor.class).encrypt("value"));

            // Then: encryption works with no-op metrics.
            assertThat(List.of(actual, context.getBean(KeyringMetrics.class).getClass()))
                    .containsExactly("value", NoOpKeyringMetrics.class);
        });
    }

    @Test
    void usesCustomKeySource() {
        // Given: properties declare a ring, while a custom source supplies its keys.
        String secret = generator.secretKey(1, Instant.EPOCH, null).secret();
        KeyringSource source = () -> Map.of("customer", new KeyringProperties.Ring(false, null,
                Map.of(7, generator.secretKey(7, null, null))));
        ApplicationContextRunner configured = contextRunner
                .withBean(KeyringSource.class, () -> source)
                .withPropertyValues("keyring.rings.customer.keys.1.secret=" + secret);

        // When: the context starts and encrypts a value.
        configured.run(context -> {
            byte[] packed = java.util.Base64.getUrlDecoder().decode(
                    context.getBean(KeyringEncryptor.class).encrypt("value"));

            // Then: the custom source's key is selected.
            assertThat(Byte.toUnsignedInt(packed[1])).isEqualTo(7);
        });
    }

    @Test
    void loadsCustomSourceOnceForAllRings() {
        // Given: two configured rings backed by one custom source.
        String secret = generator.secretKey(1, Instant.EPOCH, null).secret();
        AtomicInteger loads = new AtomicInteger();
        KeyringProperties.Ring ring = new KeyringProperties.Ring(false, null,
                Map.of(1, generator.secretKey(1, Instant.EPOCH, null)));
        KeyringSource source = () -> {
            loads.incrementAndGet();
            return Map.of("customer", ring, "payment", ring);
        };
        ApplicationContextRunner configured = contextRunner
                .withBean(KeyringSource.class, () -> source)
                .withPropertyValues("keyring.rings.customer.keys.1.secret=" + secret,
                        "keyring.rings.payment.keys.1.secret=" + secret);

        // When: the context creates both encryptors.
        configured.run(context -> {
            context.getBeansOfType(KeyringEncryptor.class);

            // Then: both encryptors share the same initial source snapshot.
            assertThat(loads.get()).isEqualTo(1);
        });
    }

    @Test
    void rejectsSourceWithDifferentRingNames() {
        // Given: the source omits a configured ring.
        String secret = generator.secretKey(1, Instant.EPOCH, null).secret();
        KeyringSource source = Map::of;
        ApplicationContextRunner configured = contextRunner
                .withBean(KeyringSource.class, () -> source)
                .withPropertyValues("keyring.rings.customer.keys.1.secret=" + secret);

        // When: the context starts.
        configured.run(context -> {
            Throwable actual = context.getStartupFailure();

            // Then: startup fails before an incomplete set of encryptors is exposed.
            assertThat(actual).hasStackTraceContaining("keyring.rings names must match the configured rings");
        });
    }

    @Test
    void usesCustomAlgorithmBean() {
        // Given: a custom algorithm bean and a key selecting it.
        String secret = generator.secretKey(1, Instant.EPOCH, null).secret();
        EncryptionAlgorithm custom = EncryptionAlgorithm.of("custom", false,
                material -> EncryptionAlgorithm.aesGcm().create(material));
        ApplicationContextRunner configured = contextRunner
                .withBean(EncryptionAlgorithm.class, () -> custom)
                .withPropertyValues("keyring.rings.customer.keys.1.algorithm=custom",
                        "keyring.rings.customer.keys.1.secret=" + secret);

        // When: the context starts.
        configured.run(context -> {
            String actual = context.getBean(KeyringEncryptor.class).decrypt(
                    context.getBean(KeyringEncryptor.class).encrypt("value"));

            // Then: encryption works through the contributed algorithm.
            assertThat(actual).isEqualTo("value");
        });
    }

    @Test
    void usesCustomMetricsBean() {
        // Given: an application-provided metrics implementation.
        KeyringMetrics provided = new NoOpKeyringMetrics();
        ApplicationContextRunner configured = contextRunner
                .withConfiguration(AutoConfigurations.of(MicrometerKeyringMetrics.Configuration.class))
                .withUserConfiguration(RegistryConfiguration.class)
                .withBean(KeyringMetrics.class, () -> provided);

        // When: the context starts.
        configured.run(context -> {
            KeyringMetrics actual = context.getBean(KeyringMetrics.class);

            // Then: the application bean takes precedence.
            assertThat(actual).isSameAs(provided);
        });
    }

    @Test
    void rejectsInvalidConfigurationAtStartup() {
        // Given: a ring with invalid secret material.
        ApplicationContextRunner configured = contextRunner
                .withPropertyValues("keyring.rings.customer.keys.1.secret=invalid");

        // When: the context starts.
        configured.run(context -> {
            Throwable actual = context.getStartupFailure();

            // Then: startup fails and identifies the property path.
            assertThat(actual).hasStackTraceContaining("keyring.rings.customer.keys.1.secret");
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
