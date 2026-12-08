package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringAutoConfiguration;
import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import io.github.alexandert02.keyring.crypto.KeyringEncryptor;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.metrics.MicrometerKeyringMetrics;
import io.github.alexandert02.keyring.metrics.NoOpKeyringMetrics;
import io.github.alexandert02.keyring.source.KeyringSource;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Base64;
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
        ApplicationContextRunner configured = contextRunner.withPropertyValues(
                generator.builder()
                        .ring("customer", ring -> ring.secretKey(1))
                        .ring("payment", ring -> ring.secretKey(1))
                        .propertyValues());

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
        ApplicationContextRunner configured = contextRunner.withPropertyValues(
                generator.builder()
                        .ring("customer", ring -> ring.primary().secretKey(1))
                        .ring("payment", ring -> ring.secretKey(1))
                        .propertyValues());

        // When: an encryptor is injected without a qualifier.
        configured.run(context -> {
            String actual = context.getBean(KeyringEncryptor.class).ring();

            // Then: the primary ring is selected.
            assertThat(actual).isEqualTo("customer");
        });
    }

    @Test
    void usesBase64UrlWhenConfigured() {
        // Given: a ring configured to emit Base64URL ciphertext.
        ApplicationContextRunner configured = contextRunner.withPropertyValues(generator.builder()
                .ring("customer", ring -> ring.key(1,
                        key -> key.secret(1).ciphertextEncoding(CiphertextEncoding.BASE64_URL)))
                .propertyValues());

        // When: the configured encryptor encrypts a value.
        configured.run(context -> {
            KeyringEncryptor encryptor = context.getBean(KeyringEncryptor.class);
            byte[] ciphertext = encryptor.encrypt(new byte[0]);
            if (CiphertextEncoding.BASE64_URL.decode(ciphertext).length % 3 == 0) {
                ciphertext = encryptor.encrypt(new byte[1]);
            }

            // Then: its output is canonical Base64URL without padding.
            assertThat(ciphertext).isEqualTo(Base64.getUrlEncoder().withoutPadding()
                    .encode(Base64.getUrlDecoder().decode(ciphertext)));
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
        ApplicationContextRunner configured = contextRunner
                .withConfiguration(AutoConfigurations.of(MicrometerKeyringMetrics.Configuration.class))
                .withUserConfiguration(RegistryConfiguration.class)
                .withPropertyValues(generator.builder()
                        .ring("customer", ring -> ring.secretKey(1)).propertyValues());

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
                .withClassLoader(new FilteredClassLoader(MeterRegistry.class))
                .withPropertyValues(generator.builder()
                        .ring("customer", ring -> ring.secretKey(1)).propertyValues());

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
        KeyringSource source = () -> generator.builder()
                .ring("customer", ring -> ring.secretKey(7)).build().rings();
        ApplicationContextRunner configured = contextRunner
                .withBean(KeyringSource.class, () -> source)
                .withPropertyValues(generator.builder()
                        .ring("customer", ring -> ring.secretKey(1)).propertyValues());

        // When: the context starts and encrypts a value.
        configured.run(context -> {
            byte[] packed = java.util.Base64.getDecoder().decode(
                    context.getBean(KeyringEncryptor.class).encrypt("value"));

            // Then: the custom source's key is selected.
            assertThat(Byte.toUnsignedInt(packed[1])).isEqualTo(7);
        });
    }

    @Test
    void loadsCustomSourceOnceForAllRings() {
        // Given: two configured rings backed by one custom source.
        AtomicInteger loads = new AtomicInteger();
        KeyringProperties.KeySet ring = generator.ring(Map.of(1, generator.secretKey(1)));
        KeyringSource source = () -> {
            loads.incrementAndGet();
            return Map.of("customer", ring, "payment", ring);
        };
        ApplicationContextRunner configured = contextRunner
                .withBean(KeyringSource.class, () -> source)
                .withPropertyValues(generator.builder()
                        .ring("customer", configuredRing -> configuredRing.secretKey(1))
                        .ring("payment", configuredRing -> configuredRing.secretKey(1))
                        .propertyValues());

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
        KeyringSource source = Map::of;
        ApplicationContextRunner configured = contextRunner
                .withBean(KeyringSource.class, () -> source)
                .withPropertyValues(generator.builder()
                        .ring("customer", ring -> ring.secretKey(1)).propertyValues());

        // When: the context starts.
        configured.run(context -> {
            Throwable actual = context.getStartupFailure();

            // Then: startup fails before an incomplete set of encryptors is exposed.
            assertThat(actual).hasStackTraceContaining(PropertyPath.keyring().rings()
                    + " names must match the configured rings");
        });
    }

    @Test
    void usesCustomAlgorithmBean() {
        // Given: a custom algorithm bean and a key selecting it.
        EncryptionAlgorithm custom = EncryptionAlgorithm.of("custom", false,
                material -> EncryptionAlgorithm.aesGcm().create(material));
        ApplicationContextRunner configured = contextRunner
                .withBean(EncryptionAlgorithm.class, () -> custom)
                .withPropertyValues(generator.builder()
                        .ring("customer", ring -> ring.key(1, key -> key.secret(1).algorithm("custom")))
                        .propertyValues());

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
                .withPropertyValues(generator.builder()
                        .ring("customer", ring -> ring.key(1, key -> key.secret("invalid")))
                        .propertyValues());

        // When: the context starts.
        configured.run(context -> {
            Throwable actual = context.getStartupFailure();

            // Then: startup fails and identifies the property path.
            assertThat(actual).hasStackTraceContaining(PropertyPath.keyring().rings().ring("customer")
                    .keys().key(1).material().secret().toString());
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
