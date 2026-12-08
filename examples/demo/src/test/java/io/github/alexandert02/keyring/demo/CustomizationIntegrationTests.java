package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.KeyringEncryptor;
import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.config.KeyringProperties.KeyDefinition;
import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import io.github.alexandert02.keyring.crypto.InvalidCiphertextException;
import io.github.alexandert02.keyring.source.KeyringSource;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import static io.github.alexandert02.keyring.demo.RunningServices.customerEncryptor;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/** Covers the extension points an application uses: a custom key source and Micrometer metrics. */
class CustomizationIntegrationTests {

    private final RunningServices services = new RunningServices();

    @AfterEach
    void stopServices() {
        services.close();
    }

    @Test
    void usesKeysFromCustomSource() {
        // Given: a service that loads its keys from a secret store instead of the properties.
        KeyringEncryptor vaultService = customerEncryptor(services.start(new Class<?>[] {SecretStoreSource.class}));
        KeyringEncryptor propertiesService = customerEncryptor(services.start());

        // When: a service that only knows the property keys decrypts a value of the secret store service.
        String ciphertext = vaultService.encrypt("from-secret-store");
        InvalidCiphertextException actual = catchThrowableOfType(InvalidCiphertextException.class,
                () -> propertiesService.decrypt(ciphertext));

        // Then: decryption fails because the secret store provided different key material.
        assertThat(actual.reason()).isEqualTo("authentication_failed");
    }

    @Test
    void recordsMetricsWithMicrometer() {
        // Given: a service with a Micrometer registry.
        ConfigurableApplicationContext service = services.start();
        KeyringEncryptor encryptor = customerEncryptor(service);

        // When: a value is encrypted twice and decrypted once.
        encryptor.decrypt(encryptor.encrypt("one"));
        encryptor.encrypt("two");

        // Then: the encrypt counter of the active key reflects both operations.
        assertThat(service.getBean(MeterRegistry.class).get("keyring.encrypt")
                .tags("ring", "customer", "key", "1").counter().count()).isEqualTo(2.0);
    }

    /** Stands in for a source such as Vault; it must provide the ring names configured in the properties. */
    @Configuration(proxyBeanMethods = false)
    static class SecretStoreSource {

        @Bean
        KeyringSource keyringSource() {
            return () -> Map.of(
                    "customer", ring(true, "Ne3EvqvgmohtKvUv2em/+GlO8rRj0qyX9HldgVQMNtY="),
                    "payment", ring(false, "48oInFo1Glik1IjPQSzzcnG0/QEF6QjWpRL9WtCNGJI="));
        }

        private static KeyringProperties.KeySet ring(boolean primary, String secret) {
            return new KeyringProperties.KeySet(primary, null, Map.of(1, new KeyDefinition("aes-gcm",
                    new KeyDefinition.Material(secret, null, null), CiphertextEncoding.BASE64, null, null)));
        }
    }
}
