package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.KeyringEncryptor;
import io.github.alexandert02.keyring.health.KeyringHealthIndicator;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ConfigurableApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;

/** Runs the published starter JAR inside a real Spring Boot application, as a consuming service would. */
@SpringBootTest
class KeyringIntegrationTests {

    @Autowired
    private KeyringEncryptor primaryEncryptor;

    @Autowired
    @Qualifier("paymentEncryptor")
    private KeyringEncryptor paymentEncryptor;

    @Autowired
    private KeyringHealthIndicator healthIndicator;

    @Test
    void decryptsWhatItEncrypted() {
        // Given: the primary encryptor of the application.
        String plaintext = "customer-42";

        // When: a value is encrypted and decrypted again.
        String actual = primaryEncryptor.decrypt(primaryEncryptor.encrypt(plaintext));

        // Then: the original value is restored.
        assertThat(actual).isEqualTo(plaintext);
    }

    @Test
    void anotherServiceWithTheSameKeysDecrypts() {
        // Given: a value encrypted by this service.
        String ciphertext = paymentEncryptor.encrypt("payment-7");

        // When: a second, independent application with the same configuration decrypts it.
        String actual;
        try (ConfigurableApplicationContext otherService = new SpringApplicationBuilder(DemoApplication.class)
                .properties("spring.main.banner-mode=off").run()) {
            actual = otherService.getBean("paymentEncryptor", KeyringEncryptor.class).decrypt(ciphertext);
        }

        // Then: the other service reads the original value.
        assertThat(actual).isEqualTo("payment-7");
    }

    @Test
    void reportsActiveKeysInHealth() {
        // Given: the application started with one key per ring.

        // When: Actuator asks the keyring health indicator.
        Map<String, Object> details = healthIndicator.health().getDetails();

        // Then: each ring reports its active key.
        assertThat(details.get("activeKeys")).isEqualTo(Map.of("customer", 1, "payment", 1));
    }
}
