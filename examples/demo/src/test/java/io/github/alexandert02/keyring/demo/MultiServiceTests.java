package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.KeyringEncryptor;
import io.github.alexandert02.keyring.crypto.InvalidCiphertextException;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/**
 * Starts several independent applications, as separately deployed services would run, and exchanges ciphertexts
 * between them. Each service reads the shared test keys from {@code application.yml}; command-line arguments model
 * per-service configuration such as a rotation that has not reached every service yet.
 */
class MultiServiceTests {

    /** A successor for the customer key, active since 2020 so that it is already used for encryption. */
    private static final String[] ROTATED_CUSTOMER_RING = {
            "--keyring.rings.customer.max-ciphertext-lifetime=1h",
            "--keyring.rings.customer.keys.1.decrypt-until=2100-01-01T00:00:00Z",
            "--keyring.rings.customer.keys.2.material.secret=4Ojtqoei+hGHK26k/mq7KZR5NQxR0BfF/LlSfNLd8FM=",
            "--keyring.rings.customer.keys.2.active-from=2020-01-01T00:00:00Z"
    };

    private final List<ConfigurableApplicationContext> services = new ArrayList<>();

    @AfterEach
    void stopServices() {
        services.forEach(ConfigurableApplicationContext::close);
    }

    @Test
    void servicesExchangeValuesInBothDirections() {
        // Given: two services with the same keys.
        KeyringEncryptor orders = customerEncryptor(start());
        KeyringEncryptor billing = customerEncryptor(start());

        // When: each service decrypts what the other one encrypted.
        List<String> actual = List.of(
                billing.decrypt(orders.encrypt("from-orders")),
                orders.decrypt(billing.encrypt("from-billing")));

        // Then: both directions restore the original values.
        assertThat(actual).containsExactly("from-orders", "from-billing");
    }

    @Test
    void rotatedServiceReadsValuesOfServiceWithOldKey() {
        // Given: one service still on key 1 and one service that already encrypts with key 2.
        KeyringEncryptor oldService = customerEncryptor(start());
        KeyringEncryptor rotatedService = customerEncryptor(start(ROTATED_CUSTOMER_RING));

        // When: the rotated service decrypts a value from the old service.
        String actual = rotatedService.decrypt(oldService.encrypt("before-rotation"));

        // Then: the old key still decrypts during the rotation.
        assertThat(actual).isEqualTo("before-rotation");
    }

    @Test
    void serviceWithoutNewKeyRejectsValuesOfRotatedService() {
        // Given: a rotated service and a service that has not loaded key 2 yet.
        KeyringEncryptor oldService = customerEncryptor(start());
        KeyringEncryptor rotatedService = customerEncryptor(start(ROTATED_CUSTOMER_RING));
        String ciphertext = rotatedService.encrypt("after-rotation");

        // When: the old service tries to decrypt it.
        InvalidCiphertextException actual = catchThrowableOfType(InvalidCiphertextException.class,
                () -> oldService.decrypt(ciphertext));

        // Then: it rejects the unknown key, which is why every service must load a key before it becomes active.
        assertThat(actual.reason()).isEqualTo("unknown_key");
    }

    @Test
    void ringsDoNotAcceptEachOthersValues() {
        // Given: one service with a customer and a payment ring that use different keys.
        ConfigurableApplicationContext service = start();
        String paymentCiphertext = service.getBean("paymentEncryptor", KeyringEncryptor.class).encrypt("payment");

        // When: the customer ring is asked to decrypt the payment value.
        InvalidCiphertextException actual = catchThrowableOfType(InvalidCiphertextException.class,
                () -> customerEncryptor(service).decrypt(paymentCiphertext));

        // Then: authentication fails because the key ID matches but the key material does not.
        assertThat(actual.reason()).isEqualTo("authentication_failed");
    }

    private ConfigurableApplicationContext start(String... args) {
        ConfigurableApplicationContext service = new SpringApplicationBuilder(DemoApplication.class)
                .properties("spring.main.banner-mode=off")
                .run(args);
        services.add(service);
        return service;
    }

    private static KeyringEncryptor customerEncryptor(ConfigurableApplicationContext service) {
        return service.getBean("customerEncryptor", KeyringEncryptor.class);
    }
}
