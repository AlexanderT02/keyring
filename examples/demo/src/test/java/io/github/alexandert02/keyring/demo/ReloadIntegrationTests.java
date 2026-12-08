package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.KeyringEncryptor;
import io.github.alexandert02.keyring.KeyringReloader;
import io.github.alexandert02.keyring.crypto.Ciphertext;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.MapPropertySource;

import static io.github.alexandert02.keyring.demo.RunningServices.customerEncryptor;
import static org.assertj.core.api.Assertions.assertThat;

/** Changes the configuration of a running service and reloads it, as a periodic reload would. */
class ReloadIntegrationTests {

    private final RunningServices services = new RunningServices();

    @AfterEach
    void stopServices() {
        services.close();
    }

    @Test
    void switchesToNewKeyWithoutRestart() {
        // Given: a running service that receives an already active successor key.
        ConfigurableApplicationContext service = services.start();
        overrideProperties(service, Map.of(
                "keyring.rings.customer.keys.2.material.secret", "8Jba4sXXw7h5yCQiN5zL6qhbhaBswVYk1QygKlCMVGc=",
                "keyring.rings.customer.keys.2.active-from", "2020-01-01T00:00:00Z"));

        // When: the keys are reloaded and a value is encrypted.
        service.getBean(KeyringReloader.class).reload();
        String ciphertext = customerEncryptor(service).encrypt("after-reload");

        // Then: the same encryptor bean now uses the new key.
        assertThat(Ciphertext.decode(ciphertext.getBytes(StandardCharsets.US_ASCII)).keyId()).isEqualTo(2);
    }

    @Test
    void keepsWorkingKeysWhenReloadIsInvalid() {
        // Given: a value encrypted before the configuration changes the material of an existing key.
        ConfigurableApplicationContext service = services.start();
        KeyringEncryptor encryptor = customerEncryptor(service);
        String ciphertext = encryptor.encrypt("before-reload");
        overrideProperties(service, Map.of(
                "keyring.rings.customer.keys.1.material.secret", "8Jba4sXXw7h5yCQiN5zL6qhbhaBswVYk1QygKlCMVGc="));

        // When: the invalid configuration is reloaded.
        boolean reloaded = service.getBean(KeyringReloader.class).reload();

        // Then: the reload is rejected and the previous key still decrypts.
        assertThat(List.of(reloaded, encryptor.decrypt(ciphertext))).containsExactly(false, "before-reload");
    }

    private static void overrideProperties(ConfigurableApplicationContext service, Map<String, Object> properties) {
        service.getEnvironment().getPropertySources().addFirst(new MapPropertySource("reloaded", properties));
    }
}
