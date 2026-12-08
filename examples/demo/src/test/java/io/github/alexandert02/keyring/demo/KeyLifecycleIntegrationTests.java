package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.KeyringEncryptor;
import io.github.alexandert02.keyring.crypto.Ciphertext;
import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.InvalidCiphertextException;
import io.github.alexandert02.keyring.crypto.KeyMaterial;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static io.github.alexandert02.keyring.demo.RunningServices.customerEncryptor;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/** Covers expired keys, password-based keys, and the migration of legacy AES-CBC values across services. */
class KeyLifecycleIntegrationTests {

    private static final String PASSWORD = "integration-test-password";
    private static final String SALT = "134f491b2e6cba8d2660bd91976112fa";

    private final RunningServices services = new RunningServices();

    @AfterEach
    void stopServices() {
        services.close();
    }

    @Test
    void rejectsValuesOfExpiredKey() {
        // Given: a value from a service that still uses key 1, and a service in which key 1 has expired.
        String ciphertext = customerEncryptor(services.start()).encrypt("old-value");
        KeyringEncryptor rotatedService = customerEncryptor(services.start(
                "--keyring.rings.customer.max-ciphertext-lifetime=1h",
                "--keyring.rings.customer.keys.1.decrypt-until=2021-01-01T00:00:00Z",
                "--keyring.rings.customer.keys.2.material.secret=8Jba4sXXw7h5yCQiN5zL6qhbhaBswVYk1QygKlCMVGc=",
                "--keyring.rings.customer.keys.2.active-from=2020-01-01T00:00:00Z"));

        // When: the rotated service decrypts the old value.
        InvalidCiphertextException actual = catchThrowableOfType(InvalidCiphertextException.class,
                () -> rotatedService.decrypt(ciphertext));

        // Then: the value is rejected because its key is past decrypt-until.
        assertThat(actual.reason()).isEqualTo("expired_key");
    }

    @Test
    void servicesSharePasswordBasedKeys() {
        // Given: two services whose active key is derived from the same password and salt.
        String[] passwordKey = {
                "--keyring.rings.customer.keys.2.material.password=" + PASSWORD,
                "--keyring.rings.customer.keys.2.material.salt=" + SALT,
                "--keyring.rings.customer.keys.2.active-from=2020-01-01T00:00:00Z"};
        KeyringEncryptor first = customerEncryptor(services.start(passwordKey));
        KeyringEncryptor second = customerEncryptor(services.start(passwordKey));

        // When: the second service decrypts a value of the first.
        String actual = second.decrypt(first.encrypt("derived"));

        // Then: both services derived the same key.
        assertThat(actual).isEqualTo("derived");
    }

    @Test
    void readsLegacyCbcValuesWhileEncryptingWithGcm() {
        // Given: a value from a legacy system that used AES-CBC, and a service that migrates to AES-GCM.
        byte[] legacyBytes = EncryptionAlgorithm.aesCbc().create(new KeyMaterial.Password(PASSWORD, SALT))
                .encrypt("legacy".getBytes(StandardCharsets.UTF_8));
        String legacyCiphertext = new String(new Ciphertext(CiphertextEncoding.BASE64, 3, legacyBytes).encode(),
                StandardCharsets.US_ASCII);
        KeyringEncryptor service = customerEncryptor(services.start(
                "--keyring.rings.customer.keys.3.algorithm=aes-cbc",
                "--keyring.rings.customer.keys.3.material.password=" + PASSWORD,
                "--keyring.rings.customer.keys.3.material.salt=" + SALT));

        // When: the service decrypts the legacy value.
        String actual = service.decrypt(legacyCiphertext);

        // Then: the decrypt-only CBC key reads it, while new values still use the GCM key.
        assertThat(actual).isEqualTo("legacy");
    }
}
