package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
import io.github.alexandert02.keyring.crypto.KeyMaterial;
import io.github.alexandert02.keyring.ring.KeyringConfigurationException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.encrypt.AesGcmBytesEncryptor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EncryptionAlgorithmsTests {

    @Test
    void exposesRegisteredNamesInSortedOrder() {
        // Given: algorithms registered in a different order than their names.
        EncryptionAlgorithms algorithms = new EncryptionAlgorithms(
                List.of(EncryptionAlgorithm.aesGcm(), EncryptionAlgorithm.aesCbc()));

        // When: the registered names are requested.

        // Then: names are stable for diagnostics.
        assertThat(algorithms.names()).containsExactly("aes-cbc", "aes-gcm");
    }

    @Test
    void findsAlgorithmByName() {
        // Given: an algorithm registry.
        EncryptionAlgorithm expected = EncryptionAlgorithm.aesGcm();
        EncryptionAlgorithms algorithms = new EncryptionAlgorithms(List.of(expected));

        // When: an algorithm is looked up by name.

        // Then: the matching algorithm is returned as an optional value.
        assertThat(algorithms.find("aes-gcm")).containsSame(expected);
    }

    @Test
    void reportsMissingAlgorithmAsEmpty() {
        // Given: an algorithm registry.
        EncryptionAlgorithms algorithms = new EncryptionAlgorithms(List.of(EncryptionAlgorithm.aesGcm()));

        // When: an unknown algorithm is looked up.

        // Then: the lookup has no result.
        assertThat(algorithms.find("unknown")).isEmpty();
    }

    @Test
    void rejectsDuplicateAlgorithmNames() {
        // Given: two algorithms with the same name.
        EncryptionAlgorithm first = EncryptionAlgorithm.aesGcm();
        EncryptionAlgorithm duplicate = EncryptionAlgorithm.of("aes-gcm", false,
                material -> encryptor(material));

        // When: both algorithms are registered.

        // Then: registration fails with the duplicate name.
        assertThatThrownBy(() -> new EncryptionAlgorithms(List.of(first, duplicate)))
                .isInstanceOf(KeyringConfigurationException.class)
                .hasMessage("Duplicate encryption algorithm: aes-gcm");
    }

    private static org.springframework.security.crypto.encrypt.BytesEncryptor encryptor(KeyMaterial material) {
        return switch (material) {
            case KeyMaterial.Secret(var key) -> AesGcmBytesEncryptor.withSecretKey(key).build();
            case KeyMaterial.Password(var password, var salt) ->
                    AesGcmBytesEncryptor.withPassword(password, salt).build();
        };
    }
}
