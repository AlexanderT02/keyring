package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.KeyMaterial;
import java.util.Base64;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SecretRedactionTests {

    private final KeyringPropertiesGenerator generator = new KeyringPropertiesGenerator();

    @Test
    void redactsKeyMaterialFromStringRepresentations() {
        // Given: property and runtime key material containing recognizable values.
        String secret = Base64.getEncoder().encodeToString(new byte[32]);
        String password = "private-password";
        String salt = "0011223344556677";
        KeyringProperties.KeyDefinition propertyKey = new KeyringProperties.KeyDefinition("aes-gcm",
                new KeyringProperties.KeyDefinition.Material(secret, password, salt),
                io.github.alexandert02.keyring.crypto.CiphertextEncoding.BASE64, null, null);
        KeyringProperties properties = generator.builder()
                .ring("customer", ring -> ring.key(1, propertyKey)).build();
        KeyMaterial.Secret secretMaterial = new KeyMaterial.Secret(new SecretKeySpec(new byte[32], "AES"));
        KeyMaterial.Password passwordMaterial = new KeyMaterial.Password(password, salt);

        // When: values are formatted for diagnostics.
        String actual = properties + " " + propertyKey + " " + secretMaterial + " " + passwordMaterial;

        // Then: no configured secret or password appears.
        assertThat(actual).doesNotContain(secret, password, salt);
    }
}
