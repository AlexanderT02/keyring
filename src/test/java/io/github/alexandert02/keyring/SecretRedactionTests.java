package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.KeyMaterial;
import java.util.Base64;
import java.util.Map;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SecretRedactionTests {

    @Test
    void redactsKeyMaterialFromStringRepresentations() {
        // Given: property and runtime key material containing recognizable values.
        String secret = Base64.getEncoder().encodeToString(new byte[32]);
        String password = "private-password";
        String salt = "0011223344556677";
        KeyringProperties.Key propertyKey = new KeyringProperties.Key("aes-gcm", secret, password,
                salt, null, null);
        KeyringProperties properties = new KeyringProperties(null, null,
                Map.of("customer", new KeyringProperties.Ring(false, null, Map.of(1, propertyKey))));
        KeyMaterial.Secret secretMaterial = new KeyMaterial.Secret(new SecretKeySpec(new byte[32], "AES"));
        KeyMaterial.Password passwordMaterial = new KeyMaterial.Password(password, salt);

        // When: values are formatted for diagnostics.
        String actual = properties + " " + propertyKey + " " + secretMaterial + " " + passwordMaterial;

        // Then: no configured secret or password appears.
        assertThat(actual).doesNotContain(secret, password, salt);
    }
}
