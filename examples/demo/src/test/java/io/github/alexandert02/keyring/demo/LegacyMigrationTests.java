package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.config.KeyringProperties.KeyDefinition;
import io.github.alexandert02.keyring.crypto.Ciphertext;
import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.KeyMaterial;
import io.github.alexandert02.keyring.demo.cluster.Service;
import io.github.alexandert02.keyring.demo.cluster.ServiceCluster;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Services migrate tokens of a legacy system and share password-based keys. */
class LegacyMigrationTests {

    private static final String PASSWORD = "integration-test-password";
    private static final String SALT = "134f491b2e6cba8d2660bd91976112fa";

    private final ServiceCluster cluster = new ServiceCluster();

    @AfterEach
    void stopCluster() {
        cluster.close();
    }

    @Test
    void acceptsLegacyCbcTokensAddedAtRuntime() {
        // Given: running instances and a token from a legacy system that used AES-CBC.
        List<Service> services = cluster.start(2);
        byte[] legacyBytes = EncryptionAlgorithm.aesCbc().create(new KeyMaterial.Password(PASSWORD, SALT))
                .encrypt("legacy-customer".getBytes(StandardCharsets.UTF_8));
        String legacyToken = new String(new Ciphertext(CiphertextEncoding.BASE64, 9, legacyBytes).encode(),
                StandardCharsets.US_ASCII);

        // When: the legacy key is added to the store as decrypt-only, and the token reaches a service.
        cluster.keys().putCustomerKey(9, new KeyDefinition("aes-cbc",
                new KeyDefinition.Material(null, PASSWORD, SALT), CiphertextEncoding.BASE64, null, null));
        cluster.awaitAllKnowCustomerKey(9);
        Service.Response actual = services.get(1).verify(legacyToken);

        // Then: the legacy token is accepted without a restart.
        assertThat(actual).isEqualTo(Service.Response.ok("legacy-customer"));
    }

    @Test
    void servicesDeriveTheSameKeyFromPassword() {
        // Given: two instances and a password-based key that becomes active.
        List<Service> services = cluster.start(2);
        Instant switchTime = cluster.clock().instant().plusSeconds(60);
        cluster.keys().putCustomerKey(2, new KeyDefinition("aes-gcm",
                new KeyDefinition.Material(null, PASSWORD, SALT), CiphertextEncoding.BASE64, switchTime, null));
        cluster.awaitAllKnowCustomerKey(2);
        cluster.clock().advance(java.time.Duration.ofSeconds(60));

        // When: one instance issues a token with the derived key and the other verifies it.
        Service.Response actual = services.get(1).verify(services.get(0).issue("derived").requireOk());

        // Then: both instances derived the same key independently.
        assertThat(actual).isEqualTo(Service.Response.ok("derived"));
    }
}
