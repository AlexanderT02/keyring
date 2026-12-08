package io.github.alexandert02.keyring.crypto;

import io.github.alexandert02.keyring.ring.KeyringConfigurationException;

import java.util.function.Function;
import org.springframework.security.crypto.encrypt.AesCbcBytesEncryptor;
import org.springframework.security.crypto.encrypt.AesGcmBytesEncryptor;
import org.springframework.security.crypto.encrypt.BytesEncryptor;

/** Creates an encryptor for named key material. Applications may contribute custom beans. */
public interface EncryptionAlgorithm {

    String name();

    default boolean decryptOnly() {
        return false;
    }

    BytesEncryptor create(KeyMaterial material);

    static EncryptionAlgorithm of(String name, boolean decryptOnly,
                                  Function<KeyMaterial, BytesEncryptor> factory) {
        return new EncryptionAlgorithm() {
            @Override
            public String name() {
                return name;
            }

            @Override
            public boolean decryptOnly() {
                return decryptOnly;
            }

            @Override
            public BytesEncryptor create(KeyMaterial material) {
                return factory.apply(material);
            }
        };
    }

    static EncryptionAlgorithm aesGcm() {
        return of("aes-gcm", false, material -> switch (material) {
            case KeyMaterial.Secret secret -> AesGcmBytesEncryptor.withSecretKey(secret.key()).build();
            case KeyMaterial.Password password ->
                    AesGcmBytesEncryptor.withPassword(password.password(), password.salt()).build();
        });
    }

    static EncryptionAlgorithm aesCbc() {
        // CBC is retained solely to decrypt legacy ciphertexts.
        return of("aes-cbc", true, material -> switch (material) {
            case KeyMaterial.Password password ->
                    AesCbcBytesEncryptor.withPassword(password.password(), password.salt()).build();
            case KeyMaterial.Secret ignored -> throw new KeyringConfigurationException(
                    "aes-cbc requires password and salt");
        });
    }
}
