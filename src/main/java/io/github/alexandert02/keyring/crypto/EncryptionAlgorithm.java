package io.github.alexandert02.keyring.crypto;

import java.util.function.Function;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.security.crypto.encrypt.AesCbcBytesEncryptor;
import org.springframework.security.crypto.encrypt.AesGcmBytesEncryptor;
import org.springframework.security.crypto.encrypt.BytesEncryptor;

/** Creates an encryptor for named key material. Applications may contribute custom beans. */
public interface EncryptionAlgorithm {

    String name();

    default boolean decryptOnly() {
        return false;
    }

    /**
     * Creates an encryptor for the given material.
     *
     * @throws InvalidKeyMaterialException when the material does not fit this algorithm, for example because a
     *                                     secret has an unsupported length
     */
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
            case KeyMaterial.Secret(var key) -> AesGcmBytesEncryptor.withSecretKey(aesKey(key)).build();
            case KeyMaterial.Password(var password, var salt) ->
                    AesGcmBytesEncryptor.withPassword(password, salt).build();
        });
    }

    static EncryptionAlgorithm aesCbc() {
        // CBC is retained solely to decrypt legacy ciphertexts.
        return of("aes-cbc", true, material -> switch (material) {
            case KeyMaterial.Password(var password, var salt) ->
                    AesCbcBytesEncryptor.withPassword(password, salt).build();
            case KeyMaterial.Secret(_) -> throw new InvalidKeyMaterialException(
                    "is not supported by aes-cbc; use password and salt");
        });
    }

    private static SecretKey aesKey(byte[] key) {
        if (key.length != 16 && key.length != 24 && key.length != 32) {
            throw new InvalidKeyMaterialException("must decode to 16, 24, or 32 bytes for AES");
        }
        return new SecretKeySpec(key, "AES");
    }
}
