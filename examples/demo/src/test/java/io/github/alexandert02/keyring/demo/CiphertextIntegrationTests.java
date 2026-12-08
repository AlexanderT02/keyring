package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.KeyringEncryptor;
import io.github.alexandert02.keyring.crypto.InvalidCiphertextException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/** Checks the ciphertext format and how a service treats manipulated or malformed input. */
@SpringBootTest
class CiphertextIntegrationTests {

    @Autowired
    @Qualifier("customerEncryptor")
    private KeyringEncryptor customerEncryptor;

    @Autowired
    @Qualifier("paymentEncryptor")
    private KeyringEncryptor paymentEncryptor;

    @Test
    void rejectsTamperedCiphertext() {
        // Given: a valid ciphertext with one character of the encrypted payload changed.
        String ciphertext = customerEncryptor.encrypt("untouched");
        int position = ciphertext.length() - 6;
        char replacement = ciphertext.charAt(position) == 'A' ? 'B' : 'A';
        String tampered = ciphertext.substring(0, position) + replacement + ciphertext.substring(position + 1);

        // When: the tampered value is decrypted.
        InvalidCiphertextException actual = catchThrowableOfType(InvalidCiphertextException.class,
                () -> customerEncryptor.decrypt(tampered));

        // Then: AES-GCM authentication detects the change.
        assertThat(actual.reason()).isEqualTo("authentication_failed");
    }

    @Test
    void rejectsMalformedInput() {
        // Given: a value that is not a keyring ciphertext.
        String input = "not a ciphertext";

        // When: it is decrypted.
        InvalidCiphertextException actual = catchThrowableOfType(InvalidCiphertextException.class,
                () -> customerEncryptor.decrypt(input));

        // Then: it is rejected as malformed.
        assertThat(actual.reason()).isEqualTo("malformed");
    }

    @Test
    void producesUrlSafeCiphertextForBase64UrlRing() {
        // Given: the payment ring, whose key is configured with base64-url encoding.

        // When: many values are encrypted, so that every Base64 character is likely to appear.
        String joined = String.join("", java.util.stream.IntStream.range(0, 50)
                .mapToObj(index -> paymentEncryptor.encrypt("value-" + index)).toList());

        // Then: only the prefix and URL-safe characters without padding appear.
        assertThat(joined).matches("(b64url:[A-Za-z0-9_-]+)+");
    }
}
