package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.KeyringEncryptor;
import io.github.alexandert02.keyring.crypto.InvalidCiphertextException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Issues and verifies tokens, as a service would that hands encrypted values to other services. Every service
 * instance with the same ring configuration accepts the tokens of the others.
 */
@RestController
@RequestMapping(path = "/tokens", consumes = MediaType.TEXT_PLAIN_VALUE, produces = MediaType.TEXT_PLAIN_VALUE)
class TokenController {

    private final KeyringEncryptor encryptor;

    TokenController(KeyringEncryptor encryptor) {
        this.encryptor = encryptor;
    }

    @PostMapping
    String issue(@RequestBody String value) {
        return encryptor.encrypt(value);
    }

    @PostMapping("/verify")
    String verify(@RequestBody String token) {
        return encryptor.decrypt(token);
    }

    /** Rejected tokens are an authentication failure for the caller; the reason helps operators. */
    @ExceptionHandler(InvalidCiphertextException.class)
    ResponseEntity<String> rejected(InvalidCiphertextException ex) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).contentType(MediaType.TEXT_PLAIN).body(ex.reason());
    }
}
