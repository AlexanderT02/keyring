package io.github.alexandert02.keyring.crypto;

import java.util.Base64;

public enum CiphertextEncoding {
    BASE64("b64:"),
    BASE64_URL("b64url:");

    private final String prefix;

    CiphertextEncoding(String prefix) {
        this.prefix = prefix;
    }

    public String prefix() {
        return prefix;
    }

    public byte[] encode(byte[] bytes) {
        return switch (this) {
            case BASE64 -> Base64.getEncoder().encode(bytes);
            case BASE64_URL -> Base64.getUrlEncoder().withoutPadding().encode(bytes);
        };
    }

    public byte[] decode(byte[] bytes) {
        return switch (this) {
            case BASE64 -> Base64.getDecoder().decode(bytes);
            case BASE64_URL -> Base64.getUrlDecoder().decode(bytes);
        };
    }
}
