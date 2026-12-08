package io.github.alexandert02.keyring.crypto;

import java.util.Base64;

public enum CiphertextEncoding {
    BASE64(Base64.getEncoder()),
    BASE64_URL(Base64.getUrlEncoder().withoutPadding());

    private final Base64.Encoder encoder;

    CiphertextEncoding(Base64.Encoder encoder) {
        this.encoder = encoder;
    }

    public byte[] encode(byte[] bytes) {
        return encoder.encode(bytes);
    }

    public static byte[] decode(byte[] bytes) {
        try {
            return Base64.getDecoder().decode(bytes);
        }
        catch (IllegalArgumentException ex) {
            return Base64.getUrlDecoder().decode(bytes);
        }
    }
}
