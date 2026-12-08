package io.github.alexandert02.keyring.crypto;

import java.util.Base64;

public enum CiphertextEncoding {
    BASE64(Base64.getEncoder(), Base64.getDecoder()),
    BASE64_URL(Base64.getUrlEncoder().withoutPadding(), Base64.getUrlDecoder());

    private final Base64.Encoder encoder;
    private final Base64.Decoder decoder;

    CiphertextEncoding(Base64.Encoder encoder, Base64.Decoder decoder) {
        this.encoder = encoder;
        this.decoder = decoder;
    }

    public byte[] encode(byte[] bytes) {
        return encoder.encode(bytes);
    }

    public byte[] decode(byte[] bytes) {
        return decoder.decode(bytes);
    }
}
