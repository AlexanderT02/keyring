package io.github.alexandert02.keyring.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Optional;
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

    static Optional<Decoded> decodePrefixed(byte[] value) {
        String text = new String(value, StandardCharsets.US_ASCII);
        return java.util.Arrays.stream(values())
                .filter(encoding -> text.startsWith(encoding.prefix))
                .findFirst()
                .flatMap(encoding -> decode(encoding, text));
    }

    private static Optional<Decoded> decode(CiphertextEncoding encoding, String text) {
        try {
            byte[] content = text.substring(encoding.prefix.length()).getBytes(StandardCharsets.US_ASCII);
            return Optional.of(new Decoded(encoding, encoding.decode(content)));
        }
        catch (IllegalArgumentException ex) {
            return Optional.empty();
        }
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

    record Decoded(CiphertextEncoding encoding, byte[] packed) {
    }
}
