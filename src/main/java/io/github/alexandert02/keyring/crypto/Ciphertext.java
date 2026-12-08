package io.github.alexandert02.keyring.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.EnumSet;

import static java.util.Objects.requireNonNull;

public record Ciphertext(CiphertextEncoding encoding, int keyId, byte[] encryptedBytes) {

    private static final int CURRENT_VERSION = 2;

    public Ciphertext {
        encoding = requireNonNull(encoding);
        if (keyId < 0 || keyId > 255) {
            throw new IllegalArgumentException("Key ID must be between 0 and 255");
        }
        encryptedBytes = requireNonNull(encryptedBytes).clone();
    }

    @Override
    public byte[] encryptedBytes() {
        return encryptedBytes.clone();
    }

    public byte[] encode() {
        byte[] packed = new byte[encryptedBytes.length + 2];
        packed[0] = CURRENT_VERSION;
        packed[1] = (byte) keyId;
        System.arraycopy(encryptedBytes, 0, packed, 2, encryptedBytes.length);
        byte[] encoded = encoding.encode(packed);
        byte[] prefix = encoding.prefix().getBytes(StandardCharsets.US_ASCII);
        byte[] result = Arrays.copyOf(prefix, prefix.length + encoded.length);
        System.arraycopy(encoded, 0, result, prefix.length, encoded.length);
        return result;
    }

    public static Ciphertext decode(byte[] value) {
        String text = new String(value, StandardCharsets.US_ASCII);
        for (CiphertextEncoding encoding : EnumSet.allOf(CiphertextEncoding.class)) {
            if (text.startsWith(encoding.prefix())) {
                String token = text.substring(encoding.prefix().length());
                return decodeToken(encoding, token);
            }
        }
        throw new CiphertextFormatException("malformed");
    }

    private static Ciphertext decodeToken(CiphertextEncoding encoding, String token) {
        try {
            byte[] packed = encoding.decode(token.getBytes(StandardCharsets.US_ASCII));
            return decodePacked(encoding, packed);
        }
        catch (IllegalArgumentException ex) {
            throw new CiphertextFormatException("malformed");
        }
    }

    private static Ciphertext decodePacked(CiphertextEncoding encoding, byte[] packed) {
        if (packed.length == 0 || !hasVersion(packed, CURRENT_VERSION)) {
            throw new CiphertextFormatException("unknown_version");
        }
        if (packed.length < 3) {
            throw new CiphertextFormatException("malformed");
        }
        return new Ciphertext(encoding, Byte.toUnsignedInt(packed[1]), Arrays.copyOfRange(packed, 2, packed.length));
    }

    private static boolean hasVersion(byte[] packed, int version) {
        return packed.length > 0 && Byte.toUnsignedInt(packed[0]) == version;
    }

    public static final class CiphertextFormatException extends RuntimeException {

        private final String reason;

        private CiphertextFormatException(String reason) {
            super(reason);
            this.reason = reason;
        }

        public String reason() {
            return reason;
        }
    }
}
