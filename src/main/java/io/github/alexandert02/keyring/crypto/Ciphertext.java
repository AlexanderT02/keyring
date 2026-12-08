package io.github.alexandert02.keyring.crypto;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static java.util.Objects.requireNonNull;

public record Ciphertext(CiphertextEncoding encoding, int keyId, byte[] encryptedBytes) {

    private static final int CURRENT_VERSION = 2;
    private static final int LEGACY_VERSION = 1;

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
        for (CiphertextEncoding encoding : CiphertextEncoding.values()) {
            if (text.startsWith(encoding.prefix())) {
                return decodePacked(encoding, encoding.decode(text.substring(encoding.prefix().length())
                        .getBytes(StandardCharsets.US_ASCII)), CURRENT_VERSION);
            }
        }
        return decodeLegacy(value);
    }

    private static Ciphertext decodeLegacy(byte[] value) {
        List<LegacyCandidate> candidates = new ArrayList<>();
        for (CiphertextEncoding encoding : CiphertextEncoding.values()) {
            try {
                byte[] packed = encoding.decode(value);
                if (candidates.stream().noneMatch(candidate -> Arrays.equals(candidate.packed(), packed))) {
                    candidates.add(new LegacyCandidate(encoding, packed));
                }
            }
            catch (IllegalArgumentException ignored) {
                // Legacy ciphertext does not identify its encoding.
            }
        }
        for (LegacyCandidate candidate : candidates) {
            byte[] packed = candidate.packed();
            if (hasVersion(packed, LEGACY_VERSION) && packed.length >= 3) {
                return new Ciphertext(candidate.encoding(), Byte.toUnsignedInt(packed[1]),
                        Arrays.copyOfRange(packed, 2, packed.length));
            }
        }
        if (candidates.stream().map(LegacyCandidate::packed).anyMatch(packed -> packed.length > 0
                && Byte.toUnsignedInt(packed[0]) != LEGACY_VERSION)) {
            throw new CiphertextFormatException("unknown_version");
        }
        throw new CiphertextFormatException("malformed");
    }

    private static Ciphertext decodePacked(CiphertextEncoding encoding, byte[] packed, int version) {
        if (packed.length == 0 || !hasVersion(packed, version)) {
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

    private record LegacyCandidate(CiphertextEncoding encoding, byte[] packed) {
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
