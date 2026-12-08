package io.github.alexandert02.keyring.crypto;

import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.ring.KeyringConfigurationException;
import io.github.alexandert02.keyring.ring.RingSnapshot;
import io.github.alexandert02.keyring.ring.RingSnapshot.Entry;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.security.crypto.encrypt.BytesEncryptor;
import org.springframework.security.crypto.encrypt.TextEncryptor;

public final class KeyringEncryptor implements BytesEncryptor, TextEncryptor {

    private static final int FORMAT_VERSION = 1;

    private final String ring;
    private final Clock clock;
    private final KeyringMetrics metrics;
    private final AtomicReference<RingSnapshot> snapshot;

    public KeyringEncryptor(String ring, RingSnapshot initialState, Clock clock, KeyringMetrics metrics) {
        this.ring = ring;
        this.clock = clock;
        this.metrics = metrics;
        snapshot = new AtomicReference<>(initialState);
        metrics.updateKnownKeys(ring, initialState);
    }

    public String ring() {
        return ring;
    }

    public RingSnapshot snapshot() {
        return snapshot.get();
    }

    public void replaceSnapshot(RingSnapshot next) {
        snapshot.set(next);
        metrics.updateKnownKeys(ring, next);
    }

    @Override
    public byte[] encrypt(byte[] plaintext) {
        Entry active = snapshot.get().activeKeyAt(clock.instant())
                .orElseThrow(() -> new KeyringConfigurationException(
                        PropertyPath.keyring().rings().ring(ring) + " has no active key"));
        byte[] encrypted = active.encryptor().encrypt(plaintext);
        byte[] packed = new byte[encrypted.length + 2];
        packed[0] = FORMAT_VERSION;
        packed[1] = (byte) active.id();
        System.arraycopy(encrypted, 0, packed, 2, encrypted.length);
        metrics.recordEncrypt(ring, active.id(), active.algorithm());
        return active.ciphertextEncoding().encode(packed);
    }

    @Override
    public byte[] decrypt(byte[] ciphertext) {
        List<byte[]> candidates = decodeCandidates(ciphertext);
        if (candidates.isEmpty()) {
            throw rejected("malformed");
        }
        List<byte[]> supported = candidates.stream()
                .filter(KeyringEncryptor::hasSupportedVersion)
                .toList();
        if (supported.isEmpty()) {
            throw rejected(candidates.stream().allMatch(candidate -> candidate.length == 0)
                    ? "malformed" : "unknown_version");
        }
        if (supported.stream().anyMatch(packed -> packed.length < 3)) {
            throw rejected("malformed");
        }

        boolean unknownKey = false;
        boolean expiredKey = false;
        boolean authenticationFailed = false;
        RingSnapshot current = snapshot.get();
        for (byte[] packed : supported) {
            int keyId = Byte.toUnsignedInt(packed[1]);
            Entry key = current.findKey(keyId).orElse(null);
            if (key == null) {
                unknownKey = true;
                continue;
            }
            if (!key.canDecryptAt(clock.instant())) {
                expiredKey = true;
                continue;
            }
            try {
                byte[] plaintext = key.encryptor().decrypt(java.util.Arrays.copyOfRange(packed, 2, packed.length));
                metrics.recordDecrypt(ring, keyId, key.algorithm());
                return plaintext;
            }
            catch (RuntimeException ex) {
                authenticationFailed = true;
            }
        }
        throw rejected(rejectionReason(authenticationFailed, expiredKey, unknownKey));
    }

    @Override
    public String encrypt(String plaintext) {
        return new String(encrypt(plaintext.getBytes(StandardCharsets.UTF_8)), StandardCharsets.US_ASCII);
    }

    @Override
    public String decrypt(String ciphertext) {
        return new String(decrypt(ciphertext.getBytes(StandardCharsets.US_ASCII)), StandardCharsets.UTF_8);
    }

    private InvalidCiphertextException rejected(String reason) {
        metrics.recordRejected(ring, reason);
        return new InvalidCiphertextException(reason);
    }

    private static List<byte[]> decodeCandidates(byte[] ciphertext) {
        List<byte[]> candidates = new ArrayList<>();
        for (CiphertextEncoding encoding : CiphertextEncoding.values()) {
            try {
                byte[] decoded = encoding.decode(ciphertext);
                if (candidates.stream().noneMatch(candidate -> java.util.Arrays.equals(candidate, decoded))) {
                    candidates.add(decoded);
                }
            }
            catch (IllegalArgumentException ignored) {
                // The other supported encoding may still decode the value.
            }
        }
        return candidates;
    }

    private static boolean hasSupportedVersion(byte[] packed) {
        return packed.length > 0 && Byte.toUnsignedInt(packed[0]) == FORMAT_VERSION;
    }

    private static String rejectionReason(boolean authenticationFailed, boolean expiredKey, boolean unknownKey) {
        if (authenticationFailed) return "authentication_failed";
        if (expiredKey) return "expired_key";
        return unknownKey ? "unknown_key" : "malformed";
    }
}
