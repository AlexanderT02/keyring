package io.github.alexandert02.keyring.crypto;

import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.ring.KeyringConfigurationException;
import io.github.alexandert02.keyring.ring.RingState;
import io.github.alexandert02.keyring.ring.RingState.Entry;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.Nullable;
import org.springframework.security.crypto.encrypt.BytesEncryptor;
import org.springframework.security.crypto.encrypt.TextEncryptor;

import static java.util.Objects.isNull;

public final class KeyringEncryptor implements BytesEncryptor, TextEncryptor {

    private static final int FORMAT_VERSION = 1;

    private final String ring;
    private final Clock clock;
    private final KeyringMetrics metrics;
    private final AtomicReference<RingState> state;

    public KeyringEncryptor(String ring, RingState initialState, Clock clock, KeyringMetrics metrics) {
        this.ring = ring;
        this.clock = clock;
        this.metrics = metrics;
        state = new AtomicReference<>(initialState);
        metrics.updateKnownKeys(ring, initialState);
    }

    public String ring() {
        return ring;
    }

    public RingState state() {
        return state.get();
    }

    public void replaceState(RingState next) {
        state.set(next);
        metrics.updateKnownKeys(ring, next);
    }

    @Override
    public byte[] encrypt(byte[] plaintext) {
        @Nullable Entry active = state.get().activeAt(clock.instant());
        if (isNull(active)) {
            throw new KeyringConfigurationException("keyring.rings." + ring + " has no active key");
        }
        byte[] encrypted = active.encryptor().encrypt(plaintext);
        byte[] packed = new byte[encrypted.length + 2];
        packed[0] = FORMAT_VERSION;
        packed[1] = (byte) active.id();
        System.arraycopy(encrypted, 0, packed, 2, encrypted.length);
        metrics.recordEncrypt(ring, active.id(), active.algorithm());
        return Base64.getUrlEncoder().withoutPadding().encode(packed);
    }

    @Override
    public byte[] decrypt(byte[] ciphertext) {
        byte[] packed;
        try {
            packed = Base64.getUrlDecoder().decode(ciphertext);
        }
        catch (IllegalArgumentException ex) {
            throw rejected("malformed");
        }
        if (packed.length < 3) {
            throw rejected("malformed");
        }
        if (Byte.toUnsignedInt(packed[0]) != FORMAT_VERSION) {
            throw rejected("unknown_version");
        }
        int keyId = Byte.toUnsignedInt(packed[1]);
        @Nullable Entry key = state.get().key(keyId);
        if (isNull(key)) {
            throw rejected("unknown_key");
        }
        if (!key.canDecryptAt(clock.instant())) {
            throw rejected("expired_key");
        }
        try {
            byte[] plaintext = key.encryptor().decrypt(java.util.Arrays.copyOfRange(packed, 2, packed.length));
            metrics.recordDecrypt(ring, keyId, key.algorithm());
            return plaintext;
        }
        catch (RuntimeException ex) {
            throw rejected("authentication_failed");
        }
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
}
