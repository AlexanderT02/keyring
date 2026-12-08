package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.crypto.Ciphertext;
import io.github.alexandert02.keyring.crypto.InvalidCiphertextException;
import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.config.KeyringConfigurationException;
import io.github.alexandert02.keyring.ring.RingSnapshot;
import io.github.alexandert02.keyring.ring.RingSnapshot.Entry;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.security.crypto.encrypt.BytesEncryptor;
import org.springframework.security.crypto.encrypt.TextEncryptor;

public final class KeyringEncryptor implements BytesEncryptor, TextEncryptor {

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

    void replaceSnapshot(RingSnapshot next) {
        snapshot.set(next);
        metrics.updateKnownKeys(ring, next);
    }

    @Override
    public byte[] encrypt(byte[] plaintext) {
        Entry active = snapshot.get().activeKeyAt(clock.instant())
                .orElseThrow(() -> new KeyringConfigurationException(
                        PropertyPath.keyring().rings().ring(ring) + " has no active key"));
        byte[] encrypted = active.encryptor().encrypt(plaintext);
        metrics.recordEncrypt(ring, active.id(), active.algorithm());
        return new Ciphertext(active.ciphertextEncoding(), active.id(), encrypted).encode();
    }

    @Override
    public byte[] decrypt(byte[] ciphertext) {
        Ciphertext message;
        try {
            message = Ciphertext.decode(ciphertext);
        }
        catch (Ciphertext.CiphertextFormatException ex) {
            throw rejected(ex.reason());
        }
        int keyId = message.keyId();
        Entry key = snapshot.get().findKey(keyId).orElseThrow(() -> rejected("unknown_key"));
        if (!key.canDecryptAt(clock.instant())) {
            throw rejected("expired_key");
        }
        try {
            byte[] plaintext = key.encryptor().decrypt(message.encryptedBytes());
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
