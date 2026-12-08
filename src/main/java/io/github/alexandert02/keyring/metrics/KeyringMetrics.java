package io.github.alexandert02.keyring.metrics;

import io.github.alexandert02.keyring.ring.RingSnapshot;

/** Records keyring operations without requiring a metrics implementation on the classpath. */
public interface KeyringMetrics {

    void recordEncrypt(String ring, int keyId, String algorithm);

    void recordDecrypt(String ring, int keyId, String algorithm);

    void recordRejected(String ring, String reason);

    void recordReload(boolean success);

    void updateKnownKeys(String ring, RingSnapshot state);
}
