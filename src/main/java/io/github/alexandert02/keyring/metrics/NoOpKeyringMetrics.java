package io.github.alexandert02.keyring.metrics;

import io.github.alexandert02.keyring.ring.RingSnapshot;

public class NoOpKeyringMetrics implements KeyringMetrics {

    @Override
    public void recordEncrypt(String ring, int keyId, String algorithm) {
    }

    @Override
    public void recordDecrypt(String ring, int keyId, String algorithm) {
    }

    @Override
    public void recordRejected(String ring, String reason) {
    }

    @Override
    public void recordReload(boolean success) {
    }

    @Override
    public void updateKnownKeys(String ring, RingSnapshot state) {
    }
}
