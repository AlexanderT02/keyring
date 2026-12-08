package io.github.alexandert02.keyring;

public final class NoOpKeyringMetrics implements KeyringMetrics {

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
    public void updateKnownKeys(String ring, RingState state) {
    }
}
