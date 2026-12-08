package io.github.alexandert02.keyring.source;

import io.github.alexandert02.keyring.config.KeyringProperties;

import java.util.Map;

/** Supplies the complete current set of ring definitions on every call. */
public interface KeyringSource {

    Map<String, KeyringProperties.KeySet> load();
}
