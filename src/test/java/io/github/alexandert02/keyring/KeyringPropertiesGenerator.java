package io.github.alexandert02.keyring;

import java.time.Duration;
import java.util.Map;

final class KeyringPropertiesGenerator {

    KeyringProperties defaultValues() {
        return new KeyringProperties(Duration.ofMinutes(5), Duration.ofDays(7), Map.of());
    }
}
