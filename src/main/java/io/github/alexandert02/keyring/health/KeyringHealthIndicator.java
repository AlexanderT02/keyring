package io.github.alexandert02.keyring.health;

import io.github.alexandert02.keyring.crypto.KeyringEncryptor;
import io.github.alexandert02.keyring.ring.KeyringReloader;
import java.time.Clock;
import java.util.Optional;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;

/** Reports the keyring state loaded in this application instance. */
public final class KeyringHealthIndicator implements HealthIndicator {

    private final List<KeyringEncryptor> encryptors;
    private final KeyringReloader reloader;
    private final Clock clock;

    public KeyringHealthIndicator(List<KeyringEncryptor> encryptors, KeyringReloader reloader, Clock clock) {
        this.encryptors = List.copyOf(encryptors);
        this.reloader = reloader;
        this.clock = clock;
    }

    @Override
    public Health health() {
        KeyringReloader.ReloadStatus reload = reloader.status();
        Map<String, Object> activeKeys = new LinkedHashMap<>();
        for (KeyringEncryptor encryptor : encryptors) {
            activeKeys.put(encryptor.ring(), encryptor.snapshot().activeKeyAt(clock.instant())
                    .<Object>map(key -> key.id()).orElse("none"));
        }
        Health.Builder health = Health.up().withDetail("activeKeys", activeKeys);
        Optional.ofNullable(reload.lastAttempt()).ifPresent(attempt -> {
            health.withDetail("lastReloadAttempt", attempt);
            health.withDetail("lastReloadSuccessful", reload.lastAttemptSuccessful());
        });
        Optional.ofNullable(reload.lastSuccess())
                .ifPresent(success -> health.withDetail("lastSuccessfulReload", success));
        return health.build();
    }
}
