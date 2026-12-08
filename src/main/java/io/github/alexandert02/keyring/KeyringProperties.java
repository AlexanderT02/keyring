package io.github.alexandert02.keyring;

import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("keyring")
public record KeyringProperties(Duration reloadInterval, Duration warnBefore, Map<String, Ring> rings) {

    public KeyringProperties {
        reloadInterval = Objects.requireNonNullElse(reloadInterval, Duration.ofMinutes(5));
        warnBefore = Objects.requireNonNullElse(warnBefore, Duration.ofDays(7));
        rings = Map.copyOf(Objects.requireNonNullElse(rings, Map.of()));
    }

    public record Ring(boolean primary, Duration maxCiphertextLifetime, Map<Integer, Key> keys) {

        public Ring {
            keys = Map.copyOf(Objects.requireNonNullElse(keys, Map.of()));
        }
    }

    public record Key(String algorithm, String secret, String password, String salt,
                      java.time.Instant activeFrom, java.time.Instant decryptUntil) {

        @Override
        public String toString() {
            return "Key[algorithm=" + algorithm + ", activeFrom=" + activeFrom
                    + ", decryptUntil=" + decryptUntil + "]";
        }
    }
}
