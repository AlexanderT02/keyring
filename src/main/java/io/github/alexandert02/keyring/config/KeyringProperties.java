package io.github.alexandert02.keyring.config;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("keyring")
@NullMarked
public record KeyringProperties(Duration reloadInterval, Duration warnBefore, Map<String, Ring> rings) {

    public KeyringProperties(@Nullable Duration reloadInterval, @Nullable Duration warnBefore,
                             @Nullable Map<String, Ring> rings) {
        this.reloadInterval = Objects.requireNonNullElse(reloadInterval, Duration.ofMinutes(5));
        this.warnBefore = Objects.requireNonNullElse(warnBefore, Duration.ofDays(7));
        this.rings = Map.copyOf(Objects.requireNonNullElse(rings, Map.of()));
    }

    public record Ring(boolean primary, @Nullable Duration maxCiphertextLifetime,
                       Map<Integer, Key> keys) {

        public Ring(boolean primary, @Nullable Duration maxCiphertextLifetime,
                    @Nullable Map<Integer, Key> keys) {
            this.primary = primary;
            this.maxCiphertextLifetime = maxCiphertextLifetime;
            this.keys = Map.copyOf(Objects.requireNonNullElse(keys, Map.of()));
        }
    }

    public record Key(@Nullable String algorithm, @Nullable String secret,
                      @Nullable String password, @Nullable String salt,
                      @Nullable Instant activeFrom, @Nullable Instant decryptUntil) {

        @Override
        public String toString() {
            return "Key[algorithm=" + algorithm + ", activeFrom=" + activeFrom
                    + ", decryptUntil=" + decryptUntil + "]";
        }
    }
}
