package io.github.alexandert02.keyring.config;

import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;

import static java.util.Objects.requireNonNullElse;

@ConfigurationProperties("keyring")
public record KeyringProperties(Duration reloadInterval, Duration warnBefore,
                                CiphertextEncoding ciphertextEncoding, Map<String, Ring> rings) {

    public KeyringProperties(@Nullable Duration reloadInterval, @Nullable Duration warnBefore,
                             @Nullable CiphertextEncoding ciphertextEncoding, @Nullable Map<String, Ring> rings) {
        this.reloadInterval = requireNonNullElse(reloadInterval, Duration.ofMinutes(5));
        this.warnBefore = requireNonNullElse(warnBefore, Duration.ofDays(7));
        this.ciphertextEncoding = requireNonNullElse(ciphertextEncoding, CiphertextEncoding.BASE64);
        this.rings = Map.copyOf(requireNonNullElse(rings, Map.of()));
    }

    public record Ring(boolean primary, @Nullable Duration maxCiphertextLifetime,
                       Map<Integer, Key> keys) {

        public Ring(boolean primary, @Nullable Duration maxCiphertextLifetime,
                    @Nullable Map<Integer, Key> keys) {
            this.primary = primary;
            this.maxCiphertextLifetime = maxCiphertextLifetime;
            this.keys = Map.copyOf(requireNonNullElse(keys, Map.of()));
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
