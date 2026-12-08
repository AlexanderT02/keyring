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

    public KeyringProperties {
        reloadInterval = requireNonNullElse(reloadInterval, Duration.ofMinutes(5));
        warnBefore = requireNonNullElse(warnBefore, Duration.ofDays(7));
        ciphertextEncoding = requireNonNullElse(ciphertextEncoding, CiphertextEncoding.BASE64);
        rings = Map.copyOf(requireNonNullElse(rings, Map.of()));
    }

    public record Ring(boolean primary, @Nullable Duration maxCiphertextLifetime,
                       Map<Integer, Key> keys) {

        public Ring {
            keys = Map.copyOf(requireNonNullElse(keys, Map.of()));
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
