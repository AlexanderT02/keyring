package io.github.alexandert02.keyring.config;

import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

@ConfigurationProperties("keyring")
public record KeyringProperties(@DefaultValue("PT5M") Duration reloadInterval,
                                @DefaultValue("P7D") Duration warnBefore,
                                @DefaultValue("BASE64") CiphertextEncoding ciphertextEncoding,
                                @DefaultValue Map<String, Ring> rings) {

    public KeyringProperties {
        rings = Map.copyOf(rings);
    }

    public record Ring(boolean primary, @Nullable Duration maxCiphertextLifetime,
                       @DefaultValue Map<Integer, Key> keys) {

        public Ring {
            keys = Map.copyOf(keys);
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
