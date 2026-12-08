package io.github.alexandert02.keyring.config;

import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import static java.util.Objects.nonNull;

/** Bindable keyring settings. Map keys identify configured key sets and key IDs. */
@ConfigurationProperties("keyring")
public record KeyringProperties(@DefaultValue("PT5M") Duration reloadInterval,
                                @DefaultValue("P7D") Duration warnBefore,
                                @DefaultValue Map<String, KeySet> rings) {

    public KeyringProperties {
        rings = Map.copyOf(rings);
    }

    /** Settings for one named set of keys sharing encryption and rotation behavior. */
    public record KeySet(boolean primary,
                         @Nullable Duration maxCiphertextLifetime,
                         @DefaultValue Map<Integer, KeyDefinition> keys) {

        public KeySet {
            keys = Map.copyOf(keys);
        }
    }

    /** Material and lifecycle settings for one key ID. */
    public record KeyDefinition(@DefaultValue("aes-gcm") String algorithm,
                                @DefaultValue Material material,
                                @DefaultValue("BASE64") CiphertextEncoding ciphertextEncoding,
                                @Nullable Instant activeFrom, @Nullable Instant decryptUntil) {

        @Override
        public String toString() {
            return "KeyDefinition[algorithm=" + algorithm + ", ciphertextEncoding=" + ciphertextEncoding
                    + ", activeFrom=" + activeFrom
                    + ", decryptUntil=" + decryptUntil + "]";
        }

        /** Secret key or password-derived key settings. */
        public record Material(@Nullable String secret, @Nullable String password, @Nullable String salt) {

            @Override
            public String toString() {
                return "Material[configured=" + (nonNull(secret) || nonNull(password)) + "]";
            }
        }
    }
}
