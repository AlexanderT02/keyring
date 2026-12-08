package io.github.alexandert02.keyring.demo.cluster;

import io.github.alexandert02.keyring.config.KeyringProperties.KeyDefinition;
import io.github.alexandert02.keyring.config.KeyringProperties.KeySet;
import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import io.github.alexandert02.keyring.source.KeyringSource;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * A secret store shared by every service of a cluster, standing in for Vault or a cloud secret manager. Operators
 * change it while services run; each service picks up the change on its next scheduled reload.
 */
public final class SharedKeyStore implements KeyringSource {

    public static final String CUSTOMER_KEY_1 = "1osmZqtnik++MwgYUlovNXwQetelsXNWfCV267NomEE=";
    public static final String CUSTOMER_KEY_2 = "8Jba4sXXw7h5yCQiN5zL6qhbhaBswVYk1QygKlCMVGc=";
    public static final String OTHER_KEY = "Ne3EvqvgmohtKvUv2em/+GlO8rRj0qyX9HldgVQMNtY=";
    private static final String PAYMENT_KEY_1 = "48oInFo1Glik1IjPQSzzcnG0/QEF6QjWpRL9WtCNGJI=";

    /** How long an issued token is used; old keys must keep decrypting at least this long after a switch. */
    public static final Duration TOKEN_LIFETIME = Duration.ofMinutes(10);

    private final Map<String, KeySet> rings = new HashMap<>();

    SharedKeyStore() {
        rings.put("customer", new KeySet(true, TOKEN_LIFETIME, Map.of(1, secret(CUSTOMER_KEY_1, null, null))));
        rings.put("payment", new KeySet(false, null, Map.of(1, new KeyDefinition("aes-gcm",
                new KeyDefinition.Material(PAYMENT_KEY_1, null, null), CiphertextEncoding.BASE64_URL, null, null))));
    }

    @Override
    public synchronized Map<String, KeySet> load() {
        return Map.copyOf(rings);
    }

    /** Adds or replaces one key of the customer ring, as an operator would in the secret store. */
    public synchronized void putCustomerKey(int id, KeyDefinition key) {
        KeySet customer = rings.get("customer");
        Map<Integer, KeyDefinition> keys = new HashMap<>(customer.keys());
        keys.put(id, key);
        rings.put("customer", new KeySet(customer.primary(), customer.maxCiphertextLifetime(), keys));
    }

    public synchronized void removeCustomerKey(int id) {
        KeySet customer = rings.get("customer");
        Map<Integer, KeyDefinition> keys = new HashMap<>(customer.keys());
        keys.remove(id);
        rings.put("customer", new KeySet(customer.primary(), customer.maxCiphertextLifetime(), keys));
    }

    public static KeyDefinition secret(String secret, @Nullable Instant activeFrom, @Nullable Instant decryptUntil) {
        return new KeyDefinition("aes-gcm", new KeyDefinition.Material(secret, null, null), CiphertextEncoding.BASE64,
                activeFrom, decryptUntil);
    }
}
