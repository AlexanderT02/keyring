package io.github.alexandert02.keyring.config;

import io.github.alexandert02.keyring.crypto.CiphertextEncoding;
import io.github.alexandert02.keyring.crypto.KeyringEncryptor;
import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.ring.KeyringConfigurationException;
import io.github.alexandert02.keyring.ring.RingSnapshot;
import io.github.alexandert02.keyring.ring.RingValidator;
import io.github.alexandert02.keyring.source.KeyringSource;

import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import static java.util.Objects.requireNonNull;

final class KeyringEncryptorFactory {

    private static final Log LOG = LogFactory.getLog(KeyringEncryptorFactory.class);

    private final Map<String, RingSnapshot> initialStates;
    private final Clock clock;
    private final KeyringMetrics metrics;
    private final CiphertextEncoding encoding;

    KeyringEncryptorFactory(KeyringProperties properties, KeyringSource source, RingValidator validator,
                            Clock clock, KeyringMetrics metrics) {
        this.clock = clock;
        this.metrics = metrics;
        this.encoding = properties.ciphertextEncoding();

        Map<String, KeyringProperties.KeySet> definitions = source.load();
        if (!definitions.keySet().equals(properties.rings().keySet())) {
            throw new KeyringConfigurationException(PropertyPath.keyring().rings()
                    + " names must match the configured rings");
        }

        Instant now = clock.instant();
        Map<String, RingSnapshot> states = new LinkedHashMap<>();
        definitions.forEach((name, ring) -> {
            RingValidator.Result result = validator.validate(name, ring, null, now, properties.warnBefore());
            states.put(name, result.requireValid());
            result.warnings().forEach(LOG::warn);
        });
        initialStates = Map.copyOf(states);
    }

    KeyringEncryptor create(String name) {
        return new KeyringEncryptor(name,
                requireNonNull(initialStates.get(name), "Unknown ring: " + name), clock, metrics, encoding);
    }
}
