package io.github.alexandert02.keyring.config;

import io.github.alexandert02.keyring.crypto.KeyringEncryptor;
import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.ring.KeyringConfigurationException;
import io.github.alexandert02.keyring.ring.RingValidator;
import io.github.alexandert02.keyring.source.KeyringSource;

import java.time.Clock;
import java.util.Map;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.BeanRegistrar;
import org.springframework.beans.factory.BeanRegistry;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

public final class KeyringEncryptorRegistrar implements BeanRegistrar {

    private static final Log LOG = LogFactory.getLog(KeyringEncryptorRegistrar.class);

    @Override
    public void register(BeanRegistry registry, Environment environment) {
        Map<String, KeyringProperties.Ring> rings = Binder.get(environment)
                .bind("keyring.rings", Bindable.mapOf(String.class, KeyringProperties.Ring.class))
                .orElse(Map.of());
        for (Map.Entry<String, KeyringProperties.Ring> ring : rings.entrySet()) {
            String name = ring.getKey();
            String beanName = name + "Encryptor";
            registry.registerBean(beanName, KeyringEncryptor.class, spec -> {
                if (ring.getValue().primary()) {
                    spec.primary();
                }
                spec.supplier(context -> {
                    KeyringSource source = context.bean(KeyringSource.class);
                    RingValidator validator = context.bean(RingValidator.class);
                    KeyringMetrics metrics = context.bean(KeyringMetrics.class);
                    Clock clock = context.beanProvider(Clock.class).getIfAvailable(Clock::systemUTC);
                    KeyringProperties properties = context.bean(KeyringProperties.class);
                    KeyringProperties.Ring definition = source.load().get(name);
                    if (java.util.Objects.isNull(definition)) {
                        throw new KeyringConfigurationException("keyring.rings." + name + " is missing from source");
                    }
                    RingValidator.Result result = validator.validate(name, definition, null,
                            clock.instant(), properties.warnBefore());
                    for (String warning : result.warnings()) {
                        LOG.warn(warning);
                    }
                    return new KeyringEncryptor(name, result.requireValid(), clock, metrics);
                });
            });
        }
    }
}
