package io.github.alexandert02.keyring.config;

import io.github.alexandert02.keyring.crypto.KeyringEncryptor;
import java.util.Map;
import org.springframework.beans.factory.BeanRegistrar;
import org.springframework.beans.factory.BeanRegistry;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

public final class KeyringEncryptorRegistrar implements BeanRegistrar {

    @Override
    public void register(BeanRegistry registry, Environment environment) {
        Map<String, KeyringProperties.KeySet> rings = Binder.get(environment)
                .bind("keyring.rings", Bindable.mapOf(String.class, KeyringProperties.KeySet.class))
                .orElse(Map.of());
        for (Map.Entry<String, KeyringProperties.KeySet> entry : rings.entrySet()) {
            String name = entry.getKey();
            KeyringProperties.KeySet ring = entry.getValue();
            registry.registerBean(name + "Encryptor", KeyringEncryptor.class, spec -> {
                if (ring.primary()) {
                    spec.primary();
                }
                spec.supplier(context -> context.bean(KeyringEncryptorFactory.class).create(name));
            });
        }
    }
}
