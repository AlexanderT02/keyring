package io.github.alexandert02.keyring.autoconfigure;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.KeyringEncryptor;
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
                .bind(PropertyPath.keyring().rings().toString(),
                        Bindable.mapOf(String.class, KeyringProperties.KeySet.class))
                .orElse(Map.of());
        rings.forEach((name, ring) -> registry.registerBean(name + "Encryptor", KeyringEncryptor.class, spec -> {
            if (ring.primary()) {
                spec.primary();
            }
            spec.supplier(context -> context.bean(KeyringEncryptorFactory.class).create(name));
        }));
    }
}
