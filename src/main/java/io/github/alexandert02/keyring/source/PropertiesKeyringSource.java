package io.github.alexandert02.keyring.source;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.config.PropertyPath;

import java.util.Map;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

public final class PropertiesKeyringSource implements KeyringSource {

    private final Environment environment;

    public PropertiesKeyringSource(Environment environment) {
        this.environment = environment;
    }

    @Override
    public Map<String, KeyringProperties.KeySet> load() {
        return Map.copyOf(Binder.get(environment)
                .bind(PropertyPath.keyring().rings().toString(),
                        Bindable.mapOf(String.class, KeyringProperties.KeySet.class))
                .orElse(Map.of()));
    }
}
