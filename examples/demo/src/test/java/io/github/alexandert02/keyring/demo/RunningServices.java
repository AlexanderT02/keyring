package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.KeyringEncryptor;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * Starts independent applications that stand for separately deployed services. Every service reads the shared
 * test keys from {@code application.yml}; command-line arguments add per-service configuration.
 */
final class RunningServices implements AutoCloseable {

    private final List<ConfigurableApplicationContext> services = new ArrayList<>();

    ConfigurableApplicationContext start(String... args) {
        return start(new Class<?>[0], args);
    }

    ConfigurableApplicationContext start(Class<?>[] additionalSources, String... args) {
        List<Class<?>> sources = new ArrayList<>(List.of(DemoApplication.class));
        sources.addAll(List.of(additionalSources));
        ConfigurableApplicationContext service = new SpringApplicationBuilder(sources.toArray(Class<?>[]::new))
                .properties("spring.main.banner-mode=off")
                .run(args);
        services.add(service);
        return service;
    }

    static KeyringEncryptor customerEncryptor(ConfigurableApplicationContext service) {
        return encryptor(service, "customer");
    }

    static KeyringEncryptor encryptor(ConfigurableApplicationContext service, String ring) {
        return service.getBean(ring + "Encryptor", KeyringEncryptor.class);
    }

    @Override
    public void close() {
        services.forEach(ConfigurableApplicationContext::close);
        services.clear();
    }
}
