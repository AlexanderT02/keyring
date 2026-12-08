package io.github.alexandert02.keyring.demo.cluster;

import io.github.alexandert02.keyring.demo.DemoApplication;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.server.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;

import static org.awaitility.Awaitility.await;

/**
 * Runs several independent instances of the demo service, each with its own Spring context and web server on a
 * random port. All instances share one {@link SharedKeyStore} and one {@link SharedClock}, and reload their keys on
 * the real schedule of the starter.
 */
public final class ServiceCluster implements AutoCloseable {

    public static final Instant START = Instant.parse("2026-06-01T00:00:00Z");
    public static final Duration RELOAD_INTERVAL = Duration.ofMillis(100);

    private final SharedKeyStore keys = new SharedKeyStore();
    private final SharedClock clock = new SharedClock(START);
    private final List<Service> services = new ArrayList<>();

    public SharedKeyStore keys() {
        return keys;
    }

    public SharedClock clock() {
        return clock;
    }

    public List<Service> services() {
        return List.copyOf(services);
    }

    /** Starts instances that reload their keys every {@link #RELOAD_INTERVAL}. */
    public List<Service> start(int count) {
        List<Service> started = new ArrayList<>();
        for (int index = 0; index < count; index++) {
            started.add(start("service-" + (services.size() + 1), RELOAD_INTERVAL));
        }
        return started;
    }

    /** Starts one instance; a zero interval models an instance that never reloads, for example a stuck pod. */
    public Service start(String name, Duration reloadInterval) {
        ConfigurableApplicationContext context = new SpringApplicationBuilder(DemoApplication.class)
                .properties("spring.main.banner-mode=off", "server.port=0", "spring.application.name=" + name)
                .initializers(applicationContext -> {
                    applicationContext.getBeanFactory().registerSingleton("keyringSource", keys);
                    applicationContext.getBeanFactory().registerSingleton("clock", (Clock) clock);
                })
                .run("--keyring.reload-interval=" + reloadInterval.toMillis() + "ms");
        int port = ((WebServerApplicationContext) context).getWebServer().getPort();
        Service service = new Service(name, context, port);
        services.add(service);
        return service;
    }

    /** Waits until every instance that reloads has picked up the given customer key. */
    public void awaitAllKnowCustomerKey(int id) {
        await().atMost(Duration.ofSeconds(10))
                .until(() -> services.stream().allMatch(service -> service.knowsCustomerKey(id)));
    }

    /** Waits for a few reload cycles, so that every reloading instance has seen the latest store state. */
    public void awaitReloads() {
        await().pollDelay(RELOAD_INTERVAL.multipliedBy(5)).until(() -> true);
    }

    @Override
    public void close() {
        services.forEach(Service::stop);
        services.clear();
    }
}
