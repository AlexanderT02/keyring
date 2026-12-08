package io.github.alexandert02.keyring.metrics;

import io.github.alexandert02.keyring.config.KeyringAutoConfiguration;
import io.github.alexandert02.keyring.ring.RingState;
import io.github.alexandert02.keyring.ring.RingState.Entry;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.MultiGauge;
import io.micrometer.core.instrument.Tags;
import io.micrometer.core.instrument.TimeGauge;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

import static java.util.Objects.isNull;

public final class MicrometerKeyringMetrics implements KeyringMetrics {

    private final MeterRegistry registry;
    private final Clock clock;
    private final Set<String> ageGauges = ConcurrentHashMap.newKeySet();
    private final Map<String, RingState> states = new ConcurrentHashMap<>();

    public MicrometerKeyringMetrics(MeterRegistry registry, Clock clock) {
        this.registry = registry;
        this.clock = clock;
    }

    @Override
    public void recordEncrypt(String ring, int keyId, String algorithm) {
        registry.counter("keyring.encrypt", "ring", ring, "key", Integer.toString(keyId),
                "algorithm", algorithm).increment();
    }

    @Override
    public void recordDecrypt(String ring, int keyId, String algorithm) {
        registry.counter("keyring.decrypt", "ring", ring, "key", Integer.toString(keyId),
                "algorithm", algorithm).increment();
    }

    @Override
    public void recordRejected(String ring, String reason) {
        registry.counter("keyring.decrypt.rejected", "ring", ring, "reason", reason).increment();
    }

    @Override
    public void recordReload(boolean success) {
        registry.counter("keyring.reload", "result", success ? "success" : "failure").increment();
    }

    @Override
    public synchronized void updateKnownKeys(String ring, RingState state) {
        states.put(ring, state);
        if (ageGauges.add(ring)) {
            TimeGauge.builder("keyring.active.key.age", ring, TimeUnit.SECONDS,
                            ignored -> activeAgeSeconds(ring))
                    .tag("ring", ring)
                    .register(registry);
        }
        for (Meter meter : registry.find("keyring.key.known").tag("ring", ring).meters()) {
            registry.remove(meter);
        }
        MultiGauge gauge = MultiGauge.builder("keyring.key.known").tag("ring", ring).register(registry);
        gauge.register(state.keys().stream()
                .map(key -> MultiGauge.Row.of(Tags.of("key", Integer.toString(key.id()),
                        "algorithm", key.algorithm()), 1))
                .toList(), true);
    }

    private double activeAgeSeconds(String ring) {
        @Nullable RingState state = states.get(ring);
        if (isNull(state)) {
            return Double.NaN;
        }
        var now = clock.instant();
        @Nullable Entry active = state.activeAt(now);
        return isNull(active) ? Double.NaN : Math.max(0, Duration.between(active.activeFrom(), now).toSeconds());
    }

    @AutoConfiguration(before = KeyringAutoConfiguration.class,
            afterName = "org.springframework.boot.micrometer.metrics.autoconfigure.MetricsAutoConfiguration")
    @ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
    @ConditionalOnBean(MeterRegistry.class)
    public static class Configuration {

        @Bean
        @ConditionalOnMissingBean(KeyringMetrics.class)
        KeyringMetrics micrometerKeyringMetrics(MeterRegistry registry, ObjectProvider<Clock> clock) {
            return new MicrometerKeyringMetrics(registry, clock.getIfAvailable(Clock::systemUTC));
        }
    }
}
