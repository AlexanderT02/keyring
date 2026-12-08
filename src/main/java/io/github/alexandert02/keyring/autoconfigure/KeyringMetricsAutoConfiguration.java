package io.github.alexandert02.keyring.autoconfigure;

import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.metrics.MicrometerKeyringMetrics;
import io.micrometer.core.instrument.MeterRegistry;
import java.time.Clock;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/** Records keyring metrics with Micrometer when a {@link MeterRegistry} is available. */
// The registry is created by the export and composite configurations, so the condition must run after them.
@AutoConfiguration(before = KeyringAutoConfiguration.class, afterName = {
        "org.springframework.boot.micrometer.metrics.autoconfigure.MetricsAutoConfiguration",
        "org.springframework.boot.micrometer.metrics.autoconfigure.CompositeMeterRegistryAutoConfiguration",
        "org.springframework.boot.micrometer.metrics.autoconfigure.export.simple.SimpleMetricsExportAutoConfiguration"})
@ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
@ConditionalOnBean(MeterRegistry.class)
public class KeyringMetricsAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(KeyringMetrics.class)
    KeyringMetrics micrometerKeyringMetrics(MeterRegistry registry, ObjectProvider<Clock> clock) {
        return new MicrometerKeyringMetrics(registry, clock.getIfAvailable(Clock::systemUTC));
    }
}
