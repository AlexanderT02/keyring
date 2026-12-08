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
@AutoConfiguration(before = KeyringAutoConfiguration.class,
        afterName = "org.springframework.boot.micrometer.metrics.autoconfigure.MetricsAutoConfiguration")
@ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
@ConditionalOnBean(MeterRegistry.class)
public class KeyringMetricsAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(KeyringMetrics.class)
    KeyringMetrics micrometerKeyringMetrics(MeterRegistry registry, ObjectProvider<Clock> clock) {
        return new MicrometerKeyringMetrics(registry, clock.getIfAvailable(Clock::systemUTC));
    }
}
