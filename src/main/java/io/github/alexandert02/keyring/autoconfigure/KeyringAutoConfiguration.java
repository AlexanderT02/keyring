package io.github.alexandert02.keyring.autoconfigure;

import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithm;
import io.github.alexandert02.keyring.crypto.EncryptionAlgorithms;
import io.github.alexandert02.keyring.KeyringEncryptor;
import io.github.alexandert02.keyring.health.KeyringHealthIndicator;
import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.metrics.NoOpKeyringMetrics;
import io.github.alexandert02.keyring.KeyringReloader;
import io.github.alexandert02.keyring.ring.RingValidator;
import io.github.alexandert02.keyring.source.KeyringSource;
import io.github.alexandert02.keyring.source.PropertiesKeyringSource;

import java.time.Clock;
import java.util.List;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

@AutoConfiguration
@EnableConfigurationProperties(KeyringProperties.class)
@Import({KeyringEncryptorRegistrar.class, KeyringAutoConfiguration.ActuatorConfiguration.class})
public class KeyringAutoConfiguration {

    @Bean
    EncryptionAlgorithm aesGcmAlgorithm() {
        return EncryptionAlgorithm.aesGcm();
    }

    @Bean
    EncryptionAlgorithm aesCbcAlgorithm() {
        return EncryptionAlgorithm.aesCbc();
    }

    @Bean
    EncryptionAlgorithms encryptionAlgorithms(List<EncryptionAlgorithm> provided) {
        return new EncryptionAlgorithms(provided);
    }

    @Bean
    RingValidator ringValidator(EncryptionAlgorithms algorithms) {
        return new RingValidator(algorithms);
    }

    @Bean
    @ConditionalOnMissingBean(KeyringSource.class)
    KeyringSource propertiesKeyringSource(Environment environment) {
        return new PropertiesKeyringSource(environment);
    }

    @Bean
    @ConditionalOnMissingBean(KeyringMetrics.class)
    KeyringMetrics noOpKeyringMetrics() {
        return new NoOpKeyringMetrics();
    }

    @Bean
    KeyringEncryptorFactory keyringEncryptorFactory(KeyringProperties properties, KeyringSource source,
                                                    RingValidator validator, ObjectProvider<Clock> clock,
                                                    KeyringMetrics metrics) {
        return new KeyringEncryptorFactory(properties, source, validator,
                clock.getIfAvailable(Clock::systemUTC), metrics);
    }

    @Bean
    KeyringReloader keyringReloader(List<KeyringEncryptor> encryptors, KeyringSource source,
                                   RingValidator validator, KeyringMetrics metrics,
                                   ObjectProvider<Clock> clock, KeyringProperties properties) {
        return new KeyringReloader(encryptors, source, validator, metrics,
                clock.getIfAvailable(Clock::systemUTC), properties.reloadInterval(), properties.warnBefore());
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.boot.health.contributor.HealthIndicator")
    static class ActuatorConfiguration {

        @Bean
        @ConditionalOnMissingBean(name = "keyringHealthIndicator")
        KeyringHealthIndicator keyringHealthIndicator(List<KeyringEncryptor> encryptors,
                                                       KeyringReloader reloader,
                                                       ObjectProvider<Clock> clock) {
            return new KeyringHealthIndicator(encryptors, reloader, clock.getIfAvailable(Clock::systemUTC));
        }
    }
}
