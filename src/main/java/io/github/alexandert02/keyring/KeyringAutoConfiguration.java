package io.github.alexandert02.keyring;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@AutoConfiguration
@EnableConfigurationProperties(KeyringProperties.class)
public class KeyringAutoConfiguration {
}
