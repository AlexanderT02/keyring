package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.PropertyPath;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PropertyPathTests {

    @Test
    void buildsNestedPropertyPaths() {
        // Given: a keyring property path.
        PropertyPath path = PropertyPath.keyring("customer");

        // When: nested properties and a map entry are appended.
        PropertyPath nested = path.key(3).material().secret();

        // Then: the path uses Spring configuration property notation.
        assertThat(nested.value()).isEqualTo("keyring.rings.customer.keys.3.material.secret");
    }
}
