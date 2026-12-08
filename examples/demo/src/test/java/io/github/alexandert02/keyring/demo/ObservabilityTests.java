package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.demo.cluster.Service;
import io.github.alexandert02.keyring.demo.cluster.ServiceCluster;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static io.github.alexandert02.keyring.demo.cluster.SharedKeyStore.CUSTOMER_KEY_2;
import static io.github.alexandert02.keyring.demo.cluster.SharedKeyStore.secret;
import static org.assertj.core.api.Assertions.assertThat;

/** Operators follow a rotation through Actuator; these tests read the endpoints over HTTP as they would. */
class ObservabilityTests {

    private final ServiceCluster cluster = new ServiceCluster();

    @AfterEach
    void stopCluster() {
        cluster.close();
    }

    @Test
    void healthShowsNewActiveKeyOnEveryInstanceAfterRotation() {
        // Given: two instances and a rotation to key 2.
        List<Service> services = cluster.start(2);
        Instant switchTime = cluster.clock().instant().plusSeconds(60);
        cluster.keys().putCustomerKey(2, secret(CUSTOMER_KEY_2, switchTime, null));
        cluster.awaitAllKnowCustomerKey(2);

        // When: the switch time passes and operators look at the health endpoint.
        cluster.clock().advance(java.time.Duration.ofSeconds(60));
        List<String> health = services.stream().map(service -> service.get("/actuator/health/keyring").body()).toList();

        // Then: every instance reports key 2 as active for the customer ring.
        assertThat(health).allMatch(body -> body.contains("\"customer\":2"));
    }

    @Test
    void metricsShowWhichKeyIssuedTokens() {
        // Given: one instance that issues three tokens.
        Service service = cluster.start(1).getFirst();
        for (int token = 0; token < 3; token++) {
            service.issue("customer-" + token).requireOk();
        }

        // When: operators query the encrypt metric for key 1.
        String actual = service.get("/actuator/metrics/keyring.encrypt?tag=ring:customer&tag=key:1").body();

        // Then: it counts the three tokens.
        assertThat(actual).contains("\"value\":3.0");
    }

    @Test
    void metricsShowRejectedTokensByReason() {
        // Given: one instance that receives a token it cannot read.
        Service service = cluster.start(1).getFirst();
        service.verify("not-a-token");

        // When: operators query the rejection metric.
        String actual = service.get("/actuator/metrics/keyring.decrypt.rejected?tag=reason:malformed").body();

        // Then: the rejection is counted with its reason.
        assertThat(actual).contains("\"value\":1.0");
    }
}
