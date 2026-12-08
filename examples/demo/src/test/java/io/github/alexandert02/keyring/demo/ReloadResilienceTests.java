package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.demo.cluster.ServiceCluster;
import io.github.alexandert02.keyring.demo.cluster.Traffic;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static io.github.alexandert02.keyring.demo.cluster.SharedKeyStore.CUSTOMER_KEY_2;
import static io.github.alexandert02.keyring.demo.cluster.SharedKeyStore.OTHER_KEY;
import static io.github.alexandert02.keyring.demo.cluster.SharedKeyStore.secret;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/** Mistakes and churn in the shared key store must never interrupt the traffic between services. */
class ReloadResilienceTests {

    private final ServiceCluster cluster = new ServiceCluster();

    @AfterEach
    void stopCluster() {
        cluster.close();
    }

    @Test
    void ignoresChangedKeyMaterialWhileTrafficFlows() {
        // Given: three instances under continuous traffic.
        Traffic traffic = Traffic.between(cluster.start(3));
        traffic.awaitExchanges(50);

        // When: someone overwrites the material of the active key in the store, which would break every token.
        cluster.keys().putCustomerKey(1, secret(OTHER_KEY, null, null));
        cluster.awaitReloads();
        traffic.awaitExchanges(100);
        Traffic.Summary actual = traffic.stop();

        // Then: every instance rejects the change and keeps serving with the loaded key.
        assertThat(actual).isEqualTo(new Traffic.Summary(List.of(), Set.of(1)));
    }

    @Test
    void ignoresStoreLeavingRingWithoutActiveKey() {
        // Given: three instances under continuous traffic.
        Traffic traffic = Traffic.between(cluster.start(3));
        traffic.awaitExchanges(50);

        // When: the only active key is accidentally removed from the store.
        cluster.keys().removeCustomerKey(1);
        cluster.awaitReloads();
        traffic.awaitExchanges(100);
        Traffic.Summary actual = traffic.stop();

        // Then: the instances keep their last valid keys instead of failing every request.
        assertThat(actual).isEqualTo(new Traffic.Summary(List.of(), Set.of(1)));
    }

    @Test
    void frequentReloadsDoNotDisturbTraffic() {
        // Given: three instances under continuous traffic.
        Traffic traffic = Traffic.between(cluster.start(3));
        Instant future = cluster.clock().instant().plus(30, ChronoUnit.DAYS);

        // When: a future key is added and removed again and again while every instance reloads concurrently.
        for (int change = 0; change < 20; change++) {
            if (change % 2 == 0) {
                cluster.keys().putCustomerKey(2, secret(CUSTOMER_KEY_2, future, null));
            }
            else {
                cluster.keys().removeCustomerKey(2);
            }
            await().pollDelay(ServiceCluster.RELOAD_INTERVAL.multipliedBy(2)).until(() -> true);
        }
        traffic.awaitExchanges(50);
        Traffic.Summary actual = traffic.stop();

        // Then: swapping key snapshots under load never makes an exchange fail.
        assertThat(actual).isEqualTo(new Traffic.Summary(List.of(), Set.of(1)));
    }
}
