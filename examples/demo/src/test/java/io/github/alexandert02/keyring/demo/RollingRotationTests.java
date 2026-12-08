package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.demo.cluster.Service;
import io.github.alexandert02.keyring.demo.cluster.ServiceCluster;
import io.github.alexandert02.keyring.demo.cluster.Traffic;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static io.github.alexandert02.keyring.demo.cluster.SharedKeyStore.CUSTOMER_KEY_1;
import static io.github.alexandert02.keyring.demo.cluster.SharedKeyStore.CUSTOMER_KEY_2;
import static io.github.alexandert02.keyring.demo.cluster.SharedKeyStore.TOKEN_LIFETIME;
import static io.github.alexandert02.keyring.demo.cluster.SharedKeyStore.secret;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/**
 * Rotates the customer key while services exchange tokens. The key store and clock are shared, and every instance
 * picks up changes on its own reload schedule, so the instances see a change at different moments.
 */
class RollingRotationTests {

    private static final Duration LEAD_TIME = Duration.ofHours(1);

    private final ServiceCluster cluster = new ServiceCluster();

    @AfterEach
    void stopCluster() {
        cluster.close();
    }

    @Test
    void rotationWithLeadTimeKeepsAllTrafficWorking() {
        // Given: three instances under continuous traffic.
        Traffic traffic = Traffic.between(cluster.start(3));
        traffic.awaitExchanges(50);
        Instant switchTime = cluster.clock().instant().plus(LEAD_TIME);

        // When: the operator runs the documented rotation steps while the traffic keeps flowing.
        cluster.keys().putCustomerKey(2, secret(CUSTOMER_KEY_2, switchTime, null));
        cluster.awaitAllKnowCustomerKey(2);
        traffic.awaitExchanges(50);
        cluster.clock().advance(LEAD_TIME);
        traffic.awaitExchanges(50);
        cluster.keys().putCustomerKey(1, secret(CUSTOMER_KEY_1, null, switchTime.plus(TOKEN_LIFETIME)));
        cluster.awaitReloads();
        traffic.awaitExchanges(50);
        Traffic.Summary actual = traffic.stop();

        // Then: not a single exchange failed, and tokens moved from key 1 to key 2.
        assertThat(actual).isEqualTo(new Traffic.Summary(List.of(), Set.of(1, 2)));
    }

    @Test
    void activatingKeyWithoutLeadTimeBreaksServicesThatHaveNotReloaded() {
        // Given: an up-to-date instance and one that has not reloaded yet, for example a stuck pod.
        Service upToDate = cluster.start("up-to-date", ServiceCluster.RELOAD_INTERVAL);
        Service lagging = cluster.start("lagging", Duration.ZERO);

        // When: key 2 is activated immediately, and the up-to-date instance issues a token with it.
        cluster.keys().putCustomerKey(2, secret(CUSTOMER_KEY_2, cluster.clock().instant(), null));
        await().until(() -> upToDate.knowsCustomerKey(2));
        Service.Response actual = lagging.verify(upToDate.issue("customer-42").requireOk());

        // Then: the lagging instance rejects valid tokens; this is why new keys need a lead time.
        assertThat(actual).isEqualTo(Service.Response.rejected("unknown_key"));
    }

    @Test
    void rejectsTokensOfExpiredKey() {
        // Given: a token issued with key 1, and a completed rotation to key 2.
        List<Service> services = cluster.start(2);
        String oldToken = services.get(0).issue("customer-42").requireOk();
        Instant switchTime = cluster.clock().instant().plus(LEAD_TIME);
        cluster.keys().putCustomerKey(2, secret(CUSTOMER_KEY_2, switchTime, null));
        cluster.keys().putCustomerKey(1, secret(CUSTOMER_KEY_1, null, switchTime.plus(TOKEN_LIFETIME)));
        cluster.awaitAllKnowCustomerKey(2);

        // When: time passes beyond key 1's decrypt-until and the old token is presented.
        cluster.clock().advance(LEAD_TIME.plus(TOKEN_LIFETIME));
        Service.Response actual = services.get(1).verify(oldToken);

        // Then: the expired token is rejected.
        assertThat(actual).isEqualTo(Service.Response.rejected("expired_key"));
    }

    @Test
    void keepsAcceptingOldTokensForTheirWholeLifetime() {
        // Given: a token issued with key 1 just before the switch to key 2.
        List<Service> services = cluster.start(2);
        Instant switchTime = cluster.clock().instant().plus(LEAD_TIME);
        cluster.keys().putCustomerKey(2, secret(CUSTOMER_KEY_2, switchTime, null));
        cluster.keys().putCustomerKey(1, secret(CUSTOMER_KEY_1, null, switchTime.plus(TOKEN_LIFETIME)));
        cluster.awaitAllKnowCustomerKey(2);
        cluster.clock().advance(LEAD_TIME.minusSeconds(1));
        String lastOldToken = services.get(0).issue("customer-42").requireOk();

        // When: the token is used until shortly before its lifetime ends.
        cluster.clock().advance(TOKEN_LIFETIME);
        Service.Response actual = services.get(1).verify(lastOldToken);

        // Then: it is still accepted, because decrypt-until covers max-ciphertext-lifetime.
        assertThat(actual).isEqualTo(Service.Response.ok("customer-42"));
    }

    @Test
    void validatorRejectsExpiryThatCutsOldTokensShort() {
        // Given: running instances and a planned switch to key 2.
        List<Service> services = cluster.start(2);
        Instant switchTime = cluster.clock().instant().plus(LEAD_TIME);
        cluster.keys().putCustomerKey(2, secret(CUSTOMER_KEY_2, switchTime, null));
        cluster.awaitAllKnowCustomerKey(2);

        // When: the operator lets key 1 expire before tokens issued at the switch run out.
        cluster.keys().putCustomerKey(1, secret(CUSTOMER_KEY_1, null, switchTime.plus(TOKEN_LIFETIME).minusSeconds(1)));
        cluster.awaitReloads();
        List<String> health = services.stream().map(service -> service.get("/actuator/health/keyring").body()).toList();

        // Then: every instance refuses the unsafe change and reports it, while keeping the previous keys.
        assertThat(health).allMatch(body -> body.contains("\"lastReloadSuccessful\":false"));
    }
}
