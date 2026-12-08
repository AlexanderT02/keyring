package io.github.alexandert02.keyring.demo;

import io.github.alexandert02.keyring.demo.cluster.Service;
import io.github.alexandert02.keyring.demo.cluster.ServiceCluster;
import io.github.alexandert02.keyring.demo.cluster.Traffic;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Several service instances exchange tokens over HTTP, as microservices sharing a ring would. */
class ServiceCommunicationTests {

    private final ServiceCluster cluster = new ServiceCluster();

    @AfterEach
    void stopCluster() {
        cluster.close();
    }

    @Test
    void everyServiceAcceptsTokensOfEveryOtherService() {
        // Given: three instances sending tokens to each other in parallel.
        Traffic traffic = Traffic.between(cluster.start(3));

        // When: a few hundred tokens have been issued and verified across services.
        traffic.awaitExchanges(300);
        Traffic.Summary actual = traffic.stop();

        // Then: no exchange failed, and all tokens used the only key.
        assertThat(actual).isEqualTo(new Traffic.Summary(List.of(), Set.of(1)));
    }

    @Test
    void answersTamperedTokenWith401() {
        // Given: a token issued by one service and modified on its way to another.
        List<Service> services = cluster.start(2);
        String token = services.get(0).issue("customer-42").requireOk();
        int position = token.length() - 6;
        String tampered = token.substring(0, position) + (token.charAt(position) == 'A' ? 'B' : 'A')
                + token.substring(position + 1);

        // When: the other service verifies it.
        Service.Response actual = services.get(1).verify(tampered);

        // Then: the service rejects it as unauthentic instead of failing with a server error.
        assertThat(actual).isEqualTo(Service.Response.rejected("authentication_failed"));
    }
}
