package io.github.alexandert02.keyring.demo.cluster;

import io.github.alexandert02.keyring.KeyringEncryptor;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;

/** One running service instance with its own Spring context and web server, reachable over HTTP. */
public final class Service {

    private final String name;
    private final ConfigurableApplicationContext context;
    private final RestClient http;

    Service(String name, ConfigurableApplicationContext context, int port) {
        this.name = name;
        this.context = context;
        http = RestClient.create("http://localhost:" + port);
    }

    public String name() {
        return name;
    }

    /** Asks this service to issue a token for the value. */
    public Response issue(String value) {
        return post("/tokens", value);
    }

    /** Asks this service to verify a token that another service may have issued. */
    public Response verify(String token) {
        return post("/tokens/verify", token);
    }

    public Response get(String path) {
        return http.get().uri(path).exchange((request, response) -> new Response(response.getStatusCode().value(),
                body(response.getBody().readAllBytes())));
    }

    /** Whether this instance has loaded the customer key, as the {@code keyring.key.known} metric reports it. */
    public boolean knowsCustomerKey(int id) {
        return context.getBean("customerEncryptor", KeyringEncryptor.class).snapshot().findKey(id).isPresent();
    }

    void stop() {
        context.close();
    }

    private Response post(String path, String body) {
        return http.post().uri(path).contentType(MediaType.TEXT_PLAIN).body(body)
                .exchange((request, response) -> new Response(response.getStatusCode().value(),
                        body(response.getBody().readAllBytes())));
    }

    private static String body(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    /** An HTTP response; {@code body} is the token, the value, or the rejection reason. */
    public record Response(int status, String body) {

        public static Response ok(String body) {
            return new Response(200, body);
        }

        public static Response rejected(String reason) {
            return new Response(401, reason);
        }

        public String requireOk() {
            if (status != 200) {
                throw new UncheckedIOException(new IOException("HTTP " + status + ": " + body));
            }
            return body;
        }
    }
}
