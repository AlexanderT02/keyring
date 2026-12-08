package io.github.alexandert02.keyring.demo.cluster;

import io.github.alexandert02.keyring.crypto.Ciphertext;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Continuously sends tokens between random services of a cluster: one service issues a token, another verifies it,
 * as requests flowing between microservices would. Records every failure and which keys were used.
 */
public final class Traffic implements AutoCloseable {

    private static final int THREADS = 4;

    private final List<Service> services;
    private final ExecutorService workers = Executors.newFixedThreadPool(THREADS);
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final AtomicInteger exchanges = new AtomicInteger();
    private final ConcurrentLinkedQueue<String> failures = new ConcurrentLinkedQueue<>();
    private final Set<Integer> keysUsed = ConcurrentHashMap.newKeySet();

    private Traffic(List<Service> services) {
        this.services = List.copyOf(services);
        for (int thread = 0; thread < THREADS; thread++) {
            workers.execute(this::exchangeUntilStopped);
        }
    }

    public static Traffic between(List<Service> services) {
        return new Traffic(services);
    }

    /** Waits until at least the given number of further exchanges completed, so the traffic is really flowing. */
    public void awaitExchanges(int count) {
        int target = exchanges.get() + count;
        org.awaitility.Awaitility.await().until(() -> exchanges.get() >= target);
    }

    /** Stops the traffic and summarizes it. */
    public Summary stop() {
        close();
        return new Summary(List.copyOf(failures), Set.copyOf(keysUsed));
    }

    @Override
    public void close() {
        running.set(false);
        workers.shutdown();
        try {
            workers.awaitTermination(10, TimeUnit.SECONDS);
        }
        catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
    }

    private void exchangeUntilStopped() {
        ThreadLocalRandom random = ThreadLocalRandom.current();
        while (running.get()) {
            Service issuer = services.get(random.nextInt(services.size()));
            Service verifier = services.get(random.nextInt(services.size()));
            String value = "value-" + random.nextInt();
            Service.Response issued = issuer.issue(value);
            if (issued.status() != 200) {
                failures.add(issuer.name() + " issue: " + issued);
                continue;
            }
            keysUsed.add(Ciphertext.decode(issued.body().getBytes(StandardCharsets.US_ASCII)).keyId());
            Service.Response verified = verifier.verify(issued.body());
            if (!verified.equals(Service.Response.ok(value))) {
                failures.add(issuer.name() + " -> " + verifier.name() + ": " + verified);
            }
            exchanges.incrementAndGet();
        }
    }

    /** What happened while the traffic flowed: every failed exchange, and the IDs of the keys tokens were issued with. */
    public record Summary(List<String> failures, Set<Integer> keysUsed) {
    }
}
