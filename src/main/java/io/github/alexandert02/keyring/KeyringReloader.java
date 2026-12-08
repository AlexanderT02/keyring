package io.github.alexandert02.keyring;

import io.github.alexandert02.keyring.config.KeyringConfigurationException;
import io.github.alexandert02.keyring.config.ValidationIssue;
import io.github.alexandert02.keyring.ring.RingSnapshot;
import io.github.alexandert02.keyring.ring.RingValidator;
import io.github.alexandert02.keyring.config.KeyringProperties;
import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.metrics.KeyringMetrics;
import io.github.alexandert02.keyring.source.KeyringSource;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.jspecify.annotations.Nullable;
import org.springframework.context.SmartLifecycle;

import static java.util.Objects.nonNull;
import static java.util.Objects.requireNonNull;

public final class KeyringReloader implements SmartLifecycle {

    private static final Log LOG = LogFactory.getLog(KeyringReloader.class);

    private final Map<String, KeyringEncryptor> encryptors;
    private final KeyringSource source;
    private final RingValidator validator;
    private final KeyringMetrics metrics;
    private final Clock clock;
    private final Duration interval;
    private final Duration warnBefore;
    private volatile boolean running;
    private volatile @Nullable Instant lastReloadAttempt;
    private volatile @Nullable Instant lastSuccessfulReload;
    private volatile @Nullable Boolean lastReloadSuccessful;
    private @Nullable ScheduledExecutorService scheduler;

    public KeyringReloader(List<KeyringEncryptor> encryptors, KeyringSource source,
                           RingValidator validator, KeyringMetrics metrics, Clock clock,
                           Duration interval, Duration warnBefore) {
        Map<String, KeyringEncryptor> byName = new LinkedHashMap<>();
        for (KeyringEncryptor encryptor : encryptors) {
            byName.put(encryptor.ring(), encryptor);
        }
        this.encryptors = Map.copyOf(byName);
        this.source = source;
        this.validator = validator;
        this.metrics = metrics;
        this.clock = clock;
        lastSuccessfulReload = clock.instant();
        this.interval = interval;
        this.warnBefore = warnBefore;
    }

    public synchronized boolean reload() {
        lastReloadAttempt = clock.instant();
        try {
            Map<String, KeyringProperties.KeySet> definitions = source.load();
            if (!definitions.keySet().equals(encryptors.keySet())) {
                throw new KeyringConfigurationException(List.of(new ValidationIssue(
                        PropertyPath.keyring().rings(), "names cannot change on reload")));
            }
            Map<String, RingSnapshot> next = new LinkedHashMap<>();
            List<ValidationIssue> warnings = new ArrayList<>();
            for (Map.Entry<String, KeyringEncryptor> entry : encryptors.entrySet()) {
                RingValidator.Result result = validator.validate(entry.getKey(),
                        requireNonNull(definitions.get(entry.getKey()), "Missing ring: " + entry.getKey()),
                        entry.getValue().snapshot(), clock.instant(), warnBefore);
                next.put(entry.getKey(), result.requireValid());
                warnings.addAll(result.warnings());
            }
            for (ValidationIssue warning : warnings) {
                LOG.warn(warning);
            }
            for (Map.Entry<String, KeyringEncryptor> entry : encryptors.entrySet()) {
                entry.getValue().replaceSnapshot(requireNonNull(next.get(entry.getKey()),
                        "Missing validated ring: " + entry.getKey()));
            }
            metrics.recordReload(true);
            lastSuccessfulReload = clock.instant();
            lastReloadSuccessful = true;
            return true;
        }
        catch (RuntimeException ex) {
            LOG.error(failureMessage(ex));
            metrics.recordReload(false);
            lastReloadSuccessful = false;
            return false;
        }
    }

    static String failureMessage(RuntimeException ex) {
        if (ex instanceof KeyringConfigurationException configuration && !configuration.issues().isEmpty()) {
            return "Keyring reload failed; previous keys remain loaded: " + configuration.getMessage();
        }
        // External sources may include key material in exception messages, so only the type is logged.
        return "Keyring reload failed with " + ex.getClass().getName() + "; previous keys remain loaded";
    }

    public ReloadStatus status() {
        return new ReloadStatus(lastReloadAttempt, lastSuccessfulReload, lastReloadSuccessful);
    }

    @Override
    public synchronized void start() {
        if (running) {
            return;
        }
        if (interval.isNegative() || (!interval.isZero() && interval.toMillis() == 0)) {
            throw new KeyringConfigurationException(PropertyPath.keyring().reloadInterval()
                    + " must be zero or at least one millisecond");
        }
        running = true;
        if (!interval.isZero() && !encryptors.isEmpty()) {
            scheduler = Executors.newSingleThreadScheduledExecutor(task -> {
                Thread thread = new Thread(task, "keyring-reloader");
                thread.setDaemon(true);
                return thread;
            });
            scheduler.scheduleWithFixedDelay(this::reload, interval.toMillis(), interval.toMillis(),
                    TimeUnit.MILLISECONDS);
        }
    }

    @Override
    public synchronized void stop() {
        ScheduledExecutorService current = scheduler;
        if (nonNull(current)) {
            current.shutdownNow();
            scheduler = null;
        }
        running = false;
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    public record ReloadStatus(@Nullable Instant lastAttempt, @Nullable Instant lastSuccess,
                               @Nullable Boolean lastAttemptSuccessful) {
    }
}
