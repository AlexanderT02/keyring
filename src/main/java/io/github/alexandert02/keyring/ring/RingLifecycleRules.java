package io.github.alexandert02.keyring.ring;

import io.github.alexandert02.keyring.config.PropertyPath;
import io.github.alexandert02.keyring.config.ValidationIssue;
import io.github.alexandert02.keyring.ring.RingSnapshot.Entry;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import org.jspecify.annotations.Nullable;

import static java.util.Objects.isNull;
import static java.util.Objects.nonNull;

/**
 * Checks the keys of a ring together: timelines, encryption coverage, upcoming gaps, and changes compared with the
 * previously loaded snapshot.
 */
final class RingLifecycleRules {

    private final RingSnapshot snapshot;
    private final PropertyPath.RingPath path;
    private final @Nullable Duration maxCiphertextLifetime;

    private RingLifecycleRules(RingSnapshot snapshot) {
        this.snapshot = snapshot;
        path = snapshot.path();
        maxCiphertextLifetime = snapshot.maxCiphertextLifetime();
    }

    static Result check(RingSnapshot snapshot, @Nullable RingSnapshot previous, Instant now,
                        Duration warnBefore) {
        return new RingLifecycleRules(snapshot).check(previous, now, warnBefore);
    }

    private Result check(@Nullable RingSnapshot previous, Instant now, Duration warnBefore) {
        List<ValidationIssue> errors = new ArrayList<>();
        List<ValidationIssue> warnings = new ArrayList<>();

        validateKeyTimelines(errors);
        validateEncryptionCoverage(now, errors);
        if (hasGapWithin(now, warnBefore)) {
            warnings.add(new ValidationIssue(path, "will have no active key within warn-before"));
        }
        if (nonNull(previous)) {
            validateReload(previous, now, errors, warnings);
        }
        return new Result(errors, warnings);
    }

    private void validateKeyTimelines(List<ValidationIssue> errors) {
        Entry previous = null;
        for (Entry key : snapshot.keys()) {
            Instant decryptUntil = key.decryptUntil();
            if (key.id() < 0 || key.id() > 255) {
                errors.add(new ValidationIssue(keyPath(key.id()), "must have an ID from 0 to 255"));
            }
            if (nonNull(decryptUntil) && !decryptUntil.isAfter(key.activeFrom())) {
                errors.add(new ValidationIssue(keyPath(key.id()).decryptUntil(),
                        "must be after active-from"));
            }
            // Only encrypting keys compete for the active slot; decrypt-only keys never become active.
            if (key.decryptOnly()) {
                continue;
            }
            if (nonNull(previous) && key.activeFrom().equals(previous.activeFrom())) {
                errors.add(new ValidationIssue(keyPath(key.id()).activeFrom(),
                        "duplicates " + keyPath(previous.id()).activeFrom()));
            }
            previous = key;
        }
    }

    private void validateEncryptionCoverage(Instant now, List<ValidationIssue> errors) {
        if (snapshot.keys().stream().anyMatch(key -> nonNull(key.decryptUntil()))
                && (isNull(maxCiphertextLifetime) || maxCiphertextLifetime.isNegative()
                || maxCiphertextLifetime.isZero())) {
            errors.add(new ValidationIssue(path.maxCiphertextLifetime(),
                    "must be positive when decrypt-until is set"));
        }
        if (snapshot.activeKeyAt(now).isEmpty()) {
            errors.add(new ValidationIssue(path, "has no active key"));
        }
        if (snapshot.keys().stream().allMatch(Entry::decryptOnly)) {
            for (Entry key : snapshot.keys()) {
                errors.add(new ValidationIssue(keyPath(key.id()).algorithm(),
                        "is decrypt-only and cannot encrypt"));
            }
        }
        if (nonNull(maxCiphertextLifetime) && maxCiphertextLifetime.isPositive()) {
            Entry previous = null;
            for (Entry key : snapshot.keys()) {
                if (key.decryptOnly()) {
                    continue;
                }
                Instant decryptUntil = nonNull(previous) ? previous.decryptUntil() : null;
                if (nonNull(previous) && nonNull(decryptUntil)) {
                    Instant requiredUntil = key.activeFrom().plus(maxCiphertextLifetime);
                    if (decryptUntil.isBefore(requiredUntil)) {
                        errors.add(new ValidationIssue(keyPath(previous.id()).decryptUntil(),
                                "must be at least " + requiredUntil + " to cover max-ciphertext-lifetime"));
                    }
                }
                previous = key;
            }
        }
    }

    private boolean hasGapWithin(Instant now, Duration warnBefore) {
        Instant warningHorizon = now.plus(warnBefore);
        TreeSet<Instant> boundaries = new TreeSet<>();
        boundaries.add(now);
        boundaries.add(warningHorizon);
        for (Entry key : snapshot.keys()) {
            boundaries.add(key.activeFrom());
            if (nonNull(key.decryptUntil())) {
                boundaries.add(key.decryptUntil());
            }
        }
        return boundaries.stream()
                .filter(boundary -> !boundary.isBefore(now) && !boundary.isAfter(warningHorizon))
                .anyMatch(boundary -> snapshot.activeKeyAt(boundary).isEmpty());
    }

    private void validateReload(RingSnapshot previous, Instant now,
                                List<ValidationIssue> errors, List<ValidationIssue> warnings) {
        for (Entry current : snapshot.keys()) {
            if (previous.findKey(current.id())
                    .filter(old -> !old.fingerprint().equals(current.fingerprint())).isPresent()) {
                errors.add(new ValidationIssue(keyPath(current.id()),
                        "cannot change algorithm or key material on reload"));
            }
        }
        for (Entry old : previous.keys()) {
            if (snapshot.findKey(old.id()).isEmpty() && old.canDecryptAt(now)) {
                warnings.add(new ValidationIssue(keyPath(old.id()), "disappeared before decrypt-until"));
            }
        }
    }

    private PropertyPath.KeyPath keyPath(int id) {
        return path.keys().key(id);
    }

    record Result(List<ValidationIssue> errors, List<ValidationIssue> warnings) {

        Result {
            errors = List.copyOf(errors);
            warnings = List.copyOf(warnings);
        }
    }
}
