# Keyring Spring Boot Starter

[![Build](https://github.com/AlexanderT02/keyring-spring-boot-starter/actions/workflows/build.yml/badge.svg)](https://github.com/AlexanderT02/keyring-spring-boot-starter/actions/workflows/build.yml)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.alexandert02/keyring-spring-boot-starter)](https://central.sonatype.com/artifact/io.github.alexandert02/keyring-spring-boot-starter)

Encrypt values that several Spring Boot services share, and rotate the keys without downtime.

Keyring gives every service the same named **rings** of keys. Each ring encrypts with exactly one active key and can still decrypt with older keys, so you can introduce a new key, switch to it at a planned time, and retire the old one while all services keep reading each other's values.

- AES-GCM encryption, plus decrypt-only AES-CBC for legacy data
- Scheduled key activation and expiry, reloaded at runtime
- Validation that rejects unsafe rotations before they cause outages
- Actuator health, Micrometer metrics, custom key sources and algorithms

Requires Java 25 and Spring Boot 4.2.

## Contents

- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Key rotation](#key-rotation)
- [Errors](#errors)
- [Operations](#operations)
- [Extending Keyring](#extending-keyring)
- [Security considerations](#security-considerations)
- [Development](#development)

## Quick start

**1. Add the dependency** to every service that encrypts or decrypts values.

Maven:

```xml
<dependency>
    <groupId>io.github.alexandert02</groupId>
    <artifactId>keyring-spring-boot-starter</artifactId>
    <version>0.1.0</version>
</dependency>
```

Gradle (Kotlin DSL):

```kotlin
implementation("io.github.alexandert02:keyring-spring-boot-starter:0.1.0")
```

**2. Generate a key** and store it in your secret manager:

```bash
openssl rand -base64 32
```

**3. Configure a ring.** Inject the key through an environment variable; never commit it.

```yaml
keyring:
  rings:
    customer:
      keys:
        1:
          material:
            secret: ${CUSTOMER_KEY_1}
```

**4. Inject the encryptor.** Each ring becomes a bean named `<ring>Encryptor`.

```java
@Service
class TokenService {

    private final KeyringEncryptor customerEncryptor;

    TokenService(@Qualifier("customerEncryptor") KeyringEncryptor customerEncryptor) {
        this.customerEncryptor = customerEncryptor;
    }

    String protect(String customerId) {
        return customerEncryptor.encrypt(customerId);   // "b64:AgE..."
    }

    String reveal(String token) {
        return customerEncryptor.decrypt(token);        // throws InvalidCiphertextException if rejected
    }
}
```

Every service with the same ring configuration can now decrypt what the others encrypt.

## How it works

A **ring** is a named set of keys for one purpose, such as `customer` or `payment`. Each **key** has an ID from 0 to 255 and a lifetime. At any moment, exactly one key of a ring is **active**: the one with the latest `active-from` that has already started and is not expired. That key encrypts. Every known, unexpired key decrypts.

```mermaid
flowchart LR
    subgraph Encrypt
        P[plaintext] --> A{active key<br/>at this moment}
        A --> C["b64: + version + key ID + encrypted bytes"]
    end
    subgraph Decrypt
        C2[ciphertext] --> H[read key ID<br/>from header]
        H --> K{key known and<br/>not expired?}
        K -- yes --> D[decrypt and<br/>verify with AES-GCM]
        K -- no --> R[InvalidCiphertextException]
        D -- tampered --> R
        D -- valid --> P2[plaintext]
    end
```

Because the key ID travels with every ciphertext, a service picks the right key automatically, even for values encrypted before a rotation.

### Ciphertext format

```
b64:AgGyR3k...    or    b64url:AgGyR3k...
└┬─┘└──────┬──┘
 │         └─ Base64 of:  ┌─────────┬────────┬──────────────────────────────┐
 │                        │ version │ key ID │ encrypted bytes (IV + data   │
 │                        │ 1 byte  │ 1 byte │ + authentication tag)        │
 │                        └─────────┴────────┴──────────────────────────────┘
 └─ encoding, configured per key: b64 (standard Base64) or b64url (URL-safe, no padding)
```

The encryptor accepts and returns both `String` and `byte[]` values.

## Configuration

A complete example with two rings:

```yaml
keyring:
  reload-interval: 5m
  warn-before: 7d
  rings:
    customer:
      primary: true
      max-ciphertext-lifetime: 1h
      keys:
        1:
          material:
            secret: ${CUSTOMER_KEY_1}
          decrypt-until: 2026-12-11T00:00:00Z
        2:
          ciphertext-encoding: base64-url
          material:
            secret: ${CUSTOMER_KEY_2}
          active-from: 2026-12-10T00:00:00Z
    payment:
      keys:
        1:
          material:
            password: ${PAYMENT_PASSWORD}
            salt: ${PAYMENT_SALT}
```

### `keyring.*`

| Property | Default | Description |
|---|---|---|
| `reload-interval` | `5m` | How often keys are reloaded at runtime. `0` disables reloads. |
| `warn-before` | `7d` | Logs a warning when a ring will have no active key within this period. |

### `keyring.rings.<ring>.*`

| Property | Default | Description |
|---|---|---|
| `primary` | `false` | Makes this ring's encryptor the `@Primary` `KeyringEncryptor` bean. |
| `max-ciphertext-lifetime` | none | How long a ciphertext is used after it is created, for example a token's validity. Required as soon as any key has `decrypt-until`; see [key rotation](#key-rotation). |

### `keyring.rings.<ring>.keys.<id>.*`

| Property | Default | Description |
|---|---|---|
| `algorithm` | `aes-gcm` | `aes-gcm`, or `aes-cbc` to decrypt legacy data. Custom algorithms can be added. |
| `material.secret` | – | Base64 AES key of 16, 24, or 32 bytes (32 recommended). |
| `material.password` / `material.salt` | – | Alternative to `secret`: a password and a hex salt of at least 8 bytes (16 recommended, `openssl rand -hex 16`). |
| `active-from` | Unix epoch | When this key starts to encrypt. A ring with one key needs no timestamps. |
| `decrypt-until` | never | When this key stops decrypting. |
| `ciphertext-encoding` | `base64` | `base64-url` produces URL-safe ciphertexts without padding. |

Configure exactly one of `secret` or `password` with `salt`. Every problem is reported at startup with its property path:

```
***************************
APPLICATION FAILED TO START
***************************

Description:

Invalid keyring configuration (2 problems):
  - keyring.rings.customer.keys.1.material.secret must be valid Base64
  - keyring.rings.customer has no active key
```

## Key rotation

Rotation replaces the active key of a ring while every service keeps working. The plan is expressed entirely in configuration: you add the new key with a future `active-from`, and every service switches at that moment on its own.

```mermaid
gantt
    title Rotating the customer ring from key 1 to key 2
    dateFormat YYYY-MM-DD HH:mm
    axisFormat %d.%m. %H:%M
    section Key 1
    encrypts and decrypts               :active, k1a, 2026-12-01 00:00, 2026-12-10 00:00
    decrypts only                       :k1b, 2026-12-10 00:00, 2026-12-11 00:00
    section Key 2
    deployed, decrypts only             :k2a, 2026-12-08 00:00, 2026-12-10 00:00
    encrypts and decrypts               :active, k2b, 2026-12-10 00:00, 2026-12-13 00:00
    section You
    1 add key 2                         :milestone, m1, 2026-12-08 00:00, 0d
    2 key 2 becomes active              :milestone, m2, 2026-12-10 00:00, 0d
    3 key 1 expires                     :milestone, m3, 2026-12-11 00:00, 0d
    4 remove key 1                      :milestone, m4, 2026-12-12 00:00, 0d
```

| Step | What you do | Why |
|---|---|---|
| **1. Add the new key** | Add key 2 with `active-from` in the future, at least several `reload-interval`s ahead. | Every service must know key 2 **before** anyone encrypts with it. Until then it only decrypts. |
| **2. Let it activate** | Nothing. At `active-from`, every service switches to key 2. | Values from key 1 stay readable. Keep clocks in sync with NTP. |
| **3. Expire the old key** | Set key 1's `decrypt-until` to at least `active-from` of key 2 plus `max-ciphertext-lifetime`. | Values encrypted just before the switch stay valid for their whole lifetime. The validator enforces this minimum. |
| **4. Remove the old key** | Delete key 1 after `decrypt-until`, once metrics show no more decrypts with it. | Removing it earlier makes remaining values unreadable. |

### Why step 1 needs a lead time

During a rollout, services load new configuration at different moments. If a key became active immediately, a service that already knows it could encrypt a value that another service cannot read yet:

```mermaid
sequenceDiagram
    participant O as orders service<br/>(knows key 1 and 2)
    participant B as billing service<br/>(knows key 1 only)
    Note over O,B: Safe: key 2 added with a future active-from
    O->>B: value encrypted with key 1
    B-->>O: decrypted ✔
    Note over O,B: Unsafe: key 2 active before billing reloaded
    O->>B: value encrypted with key 2
    B-->>O: rejected: unknown_key ✘
```

Check with the `keyring_key_known` metric that every instance knows the new key before its `active-from`.

### Rules

- **Never change the algorithm or material of an existing key ID.** Add a new ID instead. A reload that changes an existing key is rejected, and the loaded keys stay in use.
- **Stored ciphertexts become unreadable when their key is removed.** Re-encrypt long-lived data first, or keep the key.
- **Emergency rotation after a leak:** add a new key with `active-from` set to now and set the leaked key's `decrypt-until` to now. Services reject values from the leaked key as soon as they reload; some requests may fail until every service has the new key.
- **Legacy data:** add the old key with `algorithm: aes-cbc`. It decrypts existing values but never becomes active.

## Errors

`decrypt` throws `InvalidCiphertextException` when it rejects a value. Its `reason()` is one of:

| Reason | Meaning |
|---|---|
| `malformed` | Not a Keyring ciphertext, or the Base64 is broken. |
| `unknown_version` | Written by an incompatible format version. |
| `unknown_key` | The key ID is not configured in this service, for example after removal or before a reload. |
| `expired_key` | The key is past its `decrypt-until`. |
| `authentication_failed` | The value was modified, or was encrypted with different key material. |

An HTTP service typically answers all of them with `401 Unauthorized`. The reason is also recorded in the `keyring.decrypt.rejected` metric.

## Operations

### Reloads

Keys are reloaded every `reload-interval` without a restart, so steps 1 to 4 of a rotation only need a configuration change. A reload is all or nothing: if any ring is invalid, every ring keeps its previous keys and the problems are logged with their property paths. Ring names are fixed at startup, because each ring is registered as a bean.

### Health

With Actuator, the `keyring` health component reports the active key per ring, the last successful load, and the result of the latest reload attempt. A failed reload stays `UP`, since the previous keys remain loaded and working.

### Metrics

With a Micrometer `MeterRegistry`, the starter records:

| Metric | Tags | Use |
|---|---|---|
| `keyring.encrypt`, `keyring.decrypt` | `ring`, `key`, `algorithm` | Which keys are still in use |
| `keyring.decrypt.rejected` | `ring`, `reason` | Attacks, misconfiguration, missed reloads |
| `keyring.reload` | `result` | Failed reloads |
| `keyring.key.known` | `ring`, `key`, `algorithm` | Whether every instance knows a key before it activates |
| `keyring.active.key.age` | `ring` | How long ago the last rotation happened |

Useful Prometheus queries during a rotation:

```promql
# Is anything still decrypting with each key?
sum by (key) (rate(keyring_decrypt_total{ring="customer"}[1h]))

# Has every instance loaded key 2? (0 means at least one has not)
min by (instance) (keyring_key_known{ring="customer",key="2"})
```

## Extending Keyring

### Custom key source

By default, keys come from the Spring environment. To load them from Vault or a cloud secret manager, provide a `KeyringSource` bean. It is called at startup and on every reload, and must return the ring names configured under `keyring.rings`:

```java
@Bean
KeyringSource keyringSource(SecretStore store) {
    return () -> store.loadRings();
}
```

### Custom algorithm

Contribute an `EncryptionAlgorithm` bean with a unique name. It receives decoded `KeyMaterial`: a `Secret` with the raw key bytes, or a `Password` with its salt. The algorithm decides which key lengths it accepts and reports unsuitable material with an `InvalidKeyMaterialException` whose message contains no key material:

```java
@Bean
EncryptionAlgorithm customAlgorithm(CustomCipherFactory factory) {
    return EncryptionAlgorithm.of("custom", false, factory::create);
}
```

## Security considerations

- **Do not reuse key material across rings.** The built-in `aes-gcm` algorithm uses Spring Security's `AesGcmBytesEncryptor`, which does not support additional authenticated data. The ring name and header are therefore not bound to the encrypted bytes: if two rings contain the same key ID with the same material, each accepts the other's values. Tampering with a ciphertext is always detected.
- **Prefer random secrets over passwords.** Password-based keys are derived with PBKDF2-HMAC-SHA256 and 600,000 iterations. The derivation runs once per key; reloads reuse unchanged keys.
- **Key material stays out of logs.** Configuration objects redact it in their string form, and failed reloads never log messages from custom sources.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Development

Build and test with Java 25:

```bash
./mvnw verify          # macOS/Linux
.\mvnw.cmd verify      # Windows
```

`examples/demo` is a small application with integration tests that run against the installed starter, including several services exchanging values and a full key rotation:

```bash
./mvnw install
./mvnw -f examples/demo/pom.xml verify
```

Releases are described in [RELEASING.md](RELEASING.md).
