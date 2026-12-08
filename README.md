# Keyring Spring Boot Starter

Keyring is a Spring Boot 4.2 starter for encrypting values shared between services. It provides named encryptors, scheduled key activation and reload, validation that protects key rotation, built-in AES-GCM encryption and legacy AES-CBC decryption, custom key and algorithm sources, and optional Micrometer metrics. It targets Java 25.

## Install

Add the starter to each service that encrypts or decrypts values:

```xml
<dependency>
    <groupId>io.github.alexandert02</groupId>
    <artifactId>keyring-spring-boot-starter</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

Until a release is published, run `./mvnw install` in this repository to make the snapshot available locally. Generate a Base64 AES key with `openssl rand -base64 32`. AES keys of 16, 24, or 32 random bytes are accepted; 32 bytes is recommended. For password-based keys, use a strong password from your secret manager and generate a 16-byte salt with `openssl rand -hex 16`. The validator accepts salts of at least 8 bytes, while 16 bytes is recommended. Store all key material in your secret manager and inject it through environment variables.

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
          algorithm: aes-gcm
          material:
            secret: ${CUSTOMER_KEY_1}
          active-from: 2026-01-01T00:00:00Z
          decrypt-until: 2026-12-11T00:00:00Z
        2:
          algorithm: aes-gcm
          ciphertext-encoding: base64-url # optional; default: base64
          material:
            secret: ${CUSTOMER_KEY_2}
          active-from: 2026-12-10T00:00:00Z
    payment:
      keys:
        1:
          algorithm: aes-gcm
          material:
            password: ${PAYMENT_PASSWORD}
            salt: ${PAYMENT_SALT}
```

Each name under `rings` is a key set; each numeric entry under `keys` identifies one key. Key material is grouped under `material`: provide either a Base64 AES `secret` containing 16, 24, or 32 bytes, or a `password` and hex `salt` of at least eight bytes. An omitted `active-from` means the Unix epoch, an omitted `algorithm` means `aes-gcm`, and a key set with a single key needs no timestamps. A key ID is an integer from 0 to 255.

`reload-interval` defaults to five minutes; set it to `0` to disable periodic reloads. `warn-before` defaults to seven days. Ciphertext encoding is configured per key under `keyring.rings.<ring>.keys.<id>.ciphertext-encoding`. It defaults to standard Base64; set it to `base64-url` for URL-safe Base64 without padding.

## Algorithms and validation

The built-in `aes-gcm` algorithm encrypts and decrypts with a 16, 24, or 32-byte AES key (32 bytes recommended), or a password and salt. The built-in `aes-cbc` algorithm is decrypt-only and accepts password plus salt for legacy ciphertexts. A decrypt-only key cannot be selected for encryption. Applications can add an `EncryptionAlgorithm` bean; duplicate algorithm names are rejected.

At startup and on reload, the starter checks key IDs, key material, algorithm names, activation times, expiration times, active-key coverage, and the configured ciphertext lifetime. Reloads also reject a change to the algorithm or material of an existing key ID. Error messages include the relevant property path. Key material is omitted from property and key-material string representations and is not included in reload failure logs.

Inject the encryptor by its bean name or with `@Qualifier`:

```java
public TokenService(@Qualifier("customerEncryptor") KeyringEncryptor customerEncryptor) {
    this.customerEncryptor = customerEncryptor;
}
```

The encryptor supports both `String` and `byte[]` values. Ciphertext uses an explicit `b64:` or `b64url:` prefix, followed by a versioned header, key ID, and encrypted bytes. Each key emits its configured representation (standard Base64 by default, or Base64URL without padding). Decryption reads the prefix and selects the corresponding decoder directly. Decrypting malformed, unknown, expired, or unauthentic ciphertext throws `InvalidCiphertextException`; an HTTP service will typically translate that to a 401 response.

## Security considerations

The built-in `aes-gcm` algorithm uses Spring Security's `AesGcmBytesEncryptor`, which does not support additional authenticated data (AAD). The ciphertext header (version and key ID) and the ring name are therefore not cryptographically bound to the encrypted bytes. Tampering with the header still fails authentication, because a different key or a modified payload does not verify. However, a ciphertext from one ring can be decrypted by another ring when both rings contain the same key ID with the same key material. **Never reuse key material across rings** if values must not be accepted outside the ring that produced them.

Password-based keys are derived by Spring Security with PBKDF2-HMAC-SHA256 and 600,000 iterations. The derivation runs once when a key is first loaded; reloads reuse the encryptor of every key whose algorithm and material are unchanged. Prefer random `secret` keys anyway; use `password` and `salt` only when a password is given by an existing system.

## Rotate keys

1. Add a new key ID with `active-from` in the future. Give every service enough time to load it; use a lead time comfortably longer than `reload-interval`.
2. Verify that every instance knows the new key. The key can decrypt before `active-from`, while the old key remains active for encryption.
3. At `active-from`, all instances with synchronized clocks switch encryption to the new key automatically. Keep clocks synchronized with NTP.
4. Set the old key's `decrypt-until` at least `max-ciphertext-lifetime` after the switch. Remove it only after that time and after checking decryption traffic.

```text
add key 2             key 2 active              key 1 expires          remove key 1
    |----------------------|----------------------------|------------------------|
    all services load it    new encryption uses key 2    old data rejected
```

**NEVER change the algorithm or material of an existing key ID.** Add a new ID to change either one. A reload that changes an existing ID is rejected and the loaded keys remain in use.

**If ciphertexts are stored long term, removing a key makes those values permanently unreadable. Re-encrypt them first or keep the key.**

For emergency rotation after a leaked key, add a new key with `active-from` set to now and set the old key's `decrypt-until` to now. Some instances may reject traffic briefly until they reload the new configuration. `aes-cbc` is available only for decrypting legacy data and must never become the active key.

## Reloads and key sources

Ring names are fixed at startup, while their keys are reloaded every five minutes by default. Set `reload-interval: 0` to disable periodic reloads. A failed reload keeps the previous state. Invalid initial configuration prevents the application from starting. All validation errors identify the affected `keyring.rings` property path.

The default `PropertiesKeyringSource` rebinds `keyring.rings` from the Spring environment on every load. Ring names are fixed at startup so the starter can register one encryptor bean per ring; a custom source can update the ring definitions and keys, but cannot add or remove ring names. To use Vault or a cloud secret manager, provide your own `KeyringSource` bean. External source implementations are not included.

```java
@Bean
KeyringSource keyringSource(SecretStore store) {
    return () -> store.loadRings();
}
```

Applications can also contribute an `EncryptionAlgorithm` bean. The factory receives decoded `KeyMaterial`: a `Secret` with the raw Base64-decoded bytes, or a `Password` with a hex salt of at least eight bytes. The algorithm decides which secret lengths it accepts; it reports unsuitable material by throwing `InvalidKeyMaterialException` with a message that contains no key material, which the starter attaches to the property path of the material. Each algorithm name must be unique:

```java
@Bean
EncryptionAlgorithm customAlgorithm(CustomCipherFactory factory) {
    return EncryptionAlgorithm.of("custom", false, factory::create);
}
```

## Metrics

Micrometer is optional. With a `MeterRegistry` bean, the starter records `keyring.encrypt`, `keyring.decrypt`, `keyring.decrypt.rejected`, `keyring.reload`, `keyring.key.known`, and `keyring.active.key.age`. Add Actuator and a registry exporter in the application to expose them. Without a registry, the starter uses no-op metrics and needs no extra configuration.

When Actuator is present, the starter also contributes the `keyring` health component. It reports this instance's last successful load, the latest reload attempt and its result, and the active key ID for each ring. Reload failures are reported as details while health remains `UP`, since the last valid key state stays loaded.

Before removing an old key, inspect decrypt traffic and ensure every instance knows the successor. For a Prometheus exporter, examples are:

```promql
sum by (key) (rate(keyring_decrypt_total{ring="customer"}[1h]))
min by (instance) (keyring_key_known{ring="customer",key="2"})
```

Wait for old-key decrypt traffic to fall to zero, then retain it through its configured lifetime. Known-key metrics reveal instances that have not loaded a key scheduled to become active.

## Build

Run `./mvnw verify` on macOS/Linux or `.\mvnw.cmd verify` on Windows with Java 25. The wrapper uses Maven 3.9.16, which runs cleanly on Java 25. `examples/demo` contains a small application that can be started after `./mvnw install` with `./mvnw -f examples/demo/pom.xml spring-boot:run`.

## Release

Releases are published to Maven Central by the `Release` workflow when a tag `v<version>` is pushed. The tag must match the project version, so set a release version first:

```bash
./mvnw versions:set -DnewVersion=0.1.0 -DgenerateBackupPoms=false
git commit -am "Release 0.1.0" && git tag v0.1.0 && git push origin main v0.1.0
./mvnw versions:set -DnewVersion=0.2.0-SNAPSHOT -DgenerateBackupPoms=false
git commit -am "Prepare next development version" && git push
```

Before a release, run the workflow manually (*Actions → Release → Run workflow*, or `gh workflow run release.yml -f version=0.1.0`). This dry run executes the unit and integration tests, signs the artifacts, and uploads them to the Central Portal, where they are validated but not published. Drop the validated deployment afterwards under *Publishing → Deployments*.

The workflow needs the repository secrets `CENTRAL_USERNAME` and `CENTRAL_PASSWORD` (a Central Portal user token), `GPG_PRIVATE_KEY` (an ASCII-armored private key), and `GPG_PASSPHRASE`. Published versions cannot be changed or deleted.
