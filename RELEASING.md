# Releasing

Releases are published to Maven Central by the `Release` workflow when a tag `v<version>` is pushed. Published versions can never be changed or deleted.

## 1. Dry run

Run the workflow manually: *Actions → Release → Run workflow*, or

```bash
gh workflow run release.yml -f version=0.2.0
```

The dry run executes the unit and integration tests, signs the artifacts, and uploads them to the Central Portal, where they are validated but not published. Afterwards, drop the validated deployment under *central.sonatype.com → Publishing → Deployments*. Never click *Publish* there.

## 2. Release

The tag must match the project version:

```bash
./mvnw versions:set -DnewVersion=0.2.0 -DgenerateBackupPoms=false
# update the version in README.md
git commit -am "Release 0.2.0"
git tag -a v0.2.0 -m "Release 0.2.0"
git push origin main v0.2.0
```

The workflow waits until Maven Central reports the release as published, which usually takes 5 to 30 minutes.

## 3. Next development version

Update both the starter and the demo, which builds against the snapshot:

```bash
./mvnw versions:set -DnewVersion=0.3.0-SNAPSHOT -DgenerateBackupPoms=false
# set <keyring.version> in examples/demo/pom.xml to 0.3.0-SNAPSHOT
git commit -am "Prepare next development version"
git push
```

## Secrets

The workflow needs these repository secrets:

| Secret | Content |
|---|---|
| `CENTRAL_USERNAME`, `CENTRAL_PASSWORD` | A Central Portal user token |
| `GPG_PRIVATE_KEY` | The ASCII-armored signing key (fingerprint `ACC2DA0A772B6ACC7379606C7EDE558FFAAACB0D`) |
| `GPG_PASSPHRASE` | Its passphrase |

The public signing key is published on `keys.openpgp.org` and `keyserver.ubuntu.com`. The release tags `v*` are protected and cannot be moved or deleted.
