# Verifying a release

Every release of daemonizr is the crate on [crates.io](https://crates.io/crates/daemonizr) and a release on [GitHub](https://github.com/aellwein/daemonizr/releases). This page shows how to check that the crate is the one the maintainer built, and who built it.

## What a release contains

| Asset                                     | What it is                                          | Which releases    |
| ----------------------------------------- | --------------------------------------------------- | ----------------- |
| `daemonizr-<version>.crate`               | The crate, as it is on crates.io.                   | all               |
| `daemonizr-<version>.crate.asc`           | A detached GPG signature of the crate.              | 0.1.6 and later   |
| `daemonizr-<version>.crate.sigstore.json` | A keyless Sigstore signature, made by the workflow. | workflow releases |
| `daemonizr-<version>.crate.intoto.jsonl`  | SLSA provenance: the workflow, commit and tag of    | workflow releases |
|                                           | build.                                              |                   |

Workflow releases are the ones that the release workflow made, starting after 0.1.10. The releases 0.1.6 to 0.1.10 were signed with GPG afterwards. Versions before 0.1.6 are not signed. 0.1.2 to 0.1.5 are yanked on crates.io.

Replace `<version>` with the version you check, in the commands below, and download the assets into an empty directory.

## 1. The checksum

crates.io keeps the SHA-256 checksum of every crate. Compare it with the one of the file you have:

```sh
shasum -a 256 daemonizr-<version>.crate    # or: sha256sum
curl -s -A "verify-release" https://crates.io/api/v1/crates/daemonizr/<version> | grep -o '"checksum":"[0-9a-f]*"'
```

Both values must be the same. This shows that the file on GitHub is the crate on crates.io. Cargo does the same check for every crate that it downloads.

## 2. The GPG signature

The signing key has the fingerprint `FA1F0CE58313D2638809BD05D51650A7D1BE5944` and belongs to Alex Ellwein. It is published in the GPG keys of the GitHub account [aellwein](https://github.com/aellwein.gpg). Import it into a keyring that you use only for this, and check the fingerprint:

```sh
curl -s https://github.com/aellwein.gpg | gpg --import
gpg --fingerprint FA1F0CE58313D2638809BD05D51650A7D1BE5944
gpg --verify daemonizr-<version>.crate.asc daemonizr-<version>.crate
```

The last command must say `Good signature from "Alex Ellwein"`, and the key it names must have the fingerprint above. GPG warns that the key is not certified with a trusted signature. That is expected, because you have not set a trust for it. The fingerprint is what you check.

## 3. The Sigstore signature and the identity of the builder

The Sigstore signature is a keyless one. It says which workflow signed the crate, and not which person. You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```sh
cosign verify-blob \
  --bundle daemonizr-<version>.crate.sigstore.json \
  --certificate-identity "https://github.com/aellwein/daemonizr/.github/workflows/release.yml@refs/tags/<version>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  daemonizr-<version>.crate
```

The expected identity of the builder is the workflow `release.yml` of the repository `aellwein/daemonizr`, run for the tag of the version. If the identity or the issuer differs, the command fails, and the crate must not be trusted.

## 4. The provenance

The provenance is a [SLSA](https://slsa.dev) statement that is signed by the SLSA generator of GitHub Actions. It names the repository, the commit and the tag that the crate was built from. Check it with [slsa-verifier](https://github.com/slsa-framework/slsa-verifier):

```sh
slsa-verifier verify-artifact daemonizr-<version>.crate \
  --provenance-path daemonizr-<version>.crate.intoto.jsonl \
  --source-uri github.com/aellwein/daemonizr \
  --source-tag <version>
```

## If a check fails

Do not use the crate. Report it privately, see [SECURITY.md](../SECURITY.md).
