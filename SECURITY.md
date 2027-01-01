# Security Policy

## Supported Versions

Only the latest released version receives security fixes. A release stops receiving them as soon as a newer release is published, and a release that is yanked on crates.io is not supported at all. A fix is released as a new version, and the older versions are not patched. Use the latest version of the crate.

## Reporting a Vulnerability

Please do not open a public issue for security problems.

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/aellwein/daemonizr/security/advisories/new).

Include:

- a description of the issue and its impact,
- steps to reproduce or a proof of concept,
- the affected crate version or commit, and the operating system.

You can expect an initial response within 7 days. Confirmed issues are fixed
in a new release, and a GitHub security advisory is published once a fix is
available.

## Findings in dependencies and in the code

Every change is checked automatically, and a failed check blocks the merge:

- **Dependencies.** `cargo-deny` checks the dependencies against [deny.toml](deny.toml) on every pull request, on every push to `main` and every week. It fails on a known vulnerability, an unmaintained or yanked crate (RustSec), a license that is not MIT or Apache-2.0, and a crate that does not come from crates.io. Dependabot proposes updates every day, and applies security updates.
- **Code.** CodeQL scans the Rust code and the workflows on every pull request, and clippy runs with `-D warnings`.

What is done with a finding:

| Finding                                       | Threshold and deadline                                              |
| --------------------------------------------- | ------------------------------------------------------------------- |
| A vulnerability in a dependency, any severity | Updated or replaced before the next release. Critical and high:     |
|                                               | within 14 days.                                                     |
| An unmaintained or yanked dependency          | Replaced or justified in the pull request, before the next release. |
| A license finding                             | Not merged. The dependency is replaced, or the policy is changed in |
|                                               | a reviewed pull request with the reason.                            |
| A CodeQL finding of high or critical severity | Fixed before the merge.                                             |
| Any other CodeQL finding                      | Fixed, or dismissed in the alert with a written reason (false       |
|                                               | positive, test code), before the merge.                             |

No release is made while a finding of the first three rows is open. A vulnerability that has no fix yet is named in the changelog of the release, together with what users can do about it. An advisory that is ignored in `deny.toml` needs a comment with the reason and the date by which it is reviewed again.

## Scope

daemonizr starts daemons and protects their PID file with an advisory lock. Problems in these areas are in scope, for example:

- a second daemon that starts although another one holds the lock,
- a daemon that keeps privileges it was asked to drop, or drops them in the wrong order,
- a PID file or a redirected output file that is created with more permissions than the umask allows,
- memory or file descriptor handling that leaks data into the daemon.

The lock is advisory by design, and works only among processes that use it. That a process that ignores the lock can write to the PID file is a documented limit, see [PID file locking](docs/pid-file-locking.md), and not a vulnerability.

## Handling of secrets

The project uses these secrets, which are kept only as secrets of the GitHub repository:

| Secret                 | Where it is kept            | What it can do                                    |
| ---------------------- | --------------------------- | ------------------------------------------------- |
| `GPG_PRIVATE_KEY`      | the repository              | Sign the crate. Only the packaging job reads it.  |
| `GPG_PASSPHRASE`       | the repository              | Unlock the signing key.                           |
| `CODECOV_TOKEN`        | the repository              | Upload the coverage to Codecov.                   |

There is no token for crates.io: it trusts the release workflow as publisher of the crate, and gives the job in
the `crates-io` environment a token for its run alone.

The rules:

- A secret is never committed, written to a log, or put into a command line. GitHub secret scanning and push protection are enabled, so that a pushed secret is found.
- The `crates-io` environment needs the approval of the maintainer, and it can only be used for version tags. The token must be limited to publishing this crate.
- A secret that is no longer needed is deleted. Every secret is rotated at least once a year, and at once when it may have been seen by someone else, when it appeared in a log or a file, or when a person who could read it leaves the project.
- When a secret may have leaked, it is revoked first. Then the use of it is checked, for example the releases on crates.io, and a new secret is created.
- Workflows get the lowest permissions that they need, and a secret is passed only to the one step that uses it.

If you find a secret of the project in the repository or in a log, report it as a vulnerability, see above.

