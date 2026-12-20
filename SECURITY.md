# Security Policy

## Supported Versions

Only the latest released version receives security fixes. Versions that are yanked on crates.io are not supported.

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
