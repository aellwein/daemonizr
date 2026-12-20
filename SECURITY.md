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

## Scope

daemonizr starts daemons and protects their PID file with an advisory lock. Problems in these areas are in scope, for example:

- a second daemon that starts although another one holds the lock,
- a daemon that keeps privileges it was asked to drop, or drops them in the wrong order,
- a PID file or a redirected output file that is created with more permissions than the umask allows,
- memory or file descriptor handling that leaks data into the daemon.

The lock is advisory by design, and works only among processes that use it. That a process that ignores the lock can write to the PID file is a documented limit, see [PID file locking](docs/pid-file-locking.md), and not a vulnerability.
