# daemonizr documentation

daemonizr is a small Rust crate that turns a process into a daemon on Unix. It forks, detaches from the terminal, drops privileges, redirects the standard streams and keeps a locked PID file, so that a second instance can be refused and a running daemon can be found.

Start with the page that matches your situation:

| Page                                          | Read it when                                                        |
| --------------------------------------------- | ------------------------------------------------------------------- |
| [Usage](usage.md)                             | You want to start a daemon, find a running one, or stop one.        |
| [Configuration](configuration.md)             | You need the options of `Daemonizr`, their defaults, and the errors |
|                                               | it reports.                                                         |
| [PID file locking](pid-file-locking.md)       | You want to know how the single-instance guarantee works and where  |
|                                               | it ends.                                                            |
| [Development](development.md)                 | You want to build, test or measure the coverage of daemonizr.       |
| [Design](design.md)                           | You want to know the parts, the actors and what `spawn()` does in   |
|                                               | which order.                                                        |
| [Security assessment](security-assessment.md) | You want to know what the crate protects, the threats and what is   |
|                                               | left over.                                                          |
| [Verifying a release](verifying-releases.md)  | You want to check the signature and the provenance of a release.    |

The API reference of each release is on [docs.rs](https://docs.rs/daemonizr). The README in the repository root has the short version.

For contributing, see [CONTRIBUTING.md](../CONTRIBUTING.md). For the changes in each release, see [CHANGELOG.md](../CHANGELOG.md). To report a vulnerability, see [SECURITY.md](../SECURITY.md).
