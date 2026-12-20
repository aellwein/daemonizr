# daemonizr

[![Rust](https://github.com/aellwein/daemonizr/actions/workflows/rust.yml/badge.svg?branch=main)](https://github.com/aellwein/daemonizr/actions/workflows/rust.yml)
[![Crates.io](https://img.shields.io/crates/v/daemonizr)](https://crates.io/crates/daemonizr)
[![Documentation](https://docs.rs/daemonizr/badge.svg)](https://docs.rs/daemonizr)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/aellwein/daemonizr/badge)](https://scorecard.dev/viewer/?uri=github.com/aellwein/daemonizr)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18432/badge)](https://www.bestpractices.dev/projects/18432)
[![codecov](https://codecov.io/gh/aellwein/daemonizr/graph/badge.svg?token=S2WMR5EEAE)](https://codecov.io/gh/aellwein/daemonizr)
[![License](https://img.shields.io/crates/l/daemonizr)](LICENSE)

A small Rust crate for writing daemons on Unix. It detaches your program from the terminal, can drop privileges, redirects the standard streams, and keeps a **locked PID file**, so that a second instance is refused and a running daemon can be found.

There are other crates for this, such as [daemonize](https://crates.io/crates/daemonize) and [daemonize-me](https://crates.io/crates/daemonize-me). daemonizr was written for the locked PID file and the search for a running daemon.

## Features

- Starts a daemon with one call: fork, new session, privileges, umask, working directory and standard streams.
- Refuses to start a second daemon: the PID file is protected with an `flock(2)` lock that the daemon holds as long as it lives.
- Finds a running daemon: `search()` returns its PID, and ignores a stale PID file that a crash left behind.
- Switches to another user and group, by name or by number.
- Redirects standard output and error to files, or closes them.
- Has one dependency, [nix](https://crates.io/crates/nix), and no `unsafe` code of its own except the call to `fork`.

## Install

```sh
cargo add daemonizr
```

You need Rust 1.85 or newer. The crate works on POSIX systems, and is built and tested on Linux and macOS. It does not work on Windows.

## Quick start

```rust,no_run
use daemonizr::{Daemonizr, DaemonizrError, Stderr, Stdout};
use std::{path::PathBuf, process::exit};

fn main() {
    match Daemonizr::new()
        .work_dir(PathBuf::from("/var/lib/mydaemon"))
        .expect("invalid working directory")
        .pidfile(PathBuf::from("mydaemon.pid"))
        .stdout(Stdout::Redirect(PathBuf::from("mydaemon.out")))
        .stderr(Stderr::Redirect(PathBuf::from("mydaemon.err")))
        .spawn()
    {
        // This is the daemon. The parent process has exited.
        Ok(()) => {}
        Err(DaemonizrError::AlreadyRunning) => {
            eprintln!("the daemon is already running");
            exit(1);
        }
        Err(e) => {
            eprintln!("cannot start the daemon: {e}");
            exit(1);
        }
    }

    // The work of the daemon goes here.
}
```

`spawn()` does not return in the parent process, which exits with status 0. In the daemon it returns `Ok(())`. To stop the daemon, send it a signal: `kill $(cat /var/lib/mydaemon/mydaemon.pid)`.

A complete program, which also shows how to find the PID of a running daemon, is [examples/daemon.rs](examples/daemon.rs). Run it with `cargo run --example daemon`.

## Documentation

The full index is in [docs/README.md](docs/README.md). The main pages:

- [Usage](docs/usage.md): start, find, stop and run a daemon as another user, with the complete example.
- [Configuration](docs/configuration.md): the options, their defaults, and the errors.
- [PID file locking](docs/pid-file-locking.md): how the single-instance guarantee works, and its limits.
- [Development](docs/development.md): building, tests, coverage and CI.
- [Changelog](CHANGELOG.md): what changed in each release.

The API reference of each release is on [docs.rs](https://docs.rs/daemonizr).

## Build and test

```sh
cargo build
cargo test
```

See [docs/development.md](docs/development.md) for formatting, linting and coverage.

## Contributing and security

- [Contributing](CONTRIBUTING.md): how to report bugs, what a change needs and how to open a pull request.
- [Security policy](SECURITY.md): how to report a vulnerability in private, which versions are supported and how secrets are handled.
- [Governance](GOVERNANCE.md): who maintains the project, the roles and how access is given.
- [Security assessment](docs/security-assessment.md) and [verifying a release](docs/verifying-releases.md).

## License

MIT. See [LICENSE](LICENSE).
