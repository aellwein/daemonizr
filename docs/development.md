# Development

## Requirements

- Rust 1.85 or newer, because the crate uses the 2024 edition. Install it with [rustup](https://rustup.rs).
- A POSIX system: Linux or macOS. The crate does not build on Windows.

## Build and test

```sh
cargo build
cargo test
```

The integration tests in `tests/` start real daemons and check the PID file and its lock. They use the helper binary `src/bin/pid_lock_helper.rs`, which holds a lock on a PID file until the test ends. The helper exists only for the tests and is not part of the API.

Run the example:

```sh
cargo run --example daemon
```

## Format and lint

CI fails on a formatting difference and on any clippy warning:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
```

## Coverage

Coverage is measured with [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov) and published on [Codecov](https://codecov.io/gh/aellwein/daemonizr).

```sh
cargo install cargo-llvm-cov
rustup component add llvm-tools-preview
cargo llvm-cov --all-features --ignore-filename-regex pid_lock_helper
```

The helper binary is left out of the report, because it is test code. The report shows `Daemonizr::spawn()` as not covered: no test calls it yet. The tests use the helper binary in place of a daemon, and check the lock and `search()` around it. See [CONTRIBUTING.md](../CONTRIBUTING.md).

## Continuous integration

The workflow [rust.yml](../.github/workflows/rust.yml) runs for every push to `main` and every pull request:

| Job        | What it does                                                             |
| ---------- | ------------------------------------------------------------------------ |
| `build`    | Checks the format, builds, runs clippy and the tests on Linux and macOS. |
| `coverage` | Measures the coverage on Linux and uploads it to Codecov.                |

The workflow [scorecard.yml](../.github/workflows/scorecard.yml) runs the [OpenSSF Scorecard](https://scorecard.dev) on `main`: on every push, every Monday, when the branch protection changes, and on request. It publishes the result to [scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/aellwein/daemonizr) and uploads it to GitHub code scanning. CodeQL runs as the default setup of GitHub and has no workflow file.

Every action is pinned by its full commit SHA, with the version in a comment. Dependabot proposes updates of the dependencies and of the actions as pull requests against `main`.

## Documentation

Keep the rustdoc comments of public items up to date. Check them with:

```sh
cargo doc --no-deps --all-features
```
