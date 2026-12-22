# Development

## Requirements

- Rust 1.85 or newer, because the crate uses the 2024 edition. Install it with [rustup](https://rustup.rs).
- A POSIX system: Linux or macOS. The crate does not build on Windows.

## Build and test

```sh
cargo build
cargo test
```

The integration tests in `tests/` start real daemons and check the PID file and its lock. They use two helper binaries in `src/bin/`, which exist only for the tests and are not part of the API:

- `pid_lock_helper` holds a lock on a PID file until the test ends. It stands in for a daemon when the test is about the lock and `search()`.
- `spawn_helper` calls `Daemonizr::spawn()` for real and becomes a daemon, because `spawn()` forks and cannot be called in the test process. The daemon writes a report about itself, with its session, umask, working directory, user and standard input. The tests check it, the PID file and the redirected streams. A test ends the daemon by creating a `stop` file in its working directory, so that it exits normally and releases its lock.

The helpers are built only with the feature `test-helpers`, so `cargo build` and `cargo install` of the crate do not build or install them. The tests turn the feature on through a dev-dependency of the crate on itself, so a plain `cargo test` works without any flag.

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
cargo llvm-cov --all-features --ignore-filename-regex src/bin/
```

The helper binaries in `src/bin/` are left out of the report, because they are test code. The daemons that `spawn_helper` starts end normally, so that the code that runs in them is counted.

## Fuzzing

The input that comes from outside is fuzzed with [cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz.html). The fuzz crate is in `fuzz/`, with its own workspace. It has two targets:

| Target           | What it checks                                                                                  |
| ---------------- | ----------------------------------------------------------------------------------------------- |
| `search_pidfile` | `search()` reads a PID file that holds a lock: it returns the PID it holds, or an error, and    |
|                  | never panics.                                                                                   |
| `options`        | The options and the lookups of users and groups take any value without a panic, and every error |
|                  | prints.                                                                                         |

The target `search_pidfile` also compares the result with a small model of the parser. A mismatch fails the run.

Neither target calls `spawn()`, which forks. Run a target on your machine with a nightly toolchain:

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run search_pidfile                              # runs until stopped
cargo +nightly fuzz run search_pidfile -- -max_total_time=300       # five minutes
```

The seed inputs are the files in `fuzz/seed_corpus/<target>/`. Keep them small, and add one for every kind of input that a change handles. The fuzzer writes what it finds to `fuzz/corpus/`, which is not committed. To keep the seeds clean, let the fuzzer write to its own folder and read the seeds from the second:

```sh
mkdir -p fuzz/corpus/search_pidfile
cargo +nightly fuzz run search_pidfile fuzz/corpus/search_pidfile fuzz/seed_corpus/search_pidfile
```

`tests/fuzz_seeds.rs` runs the seeds as ordinary tests on every `cargo test`, so a change that breaks one fails the pull request. A crash that the fuzzer finds is saved in `fuzz/artifacts/`. Reproduce it with `cargo +nightly fuzz run <target> <file>`, fix the bug, and add the input as a seed.

The fuzzers also run in CI, see below.

## Continuous integration

The workflow [rust.yml](../.github/workflows/rust.yml) runs for every push to `main` and every pull request:

| Job        | What it does                                                                     |
| ---------- | -------------------------------------------------------------------------------- |
| `build`    | Checks the format, builds, runs clippy and the tests on Linux (macOS is paused). |
| `coverage` | Measures the coverage on Linux and uploads it to Codecov.                        |

The workflow [scorecard.yml](../.github/workflows/scorecard.yml) runs the [OpenSSF Scorecard](https://scorecard.dev) on `main`: on every push, every Monday, when the branch protection changes, and on request. It publishes the result to [scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/aellwein/daemonizr) and uploads it to GitHub code scanning. CodeQL runs as the default setup of GitHub and has no workflow file.

The workflow [fuzzing.yml](../.github/workflows/fuzzing.yml) fuzzes the targets with [ClusterFuzzLite](https://google.github.io/clusterfuzzlite/) for five minutes. It runs on pushes to `main` that change `src/`, `fuzz/`, `.clusterfuzzlite/` or the Cargo files, and on request, and never on other branches. The build is described in `.clusterfuzzlite/`. A crash fails the run and is reported as a code scanning alert. The fuzzers use the address sanitizer and debug assertions, and start from the seeds in `fuzz/seed_corpus/`. The corpus that a run finds is not kept for the next run.

Every action is pinned by its full commit SHA, with the version in a comment. Dependabot proposes updates of the dependencies and of the actions as pull requests against `main`.

## Dependencies

daemonizr has one dependency, [nix](https://crates.io/crates/nix), which brings `libc`, `bitflags`, `cfg-if` and `cfg_aliases`. New dependencies are avoided: a crate is added only when the standard library cannot do the job, it is maintained, and its license is MIT or Apache-2.0. Every dependency is a risk for the users of the crate.

- **Where they come from.** Only crates.io. `deny.toml` refuses other registries and git sources.
- **How they are tracked.** They are declared in `Cargo.toml`, with a version requirement. The crate has no `Cargo.lock`, because it is a library, so its users resolve the versions. The fuzz crate has a `Cargo.lock` of its own. Dependabot opens a pull request for every update every day, for the crate, the fuzz crate, the GitHub Actions and the Docker image of the fuzzing, and it applies security updates.
- **How they are checked.** `cargo-deny` runs on every pull request, on `main` and every week. You can run it yourself:

```sh
cargo install cargo-deny --locked
cargo deny check
```

The policy and the deadlines for findings are in [SECURITY.md](../SECURITY.md#findings-in-dependencies-and-in-the-code).

## Documentation

Keep the rustdoc comments of public items up to date. Check them with:

```sh
cargo doc --no-deps --all-features
```
