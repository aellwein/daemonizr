# Contributing

Thank you for your interest in daemonizr. This page describes how to propose a change.

## Reporting bugs and requesting features

Open an issue on GitHub. Include the crate version, the operating system and the Rust version, and the smallest program that shows the problem. Say what you expected and what happened instead. Remove anything private, such as paths, user names and log content, before you post.

For security problems, do not open a public issue. Follow [SECURITY.md](SECURITY.md) and report them privately instead.

## Requirements for a change

- **Format the code.** Run `cargo fmt --all` before you push.
- **Keep clippy clean.** Run `cargo clippy --all-targets --all-features -- -D warnings` and fix every warning. The project keeps zero warnings.
- **Keep the tests passing.** Run `cargo test --all-features`. CI runs the tests on Linux on every push. The macOS run is paused for now, because the runners are often not available, so keep the code free of platform assumptions.
- **Document the code.** Every public item needs a doc comment. When a change affects what an item does, its defaults, its errors or its guarantees, update the doc comments in the same pull request, so the documentation on docs.rs stays true. Say why, not only what: a reader should be able to use the item without reading its source. Examples in doc comments are compiled by `cargo test`, so keep them working. Check the result with `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`.
- **Add tests for behavior changes.** Write them in the `tests/` folder. A test that needs a lock holder starts the helper binary `src/bin/pid_lock_helper.rs`. A test of `spawn()`, which forks, starts `src/bin/spawn_helper.rs`, which becomes a daemon and reports about itself. Give every test its own PID file, in the system temporary directory and with the process id in its name, because tests run in parallel, and make sure it stops the processes it started.
- **Fuzz what comes from outside.** The contents of the PID file and the values of the options are fuzzed, see [docs/development.md](docs/development.md). If a change handles a new kind of input, extend the targets in `fuzz/fuzz_targets/` and add a seed to `fuzz/seed_corpus/`. `cargo test` runs the seeds.
- **Test the refusals.** For every check that refuses an input, such as a working directory that is not absolute or a PID file that is locked, add a test that fails when the check is removed.
- **Keep `unsafe` out.** The crate has `unsafe` code only for `fork`, which cannot be avoided. Do not add more. If you think you need to, explain why in the pull request.
- **Pin GitHub Actions by commit.** Use the full commit SHA with the version as a trailing comment, for example `uses: owner/action@<sha> # v1.2.3`. Do not use a tag or a branch. Dependabot proposes updates.
- **Keep the scope small.** One pull request should contain one logical change.
- **Describe the change.** Write commit messages as `scope: description`, for example `pidfile: release the lock when the daemon fails to start`. The scope is the module or area that changes. Explain why in the body when the diff does not make it obvious.
- **Update the docs.** If a change affects the options or the behavior, update the README and the pages in [docs/](docs/README.md) in the same pull request, together with the documentation comments described above.
- **Note the change in the changelog.** Add an entry to [CHANGELOG.md](CHANGELOG.md) when the change is visible to users. If there is no `## Unreleased` section at the top, add one. The release renames it to the version and the date. Mark a change that can break existing users, and say what they have to do.

## Coverage

CI measures coverage with `cargo-llvm-cov` and uploads it to Codecov. To see it locally, install `cargo-llvm-cov` and run:

```sh
cargo llvm-cov --all-features --ignore-filename-regex src/bin/
```

The helper binaries in `src/bin/` are test code and are left out of the report. Doctests are not part of it. New code should come with tests that cover its branches, in particular the error paths.

## Pull requests

1. Create a branch from `main`.
2. Make the change, with tests and documentation where needed.
3. Open a pull request against `main` and describe what changed and why. If it has more than one commit, list them.
4. All checks must pass before it is merged: the build on Linux (format, clippy and tests), `coverage`, the check of the dependencies, and CodeQL.

Pull requests are merged with **rebase** or **squash**, never with a merge commit, and the branch is deleted after the merge. Force pushes to `main` are not allowed.

## Releasing

Releases are made by the maintainers. A release is a version tag, and the [release workflow](.github/workflows/release.yml) does the rest.

1. Open a pull request that sets `version` in `Cargo.toml` and renames the `## Unreleased` section of [CHANGELOG.md](CHANGELOG.md) to `## <version> - <date>`, with the date of the release. Merge it.
2. Create a signed, annotated tag on the merge commit on `main`, named exactly like the version, for example `git tag -s 0.1.11 -m "0.1.11"`, and push it.
3. The workflow refuses the release unless the tag is SemVer, matches `Cargo.toml` and the changelog, is on `main`, and has a signature that GitHub verifies. Then it runs the checks on Linux and macOS and signs the crate. The publication to crates.io waits for the approval of a reviewer of the `crates-io` environment. After it, the workflow creates a **draft** GitHub release. The draft has the crate, its GPG and Sigstore signatures, the SLSA provenance and the notes from the changelog.
4. Check the draft and publish it.

The workflow needs the repository secrets `GPG_PRIVATE_KEY` and `GPG_PASSPHRASE`. There is no token for crates.io: the crate there names `release.yml` and the `crates-io` environment as its trusted publisher, and the publishing job, which requires a manual approval, gets a token for its run alone.

A version on crates.io cannot be deleted, only yanked, so check the pull request of step 1 carefully. If a job after the publication fails, run the workflow again: publishing is skipped when the version is already on crates.io.

Who decides, and how access is given to a new collaborator, is in [GOVERNANCE.md](GOVERNANCE.md).

## Licensing

By contributing, you agree that your contribution is licensed under the [MIT License](LICENSE).
