# Changelog

All notable changes to daemonizr are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions marked **yanked** were withdrawn from crates.io. They stay listed because they were released. Use the latest version.

## 0.1.12 - 2026-12-20

### Security

- `spawn()` no longer follows a symbolic link in the last component of the path of the PID file, or of a file that `stdout()` or `stderr()` redirect to. In a directory that other users can write to, such as `/tmp`, an attacker could plant a link with that name, and the daemon would lock, truncate and write into the target of the link. The files are opened with `O_NOFOLLOW` now. A path that is a symbolic link is refused with `FailedCreatePidfile` for the PID file and with `FailedToReopen` for a redirect file. This is a change for programs that use a symbolic link as the PID file or as the output file on purpose: they must give the path of the real file. Symbolic links in the directories of a path still work. Fixes #58.
- `spawn()` now drops the supplementary groups when it runs as root and the daemon becomes another user or group with `as_user()` or `as_group()`. Before, the daemon kept the groups of root and with them the access to the files of these groups. `setgroups()` is called with the one group of the daemon, before `setgid()` and `setuid()`. A daemon that stays root keeps its groups, and nothing changes for a process that is not root. On Apple targets the groups are not changed, because `nix` has no `setgroups()` there. Fixes #57.

## 0.1.11 - 2026-12-20

### Fixed

- `cargo install daemonizr` no longer installs the helper binaries `pid_lock_helper` and `spawn_helper`, which exist only for the tests. They are built only with the new feature `test-helpers`, which the tests enable themselves.
- `umask()` now applies to the PID file. It was created under the umask of the calling process, while the files that `stdout()` and `stderr()` redirect to followed `umask()`. A new PID file has the mode `0666` minus the umask of the daemon, so with the default `0o027` it is `0640` and no longer `0644`. A program whose PID file has to be readable by users outside the group must set `.umask(0o022)`. A PID file that already exists keeps its mode. The umask of the calling process is the same after `spawn()` returns an error as before. Fixes #47.

### Added

- More tests: `spawn()` is run for real through a helper binary, and the lookups of users and groups are covered. Line coverage rose from about 65% to about 92%.
- Fuzz targets for the PID file and for the options (cargo-fuzz). ClusterFuzzLite runs them for five minutes on every push to `main`.
- Documentation: usage, configuration, PID file locking, development, design with a sequence diagram of `spawn()`, a security assessment of nine threats, and how to verify a release. A `CONTRIBUTING.md`, a `SECURITY.md` with the disclosure policy and the policy for findings in dependencies, and a `GOVERNANCE.md`.
- A release workflow. A tag starts it, the publishing needs the approval of the maintainer, and the GitHub release carries the crate with a GPG signature, a Sigstore signature and SLSA provenance. See [docs/verifying-releases.md](docs/verifying-releases.md).
- Checks in CI: CodeQL, the OpenSSF Scorecard, `cargo-deny` for the dependencies and Codecov for the coverage. Clippy now also checks the tests, the examples and the helper binaries.

### Changed

- The published crate no longer contains the files that serve only the repository (`.github/`, `.clusterfuzzlite/` and `deny.toml`).

## 0.1.10 - 2026-11-18

### Changed

- Updated the `nix` dependency to 0.32.0.

### Added

- More tests: the error handling, and the search for a running daemon.

## 0.1.9 - 2026-06-12

### Changed

- Updated the `nix` dependency to 0.31.3.

## 0.1.8 - 2026-04-02

### Fixed

- The PID file lock follows the semantics of the advisory `flock(2)` lock. `spawn()` takes the lock before it forks, and the daemon keeps it for its whole lifetime. `search()` decides by the lock, and not by the contents of the file, so a stale PID file that a crash left behind is no longer taken for a running daemon.

### Changed

- Ported to `nix` 0.31.2. The only `unsafe` code left is the call to `fork`, which cannot be avoided.

### Added

- Integration tests for the lock, with a helper binary that holds a lock on a PID file, and the section "Advisory PID file locking" in the README.

## 0.1.7 - 2026-02-06

### Fixed

- The PID file contained the PID of the parent process and not of the daemon. This broke service managers such as systemd with `Type=forking` and `PIDFile=`, which read the file when the parent exits (issue #8, fixed by Gavin Massey).

### Changed

- The crate uses the 2024 edition of Rust, so it needs Rust 1.85 or newer.

## 0.1.6 - 2025-06-08

### Fixed

- Setting the group failed with `EPERM` when the daemon switched to another user and group. The group is now set before the user, because a process that has dropped its privileges cannot change its group any more (fixed by Michael Nedokushev).

## 0.1.5 - 2023-02-23 (yanked)

### Changed

- Updated the `nix` dependency to 0.26.2.

## 0.1.4 - 2022-04-20 (yanked)

### Changed

- Updated the `nix` dependency to 0.23.1.
- The build workflow also runs on macOS.

## 0.1.3 - 2021-05-21 (yanked)

### Fixed

- A loop that never ended when `?` was used in `main` (fixed by CossonLeo).
- The umask is converted with `mode_t` and not with `u32`.

### Added

- A GitHub workflow that builds the crate.

## 0.1.2 - 2021-05-09 (yanked)

Version 0.1.1 was published on the same day and is also yanked. The Git history has a tag for 0.1.2 and later only.

### Fixed

- The categories and the license of the crate are shown correctly on crates.io.

## 0.1.0 - 2021-05-09 (yanked)

The first release: a small crate to write daemons, with a locked PID file, a search for a running daemon, switching of user and group, and the redirection of the standard streams.
