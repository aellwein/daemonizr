# Security assessment

This is the maintainer's assessment of the security of daemonizr 0.1.x. It names what is worth protecting, who could attack it and how, and what the crate does about it. It was written on 2026-12-20 and is reviewed when the design changes and before a release that changes how files, privileges or locks are handled. The parts of the crate are in the [design](design.md).

## What is protected

| Asset                    | Why it matters                                                                         |
| ------------------------ | -------------------------------------------------------------------------------------- |
| The single-instance rule | Two daemons that share data or a port can corrupt it. The PID file lock refuses the    |
|                          | second one.                                                                            |
| The right PID            | A tool that stops or monitors a daemon by its PID file must not hit another process.   |
| The privileges           | A daemon that is meant to run as an unprivileged user must not keep the rights of the  |
|                          | user that started it, for example root.                                                |
| The files                | The PID file and the output files must not be readable or writable by more people than |
|                          | the umask of the application allows, and must not make the crate write somewhere else. |
| The users of the crate   | They trust the crate that they download, so the build and the release must be sound.   |

## Trust boundaries

The application that calls daemonizr is trusted. It decides every option, and a bad option is the application's bug. daemonizr does not trust:

- the **file system** where other local users can create, replace or link files,
- the **contents of the PID file**, which any process that ignores the lock can change,
- **other processes** on the machine, which can hold or ignore the lock,
- the **supply chain**: the dependencies and the build and release pipeline.

There is no network, no input from a remote party, and no parsing apart from the number in the PID file.

## Attack surface

| Surface               | Detail                                                                                    |
| --------------------- | ----------------------------------------------------------------------------------------- |
| The public API        | The builder methods take paths, numbers, names, a umask and an enum. They check what they |
|                       | can, and `spawn()` reports the rest. They are fuzzed (the `options` target).              |
| The PID file          | Opened, locked and written by `spawn()`. Opened, locked and read by `search()`.           |
| The redirect files    | Opened by the daemon, with the paths of the application.                                  |
| The contents of a PID | `search()` reads at most 16 bytes, checks UTF-8 and parses a number. It is fuzzed (the    |
| file                  | `search_pidfile` target).                                                                 |
| Process state         | The working directory, the umask, the session, the user and the open file descriptors.    |
| The pipeline          | A version tag starts the release, which signs and publishes the crate.                    |

## Threats

For each threat: what could happen, what the crate or the project does, and what is left over. Item 5 is a gap that the crate does not close today. Its workaround is for the application.

### 1. A second instance runs next to the first

`spawn()` takes an exclusive, non-blocking `flock` on the PID file before it forks, and the daemon holds it until it ends, also after a crash. A second `spawn()` gets `AlreadyRunning` and creates no process.

Left over: the lock is advisory. A process that ignores it can still write to the file, see [PID file locking](pid-file-locking.md). A local user who can open the file for reading can take the lock and so make every start fail with `AlreadyRunning`. Put the PID file in a directory that only the daemon's user can use.

### 2. A stale or forged PID is taken for a running daemon

`search()` decides by the lock, and not by the contents. A stale file that a crash left behind has no lock, so the answer is `NoDaemonFound`. The contents are read only when another process holds the lock, at most 16 bytes, which must be UTF-8 and a number. Everything else is an error. This code is fuzzed.

Left over: the process that holds the lock decides what the file says. `search()` takes the lock for a moment when the file is stale. A daemon that starts at the same instant can see `AlreadyRunning`, and the caller can start it again.

### 3. A planted link in the directory of the PID file

In a directory where other users can create files, for example `/tmp`, a local attacker can plant a symbolic link with the name of the PID file, or of a file that `stdout()` or `stderr()` redirect to. If the link were followed, the daemon would lock, truncate and write into the target of the link. For the PID file that happens with the rights that the daemon has before it drops its privileges.

What is done: `spawn()` opens the PID file and the redirect files with `O_NOFOLLOW`. A path whose last component is a symbolic link is refused: the open fails with `FailedCreatePidfile` for the PID file, and with `FailedToReopen` for a redirect file. The tests plant a link and check that its target stays untouched.

Left over: only the last component of a path is checked. A symbolic link in a directory of the path is still followed, as the directory `/var/run` is a link on some systems. Another user can still create a regular file with the name of the PID file in a shared directory, and so make `spawn()` fail or hold the lock, see threat 1. Keep the files in a directory that no other user can write to, for example `/run/<name>`.

### 4. Supplementary groups are kept

A daemon that is started as root and switched to another user or group could keep the supplementary groups of root, and with them the access to files of these groups, although it runs as an unprivileged user.

What is done: when the process is root and the daemon is not root with the same group, `spawn()` calls `setgroups()` with the one group of the daemon, after `setsid()` and before `setgid()` and `setuid()`. The order matters, because only root may change the groups. A daemon that stays root keeps its groups, and a process that is not root does not call `setgroups()`.

Left over: on Apple targets the groups are not changed, because `nix` has no `setgroups()` there and the crate does not use `unsafe` code for anything but `fork()`. The test of the effect runs only as root, so it is not part of the normal test run.

### 5. Descriptors of the caller stay open

`spawn()` replaces standard input, output and error. It does not close the other file descriptors of the caller. They stay open in the daemon, together with the descriptor of the lock, which is kept on purpose.

What is done: nothing in the crate. The application should open its own files with `O_CLOEXEC`, or close them before `spawn()`.

### 6. Files that are too open

The PID file and the redirect files are created with the mode `0666` minus the umask of the daemon. The default umask is `0o027`, so a new file has the mode `0640`. A file that exists keeps its mode. The tests check this with real daemons.

Left over: the crate does not check the owner or the mode of an existing file.

### 7. Fork in a program with threads

`fork()` copies only the calling thread. In a program that has other threads, locks that they hold stay locked in the child. This is why the call is `unsafe`, and it is the only `unsafe` code of the crate.

What is done: the documentation tells the caller to call `spawn()` early. Call it before any thread or async runtime is started.

### 8. Panics

`Daemonizr::new()` panics if it cannot read the working directory or the user of the process. The other `expect` calls are on constants that cannot fail.

### 9. The supply chain

The crate has one dependency, `nix`, which brings `libc`, `bitflags` and `cfg-if`. Dependabot proposes updates every day and applies security fixes, CodeQL scans the code and the workflows, and the fuzz targets run on every change of the code that reaches `main`. All GitHub Actions are pinned by commit. A release needs a signed tag on `main`, the checks on Linux and macOS, and the approval of the maintainer in the `crates-io` environment. The crate is signed, and has provenance, see [Verifying a release](verifying-releases.md).

Left over: the maintainer is one person. The secrets and the signing key are kept as [SECURITY.md](../SECURITY.md#handling-of-secrets) says.

## Summary

| Risk                           | Level | Handled by                         |
| ------------------------------ | ----- | ---------------------------------- |
| Second instance                | low   | the crate (advisory lock)          |
| Wrong PID                      | low   | the crate (lock before contents)   |
| Link in a shared directory (3) | low   | the crate (`O_NOFOLLOW`)           |
| Supplementary groups kept (4)  | low   | the crate (`setgroups`)            |
| Inherited descriptors (5)      | low   | the application                    |
| Files that are too open (6)    | low   | the crate (umask), the application |
| Fork with threads (7)          | low   | the application                    |
| Supply chain (9)               | low   | the project                        |

Reports of problems that are not in this page are welcome, see [SECURITY.md](../SECURITY.md).
