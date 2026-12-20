# Configuration

A daemon is configured with the builder methods of `Daemonizr`. Start with `Daemonizr::new()` and change what you need, then call `spawn()` to start the daemon, or `search()` to find one.

## Options

| Method            | What it sets                                          | Default                                  |
| ----------------- | ----------------------------------------------------- | ---------------------------------------- |
| `work_dir(path)`  | The working directory of the daemon. Must be absolute | The current directory.                   |
|                   | and exist.                                            |                                          |
| `pidfile(path)`   | The PID file. A relative path is relative to the      | `daemonizr.pid` in the current directory |
|                   | working directory.                                    |                                          |
| `as_user(user)`   | The user the daemon switches to.                      | The current user.                        |
| `as_group(group)` | The group the daemon switches to.                     | The current user's group.                |
| `umask(mask)`     | The umask of the daemon, for example `0o027`. Must be | `0o027`                                  |
|                   | a valid mode. It also applies to the PID file.        |                                          |
| `stdout(stdout)`  | `Stdout::Close` or `Stdout::Redirect(path)`.          | `Stdout::Close`                          |
| `stderr(stderr)`  | `Stderr::Close` or `Stderr::Redirect(path)`.          | `Stderr::Close`                          |

Standard input of the daemon always points to `/dev/null`. `Close` points the stream to `/dev/null` as well. `Redirect` opens the file when the daemon starts, and a relative path is relative to the working directory.

The PID file and the files that `stdout()` and `stderr()` redirect to are created under the umask of the daemon, and not under the umask of the process that calls `spawn()`. With the default `0o027`, a new PID file has the mode `0640`, so users outside the group cannot read it. Use `umask(0o022)` if every user has to be able to read the PID file, for example a monitoring tool. A PID file that already exists keeps its mode.

A relative path in `pidfile()`, `stdout()` and `stderr()` is joined with the working directory at the moment of the call. Call `work_dir()` first, or the path is resolved against the directory that was the working directory before.

`work_dir()` and `umask()` check their argument and return a `Result`. The other methods return the context, and a problem with their value shows up when `spawn()` runs.

`Daemonizr::new()` panics if it cannot find the current directory or the current user.

## Users and groups

`User` and `Group` hold a numeric id. Look them up with:

| Function               | Looks up          | Error              |
| ---------------------- | ----------------- | ------------------ |
| `User::by_name(name)`  | A user by name    | `InvalidUsername`  |
| `User::by_uid(uid)`    | A user by number  | `InvalidUid`       |
| `Group::by_name(name)` | A group by name   | `InvalidGroupname` |
| `Group::by_gid(gid)`   | A group by number | `InvalidGid`       |

## Errors

All functions report problems as a `DaemonizrError`. It implements `Display` and `std::error::Error`.

| Error                                         | Reported when                                             |
| --------------------------------------------- | --------------------------------------------------------- |
| `WorkDirNotAbsolute`, `WorkDirNotExists`,     | The working directory is not an absolute path, or is      |
| `WorkDirNotDir`                               | missing, or is not a directory.                           |
| `InvalidUid`, `InvalidGid`                    | The system does not know the user or group number.        |
| `InvalidUsername`, `InvalidGroupname`         | The system does not know the user or group name.          |
| `InvalidUmask`                                | The umask is not a valid mode.                            |
| `NoUserOrGroup`                               | The current user or group could not be determined.        |
|                                               | `new()` panics in that case, so you do not see this       |
|                                               | error.                                                    |
| `FailedCreatePidfile`                         | `spawn()` cannot create or open the PID file.             |
| `FailedToOpenPidfile`                         | `search()` cannot open the PID file.                      |
| `ErrorLockingPidfile`                         | Locking the PID file failed for a reason other than       |
|                                               | another daemon. Reported by `spawn()` and `search()`.     |
| `AlreadyRunning`                              | Another daemon holds the lock on the PID file.            |
| `FailedToWritePidfile`, `FailedToReadPidfile` | The PID cannot be written, or read by `search()`.         |
| `NoDaemonFound`                               | `search()` found no daemon: nobody holds the lock on the  |
|                                               | PID file.                                                 |
| `ForkFailed`                                  | `fork()` failed.                                          |
| `FailedToSetsid`                              | `setsid()` failed.                                        |
| `FailedToSetGroup`, `FailedToSetUser`         | The daemon is not allowed to switch to the group or user. |
| `FailedSetWorkDir`                            | The daemon cannot change to the working directory.        |
| `FailedToReopen`                              | Standard input, output or error cannot be redirected, for |
|                                               | example because the file cannot be opened.                |

`spawn()` reports `AlreadyRunning`, `ErrorLockingPidfile`, `FailedCreatePidfile` and `ForkFailed` to the calling process, before the parent exits. All errors after the fork, from `FailedToSetsid` to `FailedToWritePidfile`, are returned in the daemon process, because the parent has already exited with status 0. The program that started the daemon sees a success in that case. Handle the error of `spawn()` in the daemon, and log it to a file, because the standard streams may not be redirected yet.
