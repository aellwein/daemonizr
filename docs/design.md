# Design

This page describes the parts of daemonizr, who takes part, and what each of them does. For the single-instance guarantee in detail, see [PID file locking](pid-file-locking.md). For what could go wrong, see the [security assessment](security-assessment.md).

## Overview

daemonizr is a library of one source file, `src/lib.rs`. It has one type, `Daemonizr`, which is a builder, and two actions on it: `spawn()` turns the calling process into a daemon, and `search()` finds a daemon that is already running. It has no network access, no configuration file, no background thread and no global state of its own. It makes system calls through the crate [nix](https://crates.io/crates/nix), and its only `unsafe` code is the call to `fork()`.

## Actors

| Actor              | What it is                                    | What it does with daemonizr                    |
| ------------------ | --------------------------------------------- | ---------------------------------------------- |
| Application        | The program that uses the crate, started by a | Configures a `Daemonizr` and calls `spawn()`   |
|                    | user,                                         | or                                             |
|                    | a service manager or a script.                | `search()`. Decides the user, group, umask,    |
|                    |                                               | paths.                                         |
| Parent process     | The application before the fork.              | Opens and locks the PID file, forks, and exits |
|                    |                                               | with status 0.                                 |
| Daemon process     | The child of the fork, which is the           | Detaches, drops privileges, redirects the      |
|                    | application later.                            | streams, writes its PID, and runs until it     |
|                    |                                               | ends.                                          |
| Second application | Another instance of the program, or a         | Calls `spawn()` and is refused, or calls       |
|                    | monitoring tool.                              | `search()` to read the PID of the running      |
|                    |                                               | daemon.                                        |
| Operating system   | The kernel and its file system.               | Provides the lock, the fork, the session, the  |
|                    |                                               | user change and the files. It enforces the     |
|                    |                                               | permissions.                                   |
| Other local users  | People and processes of the machine that are  | Can access the files and directories that the  |
|                    | not the                                       |                                                |
|                    | application.                                  | permissions allow, see the security            |
|                    |                                               | assessment.                                    |

## `spawn()`

```mermaid
sequenceDiagram
    participant App as Application
    participant P as Parent process
    participant D as Daemon process
    participant OS as Operating system

    App->>P: spawn()
    P->>OS: open the PID file under the umask of the daemon
    P->>OS: flock, exclusive and non-blocking
    alt another process holds the lock
        OS-->>P: EWOULDBLOCK
        P-->>App: Err(AlreadyRunning), no fork
    end
    P->>OS: fork
    OS-->>D: the child inherits the locked file
    P-->>App: exit(0)
    D->>OS: setsid, then setgid and setuid
    D->>OS: umask and chdir
    D->>OS: stdin to /dev/null, stdout and stderr to /dev/null or a file
    D->>OS: truncate and write the PID, then fsync
    Note over D,OS: The lock stays held until the daemon ends
```

The order matters:

1. The PID file is opened and locked **before** the fork. If another daemon holds the lock, the caller gets `AlreadyRunning` and no process is created. The PID file is created under the umask of the daemon, and not under the umask of the caller.
2. The child inherits the file descriptor, which refers to the same open file description, so the lock survives the exit of the parent. The library never releases it. It ends when the daemon ends, also after a crash.
3. The group is set before the user, because a process that has given up root cannot change its group any more.
4. An error after the fork is returned in the daemon process. The parent has already exited with status 0 and cannot report it. See [Usage](usage.md).

## `search()`

`search()` opens the PID file for reading and tries to take the same lock. If it gets the lock, no daemon holds it: the file is stale, and the answer is `NoDaemonFound`. If the lock is held by another process, the daemon is running, and `search()` reads at most 16 bytes, which must be a number, and returns it. The contents of the file are read only after the lock check.

## Components

| Part                      | Responsibility                                                                       |
| ------------------------- | ------------------------------------------------------------------------------------ |
| `Daemonizr` (the builder) | Holds the options and checks the values that it can check at once, for example the   |
|                           | working directory and the umask.                                                     |
| `User`, `Group`           | A user or group by number or by name. A name is looked up when the value is created. |
| `Stdout`, `Stderr`        | `Close`, or `Redirect` to a path. Both are opened by the daemon.                     |
| `DaemonizrError`          | All errors of the crate, with a text for each, and an `Error` implementation.        |

## Files that the crate touches

| File                  | When                                | How                                                |
| --------------------- | ----------------------------------- | -------------------------------------------------- |
| The PID file          | `spawn()` and `search()`            | Created if missing, locked, written by the daemon. |
|                       |                                     | Read by `search()`.                                |
| The redirect files    | In the daemon, if `Redirect` is set | Created if missing, opened for appending.          |
| `/dev/null`           | In the daemon                       | Standard input, and the streams that are closed.   |
| The working directory | In the daemon                       | The daemon changes into it.                        |

daemonizr reads no other file, writes no other file and opens no network connection.
