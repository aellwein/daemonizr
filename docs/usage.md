# Usage

## Add the crate

```sh
cargo add daemonizr
```

daemonizr works on POSIX systems only. It is built and tested on Linux and macOS.

## Start a daemon

Build a `Daemonizr` context and call `spawn()`. The call forks the process:

- In the **parent** process, `spawn()` does not return. The parent exits with status 0.
- In the **daemon** process, `spawn()` returns `Ok(())`. Everything after the call runs in the daemon.
- If the daemon cannot be started, `spawn()` returns an error in the calling process. If another daemon holds the lock on the PID file, the error is `DaemonizrError::AlreadyRunning`.

Do the setup that needs the terminal, such as parsing arguments, before the call, because the daemon has no terminal afterwards. Call `spawn()` before you start any threads, because a fork copies only the calling thread.

The complete program is [examples/daemon.rs](../examples/daemon.rs). Run it with `cargo run --example daemon`.

```rust,no_run
use daemonizr::{Daemonizr, DaemonizrError, Stderr, Stdout};
use std::{env, fs, path::PathBuf, process::exit, thread::sleep, time::Duration};

fn main() {
    // The working directory of a daemon must be an absolute path to an existing directory.
    let work_dir = env::temp_dir().join("daemonizr-example");
    fs::create_dir_all(&work_dir).expect("cannot create the working directory");

    // Relative paths are resolved against the working directory.
    let context = || {
        Daemonizr::new()
            .work_dir(work_dir.clone())
            .expect("invalid working directory")
            .pidfile(PathBuf::from("example.pid"))
    };

    match context()
        .stdout(Stdout::Redirect(PathBuf::from("example.out")))
        .stderr(Stderr::Redirect(PathBuf::from("example.err")))
        .umask(0o027)
        .expect("invalid umask")
        .spawn()
    {
        // Another daemon holds the lock on the PID file. Ask it for its PID.
        Err(DaemonizrError::AlreadyRunning) => match context().search() {
            Ok(pid) => {
                eprintln!("another daemon with pid {pid} is already running");
                exit(1);
            }
            Err(e) => {
                eprintln!("error: {e}");
                exit(1);
            }
        },
        Err(e) => {
            eprintln!("cannot start the daemon: {e}");
            exit(1);
        }
        // The parent process has exited by now. This is the daemon.
        Ok(()) => {}
    }

    for second in 1..=30 {
        println!("daemon is running, second {second}");
        sleep(Duration::from_secs(1));
    }
    println!("daemon exits");
}
```

Running it twice shows both outcomes. The first run starts the daemon and returns at once. A second run, while the daemon is still running, prints its PID and exits with status 1:

```text
$ cargo run --example daemon
$ cargo run --example daemon
another daemon with pid 4242 is already running
```

The daemon writes to `example.out` in the working directory, which is below the system's temporary directory in this example.

## What `spawn()` does

In this order:

1. Opens the PID file, which is created under the umask you set, and takes an exclusive lock on it. If another process holds the lock, it returns `AlreadyRunning`.
2. Forks. The parent exits, the child goes on.
3. Calls `setsid()`, so the daemon has its own session and no controlling terminal.
4. Sets the group and the user, if you asked for them with `as_group()` and `as_user()`.
5. Sets the umask.
6. Changes to the working directory.
7. Points standard input to `/dev/null`, and standard output and error to `/dev/null` or to the files you chose.
8. Writes its own PID to the PID file.

The daemon is a single fork away from its parent. It is a session leader, so it could take a controlling terminal if it opens a terminal device without `O_NOCTTY`. A daemon that opens terminals is unusual, but keep it in mind.

## Find a running daemon

`search()` returns the PID of the daemon that holds the lock on the PID file. It needs the same PID file as `spawn()`: set an absolute path with `pidfile()`, or an absolute `work_dir()` together with a relative `pidfile()`.

```rust,no_run
use daemonizr::{Daemonizr, DaemonizrError};
use std::path::PathBuf;

fn main() {
    let found = Daemonizr::new()
        .work_dir(PathBuf::from("/var/run/mydaemon"))
        .expect("invalid working directory")
        .pidfile(PathBuf::from("mydaemon.pid"))
        .search();

    match found {
        Ok(pid) => println!("running with pid {pid}"),
        Err(DaemonizrError::NoDaemonFound) => println!("not running"),
        Err(e) => eprintln!("error: {e}"),
    }
}
```

A PID file that is left over from a crash does not count. The lock decides, not the file. See [PID file locking](pid-file-locking.md).

## Stop a daemon

Send the daemon a signal:

```sh
kill $(cat /path/to/daemon.pid)
```

Do not delete the PID file before. When the daemon exits, the system releases its lock, and a new daemon can start.

## Run as another user

`as_user()` and `as_group()` take the user and group the daemon switches to, after it has taken the lock and forked. The daemon needs the privileges to do so, usually it is started by root.

```rust,no_run
use daemonizr::{Daemonizr, Group, User};

fn main() {
    Daemonizr::new()
        .as_user(User::by_name("daemon").expect("unknown user"))
        .as_group(Group::by_name("daemon").expect("unknown group"))
        .spawn()
        .expect("cannot start the daemon");
}
```

Use `User::by_uid()` and `Group::by_gid()` to look them up by number. The lookups fail with `InvalidUsername`, `InvalidGroupname`, `InvalidUid` or `InvalidGid` when the system does not know the user or group.
