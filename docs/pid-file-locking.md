# PID file locking

daemonizr uses [`flock(2)`](https://man7.org/linux/man-pages/man2/flock.2.html) to protect the PID file. The locks of `flock(2)` are **advisory**: they work only if every process that touches the PID file uses `flock` as well.

## How it works

1. Before `fork(2)`, `spawn()` opens the PID file and takes an **exclusive, non-blocking** lock. If another process holds the lock, `spawn()` returns `DaemonizrError::AlreadyRunning` at once.
2. After a successful `fork(2)`, the child (the daemon) inherits the open file description, and with it the lock. The parent exits immediately. The lock is **not** released, because the child still holds a reference to the same open file description.
3. The daemon writes its own PID to the file (truncate, write, fsync) and keeps the file descriptor open for its whole lifetime.
4. When the daemon exits, normally or by a crash, the kernel closes all its file descriptors and releases the lock. The PID file is stale then, and `search()` returns `DaemonizrError::NoDaemonFound`.

## `search()`

`search()` treats the lock, not the contents of the PID file, as the signal that a daemon is running:

- It tries to take an exclusive, non-blocking lock on the PID file.
- **Lock acquired:** nobody holds the lock, so the file is stale, and the result is `NoDaemonFound`.
- **`EWOULDBLOCK`:** another process holds the lock, so a daemon is running. The PID is read from the file and returned.

So a PID file that a crashed daemon left behind, or that survived a reboot, is reported as stale and is never mistaken for a running daemon.

## Limits

Because `flock(2)` is advisory, a process that does not use `flock` can still read or write the PID file without an error. The guarantee that only one daemon runs holds among processes that honour the lock, that is, processes that use this crate.

`flock(2)` locks belong to the open file description. On network file systems, the behaviour depends on the file system and its configuration. Keep the PID file on a local file system.

## Recommended practice

- Do not change or replace the PID file from outside the daemon, for example from a script, while the daemon runs. That breaks the advisory contract.
- To stop a daemon, send it a signal, for example `kill $(cat daemon.pid)`. Do not delete the PID file first.
- A PID file left after a hard reboot or crash needs no clean-up. Nobody holds its lock, and `search()` reports it as stale.
