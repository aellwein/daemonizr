#![allow(clippy::needless_doctest_main)]
//! Small crate which helps with writing daemon applications in Rust.
//!
//! I am aware about [daemonize](https://crates.io/crates/daemonize) and
//! [daemonize-me](https://crates.io/crates/daemonize-me) crates, but needed some
//! extended functionality like locking PID file and searching for running daemon.
//!
//! Complete example, see also `examples/daemon.rs`:
//!
//! ```rust,no_run
//! use daemonizr::{Daemonizr, DaemonizrError, Stderr, Stdout};
//! use std::{env, fs, path::PathBuf, process::exit, thread::sleep, time::Duration};
//!
//! fn main() {
//!     // The working directory of a daemon must be an absolute path to an existing directory.
//!     let work_dir = env::temp_dir().join("daemonizr-example");
//!     fs::create_dir_all(&work_dir).expect("cannot create the working directory");
//!
//!     // Relative paths are resolved against the working directory.
//!     let context = || {
//!         Daemonizr::new()
//!             .work_dir(work_dir.clone())
//!             .expect("invalid working directory")
//!             .pidfile(PathBuf::from("example.pid"))
//!     };
//!
//!     match context()
//!         .stdout(Stdout::Redirect(PathBuf::from("example.out")))
//!         .stderr(Stderr::Redirect(PathBuf::from("example.err")))
//!         .umask(0o027)
//!         .expect("invalid umask")
//!         .spawn()
//!     {
//!         // Another daemon holds the lock on the PID file. Ask it for its PID.
//!         Err(DaemonizrError::AlreadyRunning) => match context().search() {
//!             Ok(pid) => {
//!                 eprintln!("another daemon with pid {pid} is already running");
//!                 exit(1);
//!             }
//!             Err(e) => {
//!                 eprintln!("error: {e}");
//!                 exit(1);
//!             }
//!         },
//!         Err(e) => {
//!             eprintln!("cannot start the daemon: {e}");
//!             exit(1);
//!         }
//!         // The parent process has exited by now. This is the daemon.
//!         Ok(()) => {}
//!     }
//!
//!     for second in 1..=30 {
//!         println!("daemon is running, second {second}");
//!         sleep(Duration::from_secs(1));
//!     }
//!     println!("daemon exits");
//! }
//! ```
//! Hint:
//! > ⚠️ This crate will only work on POSIX compatible systems,
//! > where the "nix" and "libc" crates are available.
//!
use nix::{
    fcntl::{Flock, FlockArg, OFlag, open},
    libc::mode_t,
    sys::stat::{Mode, umask},
    unistd::{
        Gid, Uid, dup2_stderr, dup2_stdin, dup2_stdout, fork, fsync, ftruncate, getegid, geteuid,
        getpid, read, setgid, setsid, setuid, write,
    },
};
use std::os::fd::{AsFd, OwnedFd};
use std::{
    env::{current_dir, set_current_dir},
    error::Error,
    path::PathBuf,
};

/// Daemonizr holds context needed for spawning the daemon process.
///
/// It includes:
/// * working directory of the daemon;
/// * UID and GID to be set to after going daemon;
/// * umask which daemon uses after dropping the privileges, and which the PID file is created with;
/// * the PID file to use;
/// * setup for stdout/stderr files
///
#[derive(Debug)]
pub struct Daemonizr {
    work_dir: PathBuf,
    user: User,
    group: Group,
    umask: Mode,
    pidfile: PathBuf,
    stdout: Stdout,
    stderr: Stderr,
    fd_lock: Option<Flock<OwnedFd>>,
}

/// Super
impl Daemonizr {
    /// Creates a new default Daemonizr context with following attributes:
    ///
    /// * current directory is used as working directory;
    /// * current user and his default group used for daemon;
    /// * the [umask()](https://man7.org/linux/man-pages/man2/umask.2.html) is set to 0o027;
    /// * PID file "daemonizr.pid" in current directory is used as PID file;
    /// * the stdout and stderr are both closed.
    ///
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let work_dir = current_dir().expect("unable to get current working directory");
        let (user, group) = whoami().expect("unable to determine current user");
        let pidfile = work_dir.clone().join("daemonizr.pid");
        let umask = Mode::from_bits(0o027).expect("invalid bit mask: 0o027");
        Daemonizr {
            work_dir,
            user,
            group,
            umask,
            pidfile,
            stdout: Stdout::Close,
            stderr: Stderr::Close,
            fd_lock: None,
        }
    }

    /// Path to working directory for the daemon, this path must be a directory,
    /// must exist AND be an absolute path.
    pub fn work_dir(mut self, work_dir: PathBuf) -> Result<Self, DaemonizrError> {
        if !work_dir.is_absolute() {
            return Err(DaemonizrError::WorkDirNotAbsolute(work_dir));
        }
        if !work_dir.exists() {
            return Err(DaemonizrError::WorkDirNotExists(work_dir));
        }
        if !work_dir.is_dir() {
            return Err(DaemonizrError::WorkDirNotDir(work_dir));
        }
        self.work_dir = work_dir;

        Ok(self)
    }

    /// User to be set after going daemon.
    ///
    /// A process that is root and becomes another user or group, with this method or with
    /// [`Self::as_group()`], also loses its supplementary groups: the daemon has only the group
    /// that is set. This is not done on Apple targets, because `nix` has no `setgroups()` there.
    pub fn as_user(mut self, user: User) -> Self {
        self.user = user;
        self
    }

    /// Group to be set after going daemon. See [`Self::as_user()`] for the supplementary groups.
    pub fn as_group(mut self, group: Group) -> Self {
        self.group = group;
        self
    }

    /// Umask to use for daemon. It applies to the files that the daemon creates, and to the
    /// PID file and the files that `stdout()` and `stderr()` redirect to. The PID file is
    /// created under this umask, and not under the umask of the calling process. A PID file that
    /// already exists keeps its mode.
    pub fn umask(mut self, umask: u16) -> Result<Self, DaemonizrError> {
        match Mode::from_bits(umask as mode_t) {
            Some(x) => {
                self.umask = x;
                Ok(self)
            }
            None => Err(DaemonizrError::InvalidUmask(umask)),
        }
    }

    /// Path for the pidfile. If path is a relative path, it is assumed
    /// to be relative to the working directory.
    ///
    /// The relative path is joined with the working directory when this method is called, so call
    /// [`Self::work_dir()`] before it.
    ///
    /// The last component of the path must not be a symbolic link: [`Self::spawn()`] opens the
    /// file with `O_NOFOLLOW` and fails with [`DaemonizrError::FailedCreatePidfile`] otherwise.
    /// Symbolic links in the directories of the path are followed.
    pub fn pidfile(mut self, pidfile: PathBuf) -> Self {
        self.pidfile = if pidfile.is_relative() {
            self.work_dir.clone().join(pidfile)
        } else {
            pidfile
        };
        self
    }

    /// Set behaviour for standard output: close or redirect to the given path.
    ///
    /// A relative path is joined with the working directory when this method is called, so call
    /// [`Self::work_dir()`] before it.
    ///
    /// The last component of the path must not be a symbolic link: the file is opened with
    /// `O_NOFOLLOW`, and [`Self::spawn()`] fails in the daemon with
    /// [`DaemonizrError::FailedToReopen`] otherwise.
    pub fn stdout(mut self, s: Stdout) -> Self {
        self.stdout = match s {
            Stdout::Close => s,
            Stdout::Redirect(x) => {
                if x.is_absolute() {
                    Stdout::Redirect(x)
                } else {
                    Stdout::Redirect(self.work_dir.clone().join(x))
                }
            }
        };
        self
    }

    /// Set behaviour for standard error: close or redirect to the given path.
    ///
    /// A relative path is joined with the working directory when this method is called, so call
    /// [`Self::work_dir()`] before it.
    ///
    /// The last component of the path must not be a symbolic link: the file is opened with
    /// `O_NOFOLLOW`, and [`Self::spawn()`] fails in the daemon with
    /// [`DaemonizrError::FailedToReopen`] otherwise.
    pub fn stderr(mut self, s: Stderr) -> Self {
        self.stderr = match s {
            Stderr::Close => s,
            Stderr::Redirect(x) => {
                if x.is_absolute() {
                    Stderr::Redirect(x)
                } else {
                    Stderr::Redirect(self.work_dir.clone().join(x))
                }
            }
        };
        self
    }

    /// Truncates the already-open, already-locked PID file and writes the current
    /// process's PID to it.  The file descriptor in `self.fd_lock` must have been
    /// opened and had an exclusive advisory `flock` acquired on it *before* this
    /// method is called (i.e. before the `fork`, so the lock is inherited by the
    /// child and survives the parent's exit).
    fn write_pid_file(&mut self) -> Result<(), DaemonizrError> {
        let fd = self.fd_lock.as_ref().expect("fd_lock not initialized");

        // Clear previous content so no stale bytes remain after a shorter PID.
        if let Err(e) = ftruncate(fd.as_fd(), 0) {
            return Err(DaemonizrError::FailedToWritePidfile(e.to_string()));
        }

        // Write the daemon's own PID.
        let pid = getpid();
        let pid_content = format!("{}\n", pid.as_raw());
        if let Err(e) = write(fd.as_fd(), pid_content.as_bytes()) {
            return Err(DaemonizrError::FailedToWritePidfile(e.to_string()));
        }

        // Flush to storage so that the PID is visible to readers immediately.
        if let Err(e) = fsync(fd.as_fd()) {
            return Err(DaemonizrError::FailedToWritePidfile(e.to_string()));
        }

        Ok(())
    }

    /// Perform the actual creation of a daemon process.
    /// In case of success, this function never returns - the parent process will exit with
    /// exit code 0 (success), the child (daemon) process will
    pub fn spawn(mut self) -> Result<(), DaemonizrError> {
        // Open the PID file and acquire an exclusive advisory lock BEFORE forking.
        //
        // Advisory flock(2) semantics: the lock is associated with an open file
        // description, not a process.  After fork(2) the child inherits the file
        // descriptor which refers to the same open file description as the parent's
        // copy.  When the parent exits and closes its copy the lock is NOT released
        // because the child still holds a reference to the same file description.
        // The lock is released automatically by the kernel only when every file
        // descriptor that refers to the file description has been closed – i.e. when
        // the daemon process terminates (normally or via a crash).
        //
        // The file is opened with O_NOFOLLOW, so a symbolic link that another user has planted
        // with the name of the PID file is not followed and the open fails (ELOOP).
        //
        // The PID file is created under the umask of the daemon, like the files that stdout
        // and stderr are redirected to. The umask of the caller is put back at once, so it is
        // the same after an error as it was before the call.
        let caller_umask = umask(self.umask);
        let opened = open(
            &self.pidfile,
            OFlag::O_CREAT | OFlag::O_RDWR | OFlag::O_NOFOLLOW,
            Mode::from_bits(0o666).expect("invalid mode 0o666"),
        );
        umask(caller_umask);
        let fd: OwnedFd = match opened {
            Err(e) => return Err(DaemonizrError::FailedCreatePidfile(e.to_string())),
            Ok(fd) => fd,
        };

        // Attempt a non-blocking exclusive lock.  EWOULDBLOCK means another
        // cooperating process already holds the lock → another instance is running.
        // Any other error is an unexpected locking failure.
        // On error, `fd` is returned in the Err tuple and dropped (closed) here.
        self.fd_lock = match Flock::lock(fd, FlockArg::LockExclusiveNonblock) {
            Ok(flock) => Some(flock),
            Err((_, nix::errno::Errno::EWOULDBLOCK)) => {
                return Err(DaemonizrError::AlreadyRunning);
            }
            Err((_, e)) => {
                return Err(DaemonizrError::ErrorLockingPidfile(e.to_string()));
            }
        };

        // fork daemon
        match unsafe { fork() } {
            Ok(nix::unistd::ForkResult::Parent { .. }) => {
                // Parent exits.  The child inherited fd_lock (same open file
                // description), so the advisory lock remains held by the child
                // for the entire daemon lifetime.
                std::process::exit(0)
            }
            Ok(nix::unistd::ForkResult::Child) => {
                // Child is the daemon; fd_lock is inherited and the lock is held.
            }
            Err(e) => return Err(DaemonizrError::ForkFailed(e.to_string())),
        }

        // setsuid() - obtain new process group
        if let Err(e) = setsid() {
            return Err(DaemonizrError::FailedToSetsid(e.to_string()));
        }

        // setgroups(): a process that is root and becomes another user or group keeps the
        // supplementary groups of root, and with them the access to files of these groups.
        // Only root may change them, and they must be changed while it is still root, so before
        // setgid() and setuid().
        let (Group::Id(target_gid), User::Id(target_uid)) = (&self.group, &self.user);
        drop_supplementary_groups(geteuid(), getegid(), *target_uid, *target_gid)?;

        // setgid()
        match self.group {
            Group::Id(g) => {
                if let Err(e) = setgid(Gid::from_raw(g)) {
                    return Err(DaemonizrError::FailedToSetGroup(g, e.to_string()));
                }
            }
        }

        // setuid()
        match self.user {
            User::Id(u) => {
                if let Err(e) = setuid(Uid::from_raw(u)) {
                    return Err(DaemonizrError::FailedToSetUser(u, e.to_string()));
                }
            }
        }

        // set umask
        umask(self.umask);

        // set working directory
        if let Err(e) = set_current_dir(&self.work_dir) {
            return Err(DaemonizrError::FailedSetWorkDir(
                self.work_dir.clone().display().to_string(),
                e.to_string(),
            ));
        }

        // Open /dev/null once; use dup2_stdin/dup2_stdout/dup2_stderr to redirect
        // each standard fd to it (or to the caller-specified redirect path).
        // Using dup2 avoids any need for unsafe: the dup2 syscall atomically
        // closes the target fd and re-points it, so no manual close() is needed.
        let devnull = open(
            &PathBuf::from("/dev/null"),
            OFlag::O_RDWR,
            Mode::from_bits(0o666).expect("invalid mode 0o666"),
        )
        .map_err(|e| DaemonizrError::FailedToReopen("stdin".to_owned(), e.to_string()))?;

        // Redirect stdin → /dev/null.
        dup2_stdin(&devnull)
            .map_err(|e| DaemonizrError::FailedToReopen("stdin".to_owned(), e.to_string()))?;

        // Redirect stdout → /dev/null or caller-provided file.
        match self.stdout {
            Stdout::Close => dup2_stdout(&devnull)
                .map_err(|e| DaemonizrError::FailedToReopen("stdout".to_owned(), e.to_string()))?,
            Stdout::Redirect(ref f) => {
                let out_fd = open(
                    f,
                    OFlag::O_CREAT | OFlag::O_RDWR | OFlag::O_APPEND | OFlag::O_NOFOLLOW,
                    Mode::from_bits(0o666).expect("invalid mode 0o666"),
                )
                .map_err(|e| DaemonizrError::FailedToReopen("stdout".to_owned(), e.to_string()))?;
                dup2_stdout(&out_fd).map_err(|e| {
                    DaemonizrError::FailedToReopen("stdout".to_owned(), e.to_string())
                })?;
                // out_fd is dropped here; fd 1 still points to the redirect file.
            }
        }

        // Redirect stderr → /dev/null or caller-provided file.
        match self.stderr {
            Stderr::Close => dup2_stderr(&devnull)
                .map_err(|e| DaemonizrError::FailedToReopen("stderr".to_owned(), e.to_string()))?,
            Stderr::Redirect(ref f) => {
                let err_fd = open(
                    f,
                    OFlag::O_CREAT | OFlag::O_RDWR | OFlag::O_APPEND | OFlag::O_NOFOLLOW,
                    Mode::from_bits(0o666).expect("invalid mode 0o666"),
                )
                .map_err(|e| DaemonizrError::FailedToReopen("stderr".to_owned(), e.to_string()))?;
                dup2_stderr(&err_fd).map_err(|e| {
                    DaemonizrError::FailedToReopen("stderr".to_owned(), e.to_string())
                })?;
                // err_fd is dropped here; fd 2 still points to the redirect file.
            }
        }
        // devnull is dropped here; fds 0/1/2 still point to their targets.

        // Write the daemon's own PID to the PID file.  The file descriptor is
        // already open and the exclusive advisory lock is held; just truncate,
        // write the PID, and fsync so that the PID is durable on disk.
        self.write_pid_file()?;

        // Leak fd_lock so that the Flock is never dropped in the child process.
        // Dropping it would call LOCK_UN and release the advisory lock.  Instead
        // we intentionally keep the underlying fd open for the daemon's lifetime;
        // the kernel will release the lock automatically when the process exits.
        std::mem::forget(self.fd_lock.take());

        Ok(())
    }

    /// Search for PID of an already spawned daemon. If one is present,
    /// its PID is returned, otherwise an error is returned.
    ///
    /// The advisory `flock(2)` lock on the PID file is the authoritative signal
    /// that a daemon is running – not the file contents.  PID contents are only
    /// read after the lock check confirms that the file is currently locked by
    /// another cooperating process.
    ///
    /// Hint: for search, you'll need to set at least absolute path with [`Self::pidfile()`],
    /// or, set absolute path using [`Self::work_dir()`] in conjuction with setting a relative
    /// path using [`Self::pidfile()`].
    pub fn search(self) -> Result<u32, DaemonizrError> {
        if !self.pidfile.exists() {
            return Err(DaemonizrError::NoDaemonFound);
        }

        let fd: OwnedFd = match open(
            &self.pidfile,
            OFlag::O_RDONLY,
            Mode::from_bits(0o666).expect("invalid mode 0o666"),
        ) {
            Err(e) => return Err(DaemonizrError::FailedToOpenPidfile(e.to_string())),
            Ok(fd) => fd,
        };

        // Try to acquire an exclusive non-blocking lock.
        //
        // * Success     → we got the lock, meaning no cooperating process holds it.
        //                 The PID file is stale (daemon has exited).  The Flock is
        //                 dropped here, releasing the lock and closing the fd.
        // * EWOULDBLOCK → another process holds the lock: the daemon is running.
        //                 The original OwnedFd is returned; use it to read the PID.
        // * Other error → unexpected; OwnedFd is dropped (closed) and error propagated.
        let fd: OwnedFd = match Flock::lock(fd, FlockArg::LockExclusiveNonblock) {
            Ok(_flock) => {
                // _flock is dropped here → LOCK_UN + fd closed.
                return Err(DaemonizrError::NoDaemonFound);
            }
            Err((fd, nix::errno::Errno::EWOULDBLOCK)) => fd,
            Err((_, e)) => {
                return Err(DaemonizrError::ErrorLockingPidfile(e.to_string()));
            }
        };

        // The lock is held by the daemon – read the PID it wrote.
        // Maximum PID on Linux is 4,194,304 (7 digits); with the trailing '\n'
        // that is 8 bytes.  16 bytes is ample on all supported platforms.
        const MAX_PID_BYTES: usize = 16;
        let mut buf: [u8; MAX_PID_BYTES] = [0; MAX_PID_BYTES];
        let n = match read(&fd, &mut buf) {
            Err(e) => return Err(DaemonizrError::FailedToReadPidfile(e.to_string())),
            Ok(n) => n,
        };
        // fd is dropped here (closed automatically).
        drop(fd);

        if n == 0 {
            return Err(DaemonizrError::FailedToReadPidfile(
                "pid file is empty".to_owned(),
            ));
        }

        let s = match std::str::from_utf8(&buf[..n]) {
            Err(e) => return Err(DaemonizrError::FailedToReadPidfile(e.to_string())),
            Ok(s) => s.trim(),
        };

        match s.parse::<u32>() {
            Err(_) => Err(DaemonizrError::FailedToReadPidfile(
                format!("invalid pid: {s}").to_owned(),
            )),
            Ok(pid) => Ok(pid),
        }
    }
}

/// Determines behaviour for "stdout" file descriptor
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
pub enum Stdout {
    /// stdout will be closed
    Close,
    /// stdout will be redirected to file
    Redirect(PathBuf),
}

/// Determines behaviour for "stderr" file descriptor
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
pub enum Stderr {
    /// stderr will be closed
    Close,
    /// stderr will be redirected to file
    Redirect(PathBuf),
}

#[doc(hidden)]
/// Internal function to determine current user and group IDs.
/// Uses the thread-safe `getpwuid_r` wrapper provided by nix.
fn whoami() -> Result<(User, Group), DaemonizrError> {
    let uid = geteuid();
    match nix::unistd::User::from_uid(uid) {
        Ok(Some(user)) => Ok((User::Id(uid.as_raw()), Group::Id(user.gid.as_raw()))),
        _ => Err(DaemonizrError::NoUserOrGroup),
    }
}

/// User object holds a valid user id (UID) to change to after child process has been daemonized.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
pub enum User {
    Id(u32),
}
/// Group object holds a valid group id (GID) to change to after child process has been daemonized.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
pub enum Group {
    Id(u32),
}

impl User {
    /// Lookup User by given uid.
    pub fn by_uid(uid: u32) -> Result<User, DaemonizrError> {
        match nix::unistd::User::from_uid(Uid::from_raw(uid)) {
            Ok(Some(_)) => Ok(User::Id(uid)),
            _ => Err(DaemonizrError::InvalidUid(uid)),
        }
    }

    /// Lookup User by given username.
    pub fn by_name(username: &str) -> Result<User, DaemonizrError> {
        match nix::unistd::User::from_name(username) {
            Ok(Some(user)) => Ok(User::Id(user.uid.as_raw())),
            _ => Err(DaemonizrError::InvalidUsername(username.to_string())),
        }
    }
}

impl Group {
    /// Lookup Group by given gid (group id).
    pub fn by_gid(gid: u32) -> Result<Group, DaemonizrError> {
        match nix::unistd::Group::from_gid(Gid::from_raw(gid)) {
            Ok(Some(_)) => Ok(Group::Id(gid)),
            _ => Err(DaemonizrError::InvalidGid(gid)),
        }
    }

    /// Lookup group by given group name.
    pub fn by_name(groupname: &str) -> Result<Group, DaemonizrError> {
        match nix::unistd::Group::from_name(groupname) {
            Ok(Some(group)) => Ok(Group::Id(group.gid.as_raw())),
            _ => Err(DaemonizrError::InvalidGroupname(groupname.to_string())),
        }
    }
}

/// Error type reported by daemonizr.
#[derive(Debug)]
pub enum DaemonizrError {
    /// Provided working directory path is not an absolute path
    WorkDirNotAbsolute(PathBuf),
    /// Provided working directory path doesn't exist
    WorkDirNotExists(PathBuf),
    /// Provided working directory path is not a directory
    WorkDirNotDir(PathBuf),
    /// Provided UID is invalid
    InvalidUid(u32),
    /// Provided GID is invalid
    InvalidGid(u32),
    /// Provided umask is invalid
    InvalidUmask(u16),
    /// Provided username is invalid
    InvalidUsername(String),
    /// Provided groupname is invalid
    InvalidGroupname(String),
    /// Failed to determine current user / group
    NoUserOrGroup,
    /// failed to daemonize (fork) process
    ForkFailed(String),
    /// failed to set working directory
    FailedSetWorkDir(String, String),
    /// failed to set user to given uid
    FailedToSetUser(u32, String),
    /// failed to set user to given gid
    FailedToSetGroup(u32, String),
    /// failed to setsid() (obtain new process group)
    FailedToSetsid(String),
    /// failed to reopened given file stream
    FailedToReopen(String, String),
    /// failed to create pidfile
    FailedCreatePidfile(String),
    /// daemon already running (holding lock over pidfile)
    AlreadyRunning,
    /// failed to lock pidfile
    ErrorLockingPidfile(String),
    /// Error while writing pidfile
    FailedToWritePidfile(String),
    /// Error while writing pidfile
    FailedToReadPidfile(String),
    /// Error while writing pidfile
    FailedToOpenPidfile(String),
    /// No daemon found
    NoDaemonFound,
}

impl std::fmt::Display for DaemonizrError {
    /// [std::fmt::Display] trait implementation for DaemonizrError
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DaemonizrError::WorkDirNotAbsolute(m) => {
                write!(f, "working directory is not absolute: {}", m.display())
            }
            DaemonizrError::WorkDirNotExists(m) => {
                write!(f, "working directory does not exist: {}", m.display())
            }
            DaemonizrError::WorkDirNotDir(m) => {
                write!(f, "working directory is not a directory: {}", m.display())
            }
            DaemonizrError::InvalidUid(m) => write!(f, "invalid uid provided: {m}"),
            DaemonizrError::InvalidGid(m) => write!(f, "invalid gid provided: {m}"),
            DaemonizrError::InvalidUmask(u) => write!(f, "invalid umask provided: {u}"),
            DaemonizrError::InvalidUsername(s) => write!(f, "invalid username: {s}"),
            DaemonizrError::InvalidGroupname(s) => write!(f, "invalid groupname: {s}"),
            DaemonizrError::NoUserOrGroup => {
                write!(f, "unable to determine user or group of current user")
            }
            DaemonizrError::ForkFailed(e) => write!(f, "fork failed: {e}"),
            DaemonizrError::FailedSetWorkDir(d, e) => {
                write!(f, "failed to set current directory to {d}: {e}")
            }
            DaemonizrError::FailedToSetUser(u, e) => {
                write!(f, "failed to set user to UID {u}: {e}")
            }
            DaemonizrError::FailedToSetGroup(g, e) => {
                write!(f, "failed to set group to GID {g}: {e}")
            }
            DaemonizrError::FailedToSetsid(s) => write!(f, "failed to setsid(): {s}"),
            DaemonizrError::FailedToReopen(s, e) => write!(f, "failed to reopen {s}: {e}"),
            DaemonizrError::FailedCreatePidfile(s) => write!(f, "failed to create pid file: {s}"),
            DaemonizrError::AlreadyRunning => {
                write!(f, "another daemon is already locking pidfile")
            }
            DaemonizrError::ErrorLockingPidfile(s) => write!(f, "error locking pidfile: {s}"),
            DaemonizrError::FailedToWritePidfile(s) => write!(f, "error writing pidfile: {s}"),
            DaemonizrError::FailedToOpenPidfile(s) => write!(f, "error opening pidfile: {s}"),
            DaemonizrError::FailedToReadPidfile(s) => write!(f, "error reading pidfile: {s}"),
            DaemonizrError::NoDaemonFound => write!(f, "no existing daemon was found"),
        }
    }
}

impl Error for DaemonizrError {
    /// [Error] trait implementation for DaemonizrError
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

/// Replaces the supplementary groups of the process by the one group `gid`.
#[cfg(not(target_vendor = "apple"))]
fn clear_groups(gid: Gid) -> nix::Result<()> {
    nix::unistd::setgroups(&[gid])
}

/// The `nix` crate has no `setgroups()` for Apple targets, and the crate does not use `unsafe`
/// code for anything but `fork()`. So the supplementary groups are not changed there.
#[cfg(target_vendor = "apple")]
fn clear_groups(_gid: Gid) -> nix::Result<()> {
    Ok(())
}

/// Drops the supplementary groups of the process, if `must_clear_groups()` says so.
fn drop_supplementary_groups(
    euid: Uid,
    egid: Gid,
    target_uid: u32,
    target_gid: u32,
) -> Result<(), DaemonizrError> {
    if must_clear_groups(euid, egid, target_uid, target_gid)
        && let Err(e) = clear_groups(Gid::from_raw(target_gid))
    {
        return Err(DaemonizrError::FailedToSetGroup(
            target_gid,
            format!("cannot clear the supplementary groups: {e}"),
        ));
    }
    Ok(())
}

/// Whether the supplementary groups must be dropped: the process is root and the daemon is
/// not root with the group of the process, which is the case when it switches to another user
/// or group. For a process that is not root, `setgroups()` is not allowed, and `setuid()` and
/// `setgid()` fail on their own when they ask for another user or group.
fn must_clear_groups(euid: Uid, egid: Gid, target_uid: u32, target_gid: u32) -> bool {
    euid.is_root() && (target_uid != euid.as_raw() || target_gid != egid.as_raw())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Returns a path in the system temp directory that is unique to this test
    /// run (includes process ID and test name suffix) to avoid conflicts when
    /// tests run concurrently.
    fn tmp_pidfile(suffix: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "daemonizr_test_{}_{}.pid",
            std::process::id(),
            suffix
        ));
        p
    }

    /// Helper: build a minimal Daemonizr configured to use only the given PID file path.
    fn daemonizr_with_pidfile(path: PathBuf) -> Daemonizr {
        Daemonizr::new().pidfile(path)
    }

    /// search() on a path that does not exist at all must return NoDaemonFound.
    #[test]
    fn test_search_no_pidfile_returns_no_daemon_found() {
        let path = tmp_pidfile("nonexistent");
        // Make sure it really does not exist.
        let _ = fs::remove_file(&path);

        let result = daemonizr_with_pidfile(path).search();
        assert!(
            matches!(result, Err(DaemonizrError::NoDaemonFound)),
            "expected NoDaemonFound, got {result:?}"
        );
    }

    /// search() on an existing but *unlocked* PID file (stale after a crash) must
    /// return NoDaemonFound.  This validates the advisory-lock-first check.
    #[test]
    fn test_search_stale_pidfile_returns_no_daemon_found() {
        let path = tmp_pidfile("stale");
        fs::write(&path, "99999\n").expect("could not create stale pid file");

        let result = daemonizr_with_pidfile(path.clone()).search();
        let _ = fs::remove_file(&path);

        assert!(
            matches!(result, Err(DaemonizrError::NoDaemonFound)),
            "expected NoDaemonFound for stale file, got {result:?}"
        );
    }

    /// search() must return the correct PID when a cooperating process holds an
    /// exclusive flock on the PID file (simulating a running daemon).
    #[test]
    fn test_search_locked_pidfile_returns_pid() {
        let path = tmp_pidfile("locked");

        // Simulate a daemon: open, lock, write own PID.
        let fd = open(
            &path,
            OFlag::O_CREAT | OFlag::O_RDWR,
            Mode::from_bits(0o666).expect("invalid mode"),
        )
        .expect("could not open test pid file");
        let locked_fd =
            Flock::lock(fd, FlockArg::LockExclusiveNonblock).expect("could not lock test pid file");
        let pid = getpid();
        let content = format!("{}\n", pid.as_raw());
        write(locked_fd.as_fd(), content.as_bytes()).expect("could not write test pid");

        let result = daemonizr_with_pidfile(path.clone()).search();

        // Drop the lock before asserting so cleanup happens even on failure.
        drop(locked_fd);
        let _ = fs::remove_file(&path);

        assert!(
            matches!(result, Ok(p) if p == pid.as_raw() as u32),
            "expected pid {}, got {result:?}",
            pid.as_raw()
        );
    }

    /// Two concurrent Flock::lock calls on separate file descriptions of the same
    /// file must behave as advisory: the second must fail with EWOULDBLOCK.
    #[test]
    fn test_flock_second_lock_is_ewouldblock() {
        let path = tmp_pidfile("flock");

        let fd1 = open(
            &path,
            OFlag::O_CREAT | OFlag::O_RDWR,
            Mode::from_bits(0o666).expect("invalid mode"),
        )
        .expect("open fd1");
        let locked1 =
            Flock::lock(fd1, FlockArg::LockExclusiveNonblock).expect("first lock must succeed");

        // Open a *separate* file description so flock treats it independently.
        let fd2 = open(
            &path,
            OFlag::O_RDWR,
            Mode::from_bits(0o666).expect("invalid mode"),
        )
        .expect("open fd2");
        let result = Flock::lock(fd2, FlockArg::LockExclusiveNonblock);

        drop(locked1);
        let _ = fs::remove_file(&path);

        assert!(
            matches!(result, Err((_, nix::errno::Errno::EWOULDBLOCK))),
            "expected EWOULDBLOCK when file is already locked, got {result:?}"
        );
    }

    #[test]
    fn groups_are_cleared_when_root_switches_the_user_or_the_group() {
        let root = Uid::from_raw(0);
        let wheel = Gid::from_raw(0);
        assert!(must_clear_groups(root, wheel, 1000, 0));
        assert!(must_clear_groups(root, wheel, 0, 1000));
        assert!(must_clear_groups(root, wheel, 1000, 1000));
        assert!(must_clear_groups(root, Gid::from_raw(5), 0, 0));
    }

    #[test]
    fn groups_are_kept_when_root_stays_root() {
        assert!(!must_clear_groups(Uid::from_raw(0), Gid::from_raw(0), 0, 0));
    }

    #[test]
    fn groups_are_not_touched_when_the_process_is_not_root() {
        let user = Uid::from_raw(1000);
        let group = Gid::from_raw(1000);
        assert!(!must_clear_groups(user, group, 1000, 1000));
        // Another user is refused by setuid(), and there is nothing to clear before it.
        assert!(!must_clear_groups(user, group, 0, 0));
    }

    #[test]
    fn nothing_is_dropped_when_the_groups_are_kept() {
        let user = Uid::from_raw(1000);
        let group = Gid::from_raw(1000);
        assert!(drop_supplementary_groups(user, group, 1000, 1000).is_ok());
    }

    /// The process of the test is not root, so the call that is asked for fails. As root it
    /// would succeed and change the groups of the test process, so the test does nothing then.
    #[test]
    #[cfg(not(target_vendor = "apple"))]
    fn a_failure_to_drop_the_groups_is_reported() {
        if geteuid().is_root() {
            return;
        }
        let result = drop_supplementary_groups(Uid::from_raw(0), Gid::from_raw(0), 1000, 1000);
        match result {
            Err(DaemonizrError::FailedToSetGroup(1000, message)) => {
                assert!(
                    message.contains("cannot clear the supplementary groups"),
                    "{message}"
                );
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }
}
