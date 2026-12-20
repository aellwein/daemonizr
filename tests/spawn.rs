//! Tests of `Daemonizr::spawn()`, which forks and cannot be called in the test process itself.
//!
//! Every test runs the helper binary `src/bin/spawn_helper.rs`, which calls `spawn()` for real
//! and becomes a daemon. The daemon writes a report about itself, and the tests check it, the PID
//! file and the redirected streams. The tests then ask the daemon to end, by creating a `stop`
//! file in its working directory, so that it exits normally and releases its lock.

use daemonizr::{Daemonizr, DaemonizrError};
use nix::unistd::{getgid, getuid};
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{self, Command, Output, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

const HELPER: &str = env!("CARGO_BIN_EXE_spawn_helper");
const PATIENCE: Duration = Duration::from_secs(10);

/// A directory of one test, in the system temporary directory, with the process id in its name
/// because tests run in parallel. When it goes out of scope, the daemon of the test is asked to
/// end, and the directory is removed, also if the test failed.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("daemonizr-spawn-{}-{name}", process::id()));
        fs::remove_dir_all(&dir).ok();
        fs::create_dir_all(&dir).expect("cannot create the test directory");
        Scratch(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn pidfile(&self) -> PathBuf {
        self.path("daemon.pid")
    }

    /// The PID of the daemon that holds the lock on the PID file.
    fn search(&self) -> Result<u32, DaemonizrError> {
        Daemonizr::new().pidfile(self.pidfile()).search()
    }

    /// Asks the daemon to end, and waits until it has released the lock.
    fn stop_daemon(&self) {
        fs::write(self.path("stop"), "").expect("cannot write the stop file");
        wait_for("the daemon to release the lock", || self.search().is_err());
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::write(self.path("stop"), "").ok();
        let deadline = Instant::now() + PATIENCE;
        while self.search().is_ok() && Instant::now() < deadline {
            sleep(Duration::from_millis(20));
        }
        fs::remove_dir_all(&self.0).ok();
    }
}

/// Waits until the condition holds, and fails the test if it does not within a few seconds.
fn wait_for(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        sleep(Duration::from_millis(20));
    }
}

fn contains(path: &Path, text: &str) -> bool {
    fs::read_to_string(path).is_ok_and(|content| content.contains(text))
}

/// Runs the helper with the PID file of the test, and returns when the parent process has exited.
fn run_helper(scratch: &Scratch, args: &[&str]) -> Output {
    run_helper_with_pidfile(scratch, &scratch.pidfile(), args)
}

fn run_helper_with_pidfile(scratch: &Scratch, pidfile: &Path, args: &[&str]) -> Output {
    run_helper_in(&scratch.0, pidfile, args)
}

fn run_helper_in(work_dir: &Path, pidfile: &Path, args: &[&str]) -> Output {
    Command::new(HELPER)
        .arg(work_dir)
        .arg(pidfile)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("cannot run the helper")
}

/// The report that the daemon writes about itself, as key and value.
fn read_report(scratch: &Scratch) -> HashMap<String, String> {
    let path = scratch.path("report.txt");
    wait_for("the daemon to write its report", || {
        contains(&path, "stdin_is_empty=")
    });
    fs::read_to_string(path)
        .expect("cannot read the report")
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

#[test]
fn spawn_detaches_a_daemon_with_the_configured_settings() {
    let scratch = Scratch::new("settings");

    let output = run_helper(
        &scratch,
        &[
            "--umask",
            "77",
            "--stdout",
            "out.txt",
            "--stderr",
            "err.txt",
            "--as-current-user",
            "yes",
        ],
    );
    assert!(output.status.success(), "the parent must exit with 0");

    let report = read_report(&scratch);
    let pid = scratch.search().expect("the daemon holds the lock");

    // The PID file holds the PID of the daemon, and not the one of the parent that has exited.
    assert_eq!(report["pid"], pid.to_string());
    let content = fs::read_to_string(scratch.pidfile()).expect("cannot read the PID file");
    assert_eq!(content, format!("{pid}\n"));

    // The daemon has its own session, no input, the working directory and the umask it was given.
    assert_eq!(report["session_leader"], "true");
    assert_eq!(report["stdin_is_empty"], "true");
    assert_eq!(report["umask"], "77");
    assert_eq!(
        fs::canonicalize(&report["cwd"]).unwrap(),
        fs::canonicalize(&scratch.0).unwrap()
    );
    assert_eq!(report["uid"], getuid().as_raw().to_string());
    assert_eq!(report["gid"], getgid().as_raw().to_string());

    // Standard output and error go to the files. They are created after the umask is set.
    wait_for("the daemon to write to stdout", || {
        contains(&scratch.path("out.txt"), "daemon stdout line")
    });
    wait_for("the daemon to write to stderr", || {
        contains(&scratch.path("err.txt"), "daemon stderr line")
    });
    let mode = fs::metadata(scratch.path("out.txt"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "the output file must follow the umask");

    // When the daemon ends, it releases the lock, and the PID file is stale.
    scratch.stop_daemon();
    assert!(matches!(
        scratch.search(),
        Err(DaemonizrError::NoDaemonFound)
    ));
    wait_for("the daemon to say that it exits", || {
        contains(&scratch.path("out.txt"), "daemon exits")
    });
}

#[test]
fn a_second_daemon_for_the_same_pid_file_is_refused() {
    let scratch = Scratch::new("second");
    assert!(run_helper(&scratch, &[]).status.success());
    read_report(&scratch);
    let first = scratch.search().expect("the first daemon holds the lock");

    let second = run_helper(&scratch, &[]);

    // The refusal is reported to the caller, before the fork, and the first daemon is not hurt.
    assert_eq!(second.status.code(), Some(3));
    let message = String::from_utf8_lossy(&second.stderr);
    assert!(message.contains("already locking"), "stderr: {message}");
    assert_eq!(scratch.search().unwrap(), first);
    assert_eq!(
        fs::read_to_string(scratch.pidfile()).unwrap(),
        format!("{first}\n")
    );
}

#[test]
fn a_pid_file_that_cannot_be_created_is_reported_to_the_caller() {
    let scratch = Scratch::new("missing-directory");
    let pidfile = scratch.path("no-such-directory/daemon.pid");

    let output = run_helper_with_pidfile(&scratch, &pidfile, &[]);

    assert_eq!(output.status.code(), Some(1));
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(
        message.contains("failed to create pid file"),
        "stderr: {message}"
    );
    assert!(!scratch.path("report.txt").exists(), "no daemon may start");
}

#[test]
fn an_error_after_the_fork_is_returned_in_the_daemon() {
    let scratch = Scratch::new("after-the-fork");

    // The output file cannot be created. That is found after the fork, when the parent has
    // already exited with 0, so the helper writes the error to a file.
    let output = run_helper(
        &scratch,
        &[
            "--stdout",
            "no-such-directory/out.txt",
            "--error-file",
            "error.txt",
        ],
    );
    assert!(
        output.status.success(),
        "the parent has exited before the error"
    );

    wait_for("the daemon to report the error", || {
        contains(&scratch.path("error.txt"), "failed to reopen")
    });
    // The daemon has ended, so the lock is released.
    wait_for("the daemon to release the lock", || {
        scratch.search().is_err()
    });
    assert!(matches!(
        scratch.search(),
        Err(DaemonizrError::NoDaemonFound)
    ));
    assert!(
        !scratch.path("report.txt").exists(),
        "the daemon must not go on"
    );
}

#[test]
fn an_error_for_stderr_after_the_fork_is_returned_in_the_daemon() {
    let scratch = Scratch::new("stderr-after-the-fork");

    let output = run_helper(
        &scratch,
        &[
            "--stderr",
            "no-such-directory/err.txt",
            "--error-file",
            "error.txt",
        ],
    );
    assert!(
        output.status.success(),
        "the parent has exited before the error"
    );

    wait_for("the daemon to report the error", || {
        contains(&scratch.path("error.txt"), "failed to reopen stderr")
    });
}

#[test]
fn a_daemon_may_close_its_standard_streams() {
    let scratch = Scratch::new("closed-streams");

    let output = run_helper(&scratch, &["--close-streams", "yes"]);
    assert!(output.status.success(), "the parent must exit with 0");

    // The daemon goes on, and what it prints goes nowhere.
    let report = read_report(&scratch);
    assert_eq!(report["pid"], scratch.search().unwrap().to_string());
    assert!(!scratch.path("out.txt").exists());
}

#[test]
fn a_working_directory_that_is_gone_is_reported_in_the_daemon() {
    let scratch = Scratch::new("gone-directory");
    let work_dir = scratch.path("work");
    fs::create_dir(&work_dir).expect("cannot create the working directory");
    let error_file = scratch.path("error.txt");

    // The directory existed when the option was set, and is removed before `spawn()` is called.
    let output = run_helper_in(
        &work_dir,
        &scratch.pidfile(),
        &[
            "--remove-work-dir",
            "yes",
            "--error-file",
            error_file.to_str().unwrap(),
        ],
    );
    assert!(
        output.status.success(),
        "the parent has exited before the error"
    );

    wait_for("the daemon to report the error", || {
        contains(&error_file, "failed to set current directory")
    });
}

#[test]
fn a_user_that_the_daemon_may_not_become_is_reported_in_the_daemon() {
    if getuid().is_root() {
        // Root may become any user, so there is nothing to refuse.
        return;
    }
    let scratch = Scratch::new("not-root");

    // The daemon fails before it changes to its working directory, so the path must be absolute.
    let error_file = scratch.path("error.txt");
    let output = run_helper(
        &scratch,
        &[
            "--as-user-id",
            "0",
            "--error-file",
            error_file.to_str().unwrap(),
        ],
    );
    assert!(
        output.status.success(),
        "the parent has exited before the error"
    );

    wait_for("the daemon to report the error", || {
        contains(&error_file, "failed to set user to UID 0")
    });
}

#[test]
fn a_group_that_the_daemon_may_not_join_is_reported_in_the_daemon() {
    if getuid().is_root() {
        return;
    }
    let scratch = Scratch::new("not-root-group");

    let error_file = scratch.path("error.txt");
    let output = run_helper(
        &scratch,
        &[
            "--as-group-id",
            "0",
            "--error-file",
            error_file.to_str().unwrap(),
        ],
    );
    assert!(
        output.status.success(),
        "the parent has exited before the error"
    );

    wait_for("the daemon to report the error", || {
        contains(&error_file, "failed to set group to GID 0")
    });
}

#[test]
fn a_pid_file_that_cannot_be_read_is_an_error_and_not_a_stale_file() {
    if getuid().is_root() {
        // Root reads every file.
        return;
    }
    let scratch = Scratch::new("unreadable");
    fs::write(scratch.pidfile(), "4242\n").unwrap();
    fs::set_permissions(scratch.pidfile(), fs::Permissions::from_mode(0o000)).unwrap();

    let found = scratch.search();

    assert!(
        matches!(found, Err(DaemonizrError::FailedToOpenPidfile(_))),
        "search() must not take a file that it cannot open for a stale one"
    );
}

/// Runs the helper from a process that has the given umask, as a shell does when a user starts a
/// program.
fn run_helper_with_caller_umask(scratch: &Scratch, caller_umask: &str, args: &[&str]) -> Output {
    Command::new("sh")
        .args(["-c", "umask \"$0\" && exec \"$@\""])
        .arg(caller_umask)
        .arg(HELPER)
        .arg(&scratch.0)
        .arg(scratch.pidfile())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("cannot run the helper")
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_pid_file_is_created_under_the_umask_of_the_daemon() {
    // The files of the two daemons go together, whatever the umask of the caller is. The first
    // caller is more open than the daemon, the second is more closed.
    for (name, caller, daemon, expected) in [
        ("pidfile-umask-open-caller", "022", "077", 0o600),
        ("pidfile-umask-closed-caller", "077", "022", 0o644),
    ] {
        let scratch = Scratch::new(name);

        let output = run_helper_with_caller_umask(
            &scratch,
            caller,
            &["--umask", daemon, "--stdout", "out.txt"],
        );
        assert!(output.status.success(), "the parent must exit with 0");
        read_report(&scratch);

        assert_eq!(
            mode_of(&scratch.pidfile()),
            expected,
            "caller umask {caller}, daemon umask {daemon}"
        );
        wait_for("the daemon to write to stdout", || {
            scratch.path("out.txt").exists()
        });
        assert_eq!(
            mode_of(&scratch.path("out.txt")),
            expected,
            "the output file and the PID file follow the same umask"
        );
    }
}

#[test]
fn a_pid_file_that_exists_keeps_its_mode() {
    let scratch = Scratch::new("pidfile-keeps-mode");
    fs::write(scratch.pidfile(), "").unwrap();
    fs::set_permissions(scratch.pidfile(), fs::Permissions::from_mode(0o664)).unwrap();

    let output = run_helper_with_caller_umask(&scratch, "022", &["--umask", "077"]);
    assert!(output.status.success(), "the parent must exit with 0");
    read_report(&scratch);

    assert_eq!(mode_of(&scratch.pidfile()), 0o664);
}

#[test]
fn the_umask_of_the_caller_is_the_same_after_an_error() {
    let scratch = Scratch::new("umask-after-error");
    assert!(run_helper(&scratch, &[]).status.success());
    read_report(&scratch);

    // The second start is refused, after the PID file was opened under the umask of the daemon.
    let second = run_helper_with_caller_umask(&scratch, "022", &["--umask", "077"]);

    assert_eq!(second.status.code(), Some(3));
    let message = String::from_utf8_lossy(&second.stderr);
    assert!(
        message.contains("umask_after_error=22"),
        "the umask of the caller must be restored. stderr: {message}"
    );
}

#[test]
fn a_pid_file_that_is_a_symbolic_link_is_not_followed() {
    let scratch = Scratch::new("pid-file-link");
    // An attacker has planted a link with the name of the PID file, that points to a file of
    // somebody else. The daemon must neither lock nor write it.
    let target = scratch.path("victim.txt");
    fs::write(&target, "precious").unwrap();
    symlink(&target, scratch.pidfile()).unwrap();

    let output = run_helper(&scratch, &[]);

    assert_eq!(output.status.code(), Some(1));
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(
        message.contains("failed to create pid file"),
        "stderr: {message}"
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), "precious");
    assert!(!scratch.path("report.txt").exists(), "no daemon may start");
}

#[test]
fn a_redirect_file_that_is_a_symbolic_link_is_not_followed() {
    for stream in ["stdout", "stderr"] {
        let scratch = Scratch::new(&format!("{stream}-link"));
        let target = scratch.path("victim.txt");
        fs::write(&target, "precious").unwrap();
        symlink(&target, scratch.path("log.txt")).unwrap();

        // The link is found after the fork, so the helper writes the error to a file.
        let output = run_helper(
            &scratch,
            &[
                &format!("--{stream}"),
                "log.txt",
                "--error-file",
                "error.txt",
            ],
        );
        assert!(output.status.success());

        wait_for("the daemon to report the error", || {
            contains(
                &scratch.path("error.txt"),
                &format!("failed to reopen {stream}"),
            )
        });
        wait_for("the daemon to release the lock", || {
            scratch.search().is_err()
        });
        assert_eq!(fs::read_to_string(&target).unwrap(), "precious");
    }
}

#[test]
fn a_directory_of_the_pid_file_may_be_a_symbolic_link() {
    let scratch = Scratch::new("directory-link");
    // Only the last component is checked, so a PID file below a linked directory still works,
    // as in `/var/run`, which is a link on some systems.
    let real = scratch.path("real");
    fs::create_dir(&real).unwrap();
    symlink(&real, scratch.path("linked")).unwrap();
    let pidfile = scratch.path("linked/daemon.pid");

    let output = run_helper_with_pidfile(&scratch, &pidfile, &[]);

    assert!(output.status.success(), "stderr: {:?}", output.stderr);
    wait_for("the daemon to write its report", || {
        scratch.path("report.txt").exists()
    });
    assert!(real.join("daemon.pid").exists());
    fs::write(scratch.path("stop"), "").unwrap();
}

/// Only root may change the user and the group of a daemon, so this test does nothing for
/// everybody else. Run it as root to check that the daemon does not keep the supplementary
/// groups of root (`sudo -E $(cargo test --no-run ...)`, or in a container).
#[cfg(not(target_vendor = "apple"))]
#[test]
fn a_daemon_that_root_switches_does_not_keep_the_groups_of_root() {
    if !nix::unistd::geteuid().is_root() {
        eprintln!("skipped: the test needs root");
        return;
    }
    let scratch = Scratch::new("groups");
    // Give the process of the helper a supplementary group that the daemon must not keep.
    // The helper is started with the groups of this test process, which are the ones of root.
    let output = run_helper(
        &scratch,
        &["--as-user-id", "65534", "--as-group-id", "65534"],
    );
    assert!(output.status.success());

    let report = read_report(&scratch);
    assert_eq!(report["uid"], "65534");
    assert_eq!(report["gid"], "65534");
    for group in report["groups"]
        .split(',')
        .filter(|group| !group.is_empty())
    {
        assert_eq!(group, "65534", "the daemon kept the group {group}");
    }
}
