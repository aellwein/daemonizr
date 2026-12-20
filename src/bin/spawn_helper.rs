//! Helper binary used exclusively by the `spawn` integration tests.
//!
//! **Not part of the public API.**
//!
//! Usage: `spawn_helper <work-dir> <pidfile> [flag value]...`
//!
//! The binary calls `Daemonizr::spawn()` for real:
//!
//! * In the parent process, `spawn()` does not return. The parent exits with status 0.
//! * If `spawn()` fails before the fork, the parent prints the error to stderr, then a line
//!   `umask_after_error=OCTAL` with its own umask, and exits with status 3 (the daemon is
//!   already running) or 1 (any other error).
//! * If `spawn()` fails after the fork, the error is returned in the daemon process. With
//!   `--error-file`, the daemon writes the error to that file. Then it exits with status 1.
//! * In the daemon, the binary writes `report.txt` to its working directory, with what the
//!   daemon finds out about itself. It prints one line to stdout and one to stderr, and then
//!   waits for the file `stop` in the working directory. It exits normally, so that coverage
//!   data of the daemon is written.
//!
//! Flags: `--umask OCTAL`, `--stdout PATH`, `--stderr PATH`, `--error-file PATH`,
//! `--as-current-user yes`, which sets the user and the group explicitly, `--close-streams yes`,
//! which closes stdout and stderr explicitly, `--as-user-id N`, `--as-group-id N` and
//! `--remove-work-dir yes`, which removes the working directory before `spawn()` is called.
use daemonizr::{Daemonizr, DaemonizrError, Group, Stderr, Stdout, User};
use nix::{
    sys::stat::{Mode, umask},
    unistd::{getgid, getpid, getsid, getuid},
};
use std::{
    env, fs,
    io::Read,
    path::{Path, PathBuf},
    process::exit,
    thread::sleep,
    time::{Duration, Instant},
};

fn main() {
    let mut args = env::args().skip(1);
    let work_dir = PathBuf::from(args.next().expect("a working directory"));
    let pidfile = PathBuf::from(args.next().expect("a PID file"));

    let mut daemon = Daemonizr::new()
        .work_dir(work_dir.clone())
        .expect("invalid working directory")
        .pidfile(pidfile);
    let mut error_file = None;
    let mut remove_work_dir = false;

    while let Some(flag) = args.next() {
        let value = args.next().expect("a value for the flag");
        daemon = match flag.as_str() {
            "--umask" => daemon
                .umask(u16::from_str_radix(&value, 8).expect("an octal umask"))
                .expect("invalid umask"),
            "--stdout" => daemon.stdout(Stdout::Redirect(PathBuf::from(value))),
            "--stderr" => daemon.stderr(Stderr::Redirect(PathBuf::from(value))),
            "--error-file" => {
                error_file = Some(PathBuf::from(value));
                daemon
            }
            "--as-current-user" => daemon
                .as_user(User::by_uid(getuid().as_raw()).expect("unknown user"))
                .as_group(Group::by_gid(getgid().as_raw()).expect("unknown group")),
            "--close-streams" => daemon.stdout(Stdout::Close).stderr(Stderr::Close),
            "--as-user-id" => daemon.as_user(
                User::by_uid(value.parse().expect("a user number")).expect("unknown user"),
            ),
            "--as-group-id" => daemon.as_group(
                Group::by_gid(value.parse().expect("a group number")).expect("unknown group"),
            ),
            "--remove-work-dir" => {
                remove_work_dir = true;
                daemon
            }
            other => panic!("unknown flag {other}"),
        };
    }

    if remove_work_dir {
        fs::remove_dir(&work_dir).expect("cannot remove the working directory");
    }

    match daemon.spawn() {
        Ok(()) => run_daemon(&work_dir),
        Err(error) => {
            let text = error.to_string();
            match error_file {
                Some(path) => fs::write(path, &text).expect("cannot write the error file"),
                None => {
                    eprintln!("{text}");
                    eprintln!("umask_after_error={:o}", current_umask().bits());
                }
            }
            exit(if matches!(error, DaemonizrError::AlreadyRunning) {
                3
            } else {
                1
            });
        }
    }
}

/// The umask of this process. It can only be read by setting it, so it is set back at once.
fn current_umask() -> Mode {
    let current = umask(Mode::empty());
    umask(current);
    current
}

/// The supplementary groups of this process. `nix` has no `getgroups()` for Apple targets.
#[cfg(not(target_vendor = "apple"))]
fn supplementary_groups() -> nix::Result<Vec<nix::unistd::Gid>> {
    nix::unistd::getgroups()
}

#[cfg(target_vendor = "apple")]
fn supplementary_groups() -> nix::Result<Vec<nix::unistd::Gid>> {
    Ok(Vec::new())
}

/// The part of the program that runs in the daemon.
fn run_daemon(work_dir: &Path) {
    let current_umask = current_umask();

    let mut probe = [0u8; 1];
    let stdin_is_empty = std::io::stdin()
        .read(&mut probe)
        .map(|read| read == 0)
        .unwrap_or(false);

    // The supplementary groups, as a list of numbers separated by commas.
    let groups = supplementary_groups()
        .unwrap_or_default()
        .iter()
        .map(|group| group.as_raw().to_string())
        .collect::<Vec<_>>()
        .join(",");

    let report = format!(
        "pid={}\ncwd={}\numask={:o}\nuid={}\ngid={}\ngroups={}\nsession_leader={}\nstdin_is_empty={}\n",
        getpid(),
        env::current_dir().expect("no working directory").display(),
        current_umask.bits(),
        getuid(),
        getgid(),
        groups,
        getsid(None).is_ok_and(|session| session == getpid()),
        stdin_is_empty,
    );
    // A relative path: the report lands in the working directory of the daemon.
    fs::write("report.txt", report).expect("cannot write the report");

    println!("daemon stdout line");
    eprintln!("daemon stderr line");

    // Wait for the test to ask for the end, but not forever.
    let stop = work_dir.join("stop");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !stop.exists() && Instant::now() < deadline {
        sleep(Duration::from_millis(20));
    }
    println!("daemon exits");
}
