//! A small daemon. Run it with `cargo run --example daemon`.
//!
//! The first run starts a daemon that writes a line every second for 30 seconds and then exits.
//! A second run, while the daemon is still running, reports its PID and exits with status 1.
//! The files are kept in a directory below the system's temporary directory.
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
