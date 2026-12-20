#![no_main]

use daemonizr::{Daemonizr, DaemonizrError};
use libfuzzer_sys::fuzz_target;
use nix::fcntl::{Flock, FlockArg};
use std::{fs, fs::File, path::PathBuf, process};

/// The PID that `search()` must report for the given contents of a PID file, or `None` if it
/// must refuse them. `search()` reads at most 16 bytes, and wants them to be UTF-8 text that
/// holds a decimal `u32` once the white space around it is trimmed.
fn expected_pid(contents: &[u8]) -> Option<u32> {
    let head = &contents[..contents.len().min(16)];
    std::str::from_utf8(head).ok()?.trim().parse().ok()
}

// `search()` reads the PID file of a daemon that holds the lock. The file is written by another
// process, so its contents are untrusted: whatever they are, `search()` must return the PID that
// they hold, or the error for unreadable contents, and never panic.
fuzz_target!(|data: &[u8]| {
    let path: PathBuf = std::env::temp_dir().join(format!("daemonizr-fuzz-{}.pid", process::id()));
    fs::write(&path, data).expect("cannot write the PID file");

    // Hold the lock through a second open file description, as a running daemon does. Without
    // the lock, `search()` reports a stale file and does not read it.
    let holder = File::open(&path).expect("cannot open the PID file");
    let _lock = Flock::lock(holder, FlockArg::LockExclusiveNonblock)
        .unwrap_or_else(|(_, e)| panic!("cannot lock the PID file: {e}"));

    match Daemonizr::new().pidfile(path).search() {
        Ok(pid) => assert_eq!(Some(pid), expected_pid(data)),
        Err(DaemonizrError::FailedToReadPidfile(_)) => assert_eq!(None, expected_pid(data)),
        Err(other) => panic!("unexpected error: {other}"),
    }
});
