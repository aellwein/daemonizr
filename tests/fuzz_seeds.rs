//! Runs the seed inputs of the fuzz targets as ordinary tests.
//!
//! The targets in `fuzz/fuzz_targets/` are fuzzed in CI, on pushes to `main`. Their seed inputs are
//! the files in `fuzz/seed_corpus/`. Every `cargo test` runs them through the same checks, so a
//! change that breaks one of them fails the pull request and not only the next fuzzing run.
//!
//! The fuzz crate is not part of the published crate. Without the seed files, as in a checkout
//! from crates.io, the tests do nothing. In a checkout of the repository, missing seeds fail them.

use daemonizr::{Daemonizr, DaemonizrError, Group, Stderr, Stdout, User};
use nix::fcntl::{Flock, FlockArg};
use std::{
    ffi::OsStr,
    fs::{self, File},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process,
};

/// The files of one seed directory, with their names, or none if the directory is missing.
fn seeds(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/seed_corpus")
        .join(target);
    let Ok(entries) = fs::read_dir(&dir) else {
        // In a checkout of the repository the seeds must exist. Without Git, as in a checkout
        // from crates.io, the fuzz crate is not there, and there is nothing to run.
        let in_repository = Path::new(env!("CARGO_MANIFEST_DIR")).join(".git").exists();
        assert!(
            !in_repository,
            "the seed directory {} is missing",
            dir.display()
        );
        return Vec::new();
    };
    let mut seeds: Vec<(String, Vec<u8>)> = entries
        .map(|entry| entry.expect("cannot read a seed"))
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            (name, fs::read(entry.path()).expect("cannot read a seed"))
        })
        .collect();
    seeds.sort();
    seeds
}

/// The PID that `search()` must report for the given contents of a PID file, or `None` if it must
/// refuse them. `search()` reads at most 16 bytes, and wants them to be UTF-8 text that holds a
/// decimal `u32` once the white space around it is trimmed.
fn expected_pid(contents: &[u8]) -> Option<u32> {
    let head = &contents[..contents.len().min(16)];
    std::str::from_utf8(head).ok()?.trim().parse().ok()
}

#[test]
fn search_reports_the_pid_of_every_seed_or_refuses_it() {
    for (name, contents) in seeds("search_pidfile") {
        let path: PathBuf =
            std::env::temp_dir().join(format!("daemonizr-seed-{}-{name}.pid", process::id()));
        fs::write(&path, &contents).expect("cannot write the PID file");

        // Hold the lock through a second open file description, as a running daemon does.
        let holder = File::open(&path).expect("cannot open the PID file");
        let lock = Flock::lock(holder, FlockArg::LockExclusiveNonblock)
            .unwrap_or_else(|(_, e)| panic!("cannot lock the PID file of seed {name}: {e}"));

        let found = Daemonizr::new().pidfile(path.clone()).search();
        drop(lock);
        fs::remove_file(&path).ok();

        match found {
            Ok(pid) => assert_eq!(Some(pid), expected_pid(&contents), "seed {name}"),
            Err(DaemonizrError::FailedToReadPidfile(_)) => {
                assert_eq!(None, expected_pid(&contents), "seed {name}")
            }
            Err(other) => panic!("seed {name}: unexpected error: {other}"),
        }
    }
}

#[test]
fn the_options_accept_or_refuse_every_seed_without_panicking() {
    for (name, data) in seeds("options") {
        assert!(data.len() >= 6, "seed {name} is too short");
        let umask = u16::from_le_bytes([data[0], data[1]]);
        let id = u32::from_le_bytes([data[2], data[3], data[4], data[5]]);
        let rest = &data[6..];
        let (path_bytes, name_bytes) = rest.split_at(rest.len() / 2);
        let path = PathBuf::from(OsStr::from_bytes(path_bytes));
        let user_name = String::from_utf8_lossy(name_bytes);

        let context = match Daemonizr::new().work_dir(path.clone()) {
            Ok(context) => context,
            Err(e) => {
                let _ = e.to_string();
                Daemonizr::new()
            }
        };
        let context = match context.umask(umask) {
            Ok(context) => context,
            Err(e) => {
                let _ = e.to_string();
                Daemonizr::new()
            }
        };
        let _configured = context
            .pidfile(path.clone())
            .stdout(Stdout::Redirect(path.clone()))
            .stderr(Stderr::Redirect(path));

        for lookup in [
            User::by_name(&user_name).map(drop),
            User::by_uid(id).map(drop),
            Group::by_name(&user_name).map(drop),
            Group::by_gid(id).map(drop),
        ] {
            if let Err(e) = lookup {
                let _ = e.to_string();
            }
        }
    }
}
