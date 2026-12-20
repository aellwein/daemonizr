#![no_main]

use daemonizr::{Daemonizr, Group, Stderr, Stdout, User};
use libfuzzer_sys::fuzz_target;
use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::PathBuf};

// The options of the builder and the lookups of users and groups take values from the caller,
// for example from a configuration file. Whatever they are, they must be accepted or refused
// with an error, never with a panic, and every error must be printable. The target does not call
// `spawn()`, which forks, and does not call `search()` with an arbitrary path, which could name
// a pipe that blocks.
fuzz_target!(|data: &[u8]| {
    if data.len() < 6 {
        return;
    }
    let umask = u16::from_le_bytes([data[0], data[1]]);
    let id = u32::from_le_bytes([data[2], data[3], data[4], data[5]]);
    let rest = &data[6..];
    let (path_bytes, name_bytes) = rest.split_at(rest.len() / 2);
    let path = PathBuf::from(OsStr::from_bytes(path_bytes));
    let name = String::from_utf8_lossy(name_bytes);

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
        User::by_name(&name).map(drop),
        User::by_uid(id).map(drop),
        Group::by_name(&name).map(drop),
        Group::by_gid(id).map(drop),
    ] {
        if let Err(e) = lookup {
            let _ = e.to_string();
        }
    }
});
