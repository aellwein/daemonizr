//! Tests of the lookups of users and groups, and of the error type as a standard error.

use daemonizr::{DaemonizrError, Group, User};
use nix::unistd::{getgid, getuid};
use std::error::Error;

#[test]
fn the_current_user_is_found_by_number_and_by_name() {
    let uid = getuid().as_raw();
    assert!(matches!(User::by_uid(uid), Ok(User::Id(found)) if found == uid));

    let name = nix::unistd::User::from_uid(getuid())
        .expect("cannot look up the current user")
        .expect("the current user has no entry")
        .name;
    assert!(matches!(User::by_name(&name), Ok(User::Id(found)) if found == uid));
}

#[test]
fn the_current_group_is_found_by_number_and_by_name() {
    let gid = getgid().as_raw();
    // A container can run with a group number that has no entry. Then there is nothing to find.
    let Some(group) = nix::unistd::Group::from_gid(getgid()).expect("cannot look up the group")
    else {
        return;
    };
    assert!(matches!(Group::by_gid(gid), Ok(Group::Id(found)) if found == gid));
    assert!(matches!(Group::by_name(&group.name), Ok(Group::Id(found)) if found == gid));
}

#[test]
fn root_and_its_group_exist_on_every_system() {
    // The group of root is called "root" on Linux and "wheel" on macOS, but its number is 0.
    assert!(matches!(User::by_uid(0), Ok(User::Id(0))));
    assert!(matches!(Group::by_gid(0), Ok(Group::Id(0))));
}

#[test]
fn unknown_users_and_groups_are_refused_by_name_and_by_number() {
    // No system assigns a number like this one to a user or a group.
    assert!(matches!(
        User::by_uid(3_141_592_653),
        Err(DaemonizrError::InvalidUid(3_141_592_653))
    ));
    assert!(matches!(
        Group::by_gid(3_141_592_653),
        Err(DaemonizrError::InvalidGid(3_141_592_653))
    ));
    assert!(matches!(
        Group::by_name("no-such-group-daemonizr"),
        Err(DaemonizrError::InvalidGroupname(_))
    ));
}

#[test]
fn an_error_is_a_standard_error_without_a_cause() {
    let error: Box<dyn Error> = Box::new(DaemonizrError::NoDaemonFound);
    assert!(error.source().is_none());
    assert_eq!(error.to_string(), "no existing daemon was found");
}
