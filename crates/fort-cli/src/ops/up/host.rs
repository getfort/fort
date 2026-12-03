//! S03 (users and groups) and S04 (directories) of design/11 §3.2–§3.3. An existing user only
//! gets its missing groups; an existing directory only gets its owner, group and mode fixed.

use super::super::fsops::{Change, Group, HostIds, Planned, User, all_dirs, apply_dir, plan_dir};
use super::super::keys::Layout;
use super::super::sys::{Cmd, Sys, bin, lookup_group, lookup_user, must};
use super::UpError;

fn item(what: String, change: Change, user: User, group: Group) -> Planned {
    Planned {
        path: what,
        change,
        user,
        group,
        mode: 0,
    }
}

/// Runs an account change, only when applying.
fn account(
    sys: &dyn Sys,
    apply: bool,
    program: &'static str,
    args: &[&str],
) -> Result<(), UpError> {
    if apply {
        must(sys, &Cmd::account(program, args))?;
    }
    Ok(())
}

/// One system user and its `docker` and `fort-icp` memberships; only missing ones are added.
fn user(
    sys: &dyn Sys,
    apply: bool,
    name: &str,
    user: User,
    group: Group,
) -> Result<[Planned; 2], UpError> {
    let exists = lookup_user(sys, name)?.is_some();
    let named = lookup_group(sys, name)?.is_some();
    if !exists {
        let home = format!("/var/lib/{name}");
        // `--user-group` fails when the namesake group already exists; join it instead.
        let group: &[&str] = if named {
            &["--gid", name]
        } else {
            &["--user-group"]
        };
        let base = [
            "--system",
            "--home-dir",
            &home,
            "--shell",
            "/usr/sbin/nologin",
        ];
        let args = [&base[..], group, &[name]].concat();
        account(sys, apply, bin::USERADD, &args)?;
    } else if !named {
        // An existing account without its namesake group: the ownership table needs the group.
        account(sys, apply, bin::GROUPADD, &["--system", name])?;
    }
    let have = if exists || apply {
        must(sys, &Cmd::read(bin::ID, &["-nG", name]))?.stdout
    } else {
        String::new()
    };
    let missing: Vec<&str> = ["docker", "fort-icp"]
        .into_iter()
        .filter(|g| !have.split_whitespace().any(|h| h == *g))
        .collect();
    if !missing.is_empty() {
        account(sys, apply, bin::USERMOD, &["-aG", &missing.join(","), name])?;
    }
    let created = match (exists, named) {
        (false, _) => Change::Create,
        (true, false) => Change::Update { diff: None },
        (true, true) => Change::Skip,
    };
    let groups = if missing.is_empty() {
        Change::Skip
    } else {
        Change::Update { diff: None }
    };
    Ok([
        item(format!("user {name}"), created, user, group),
        item(
            format!("groups of {name} (docker, fort-icp)"),
            groups,
            user,
            group,
        ),
    ])
}

/// S03: plans (`apply == false`) or makes the `fort-icp` group, the `fort` and `openshell`
/// system users and their memberships.
pub(crate) fn users(sys: &dyn Sys, apply: bool) -> Result<Vec<Planned>, UpError> {
    let icp = lookup_group(sys, "fort-icp")?.is_some();
    if !icp {
        account(sys, apply, bin::GROUPADD, &["--system", "fort-icp"])?;
    }
    let change = if icp { Change::Skip } else { Change::Create };
    let mut items = vec![item(
        "group fort-icp".into(),
        change,
        User::Root,
        Group::FortIcp,
    )];
    items.extend(user(sys, apply, "fort", User::Fort, Group::Fort)?);
    items.extend(user(
        sys,
        apply,
        "openshell",
        User::Openshell,
        Group::Openshell,
    )?);
    Ok(items)
}

/// S04 plan: every directory (§3.3, then the key directories).
pub(crate) fn plan_dirs(layout: &Layout, ids: Option<&HostIds>) -> Result<Vec<Planned>, UpError> {
    Ok(all_dirs()
        .iter()
        .map(|d| plan_dir(layout, d, ids))
        .collect::<Result<_, _>>()?)
}

/// S04: creates or fixes every directory, parents first.
pub(crate) fn apply_dirs(layout: &Layout, ids: &HostIds) -> Result<Vec<Planned>, UpError> {
    all_dirs()
        .iter()
        .map(|d| {
            let change = apply_dir(layout, d, ids)?;
            Ok(Planned {
                path: d.path.to_owned(),
                change,
                user: d.user,
                group: d.group,
                mode: d.mode,
            })
        })
        .collect()
}
