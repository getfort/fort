use std::sync::Mutex;

use fort_core::time::TimestampMs;

use super::super::super::fsops::{Change, Group, User};
use super::super::super::sys::{Cmd, CmdOutput, SysError, bin};
use super::super::host;
use super::*;

type Names = &'static [(&'static str, u32)];

/// Accounts whose primary group is `users` (100), not their namesake group; records account
/// changes as one line each.
struct Host(Names, Names, Mutex<Vec<String>>);

fn entry(names: Names, n: &str, line: impl Fn(u32) -> String) -> (i32, String) {
    names
        .iter()
        .find(|e| e.0 == n)
        .map_or((2, String::new()), |e| (0, line(e.1)))
}

impl Sys for Host {
    fn euid(&self) -> u32 {
        0
    }
    fn now(&self) -> TimestampMs {
        TimestampMs::from_millis(1)
    }
    fn run(&self, cmd: &Cmd) -> Result<CmdOutput, SysError> {
        let a: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
        let (status, stdout) = match (cmd.program, a.as_slice()) {
            (bin::GETENT, ["passwd", n]) => {
                entry(self.0, n, |id| format!("{n}:x:{id}:100::/:/x\n"))
            }
            (bin::GETENT, ["group", n]) => entry(self.1, n, |id| format!("{n}:x:{id}:\n")),
            (bin::ID, _) => (0, "users docker fort-icp\n".to_owned()),
            (program, _) => {
                self.2
                    .lock()
                    .unwrap()
                    .push(format!("{program} {}", a.join(" ")));
                (0, String::new())
            }
        };
        let stderr = String::new();
        Ok(CmdOutput {
            status,
            stdout,
            stderr,
        })
    }
    fn read_host(&self, _abs: &str) -> Result<Option<String>, SysError> {
        Ok(None)
    }
    fn host_exists(&self, _abs: &str) -> bool {
        false
    }
}

const USERS: Names = &[("root", 0), ("fort", 990), ("openshell", 991)];
const ALL: Names = &[
    ("root", 0),
    ("fort", 998),
    ("openshell", 999),
    ("fort-icp", 997),
];

#[test]
fn named_groups_not_primary_groups_own_paths() {
    // contract: SEC-005
    let ids = resolve_ids(&Host(USERS, ALL, Mutex::default()))
        .unwrap()
        .unwrap();
    assert_eq!(ids.of(User::Fort, Group::Fort), Ids { uid: 990, gid: 998 });
    assert_eq!(ids.of(User::Root, Group::Openshell).gid, 999);
    assert_eq!(ids.owners().fort.gid, 998);
}

#[test]
fn missing_named_group_is_created_not_borrowed() {
    // contract: SEC-005
    let host = Host(
        USERS,
        &[("root", 0), ("openshell", 999), ("fort-icp", 997)],
        Mutex::default(),
    );
    assert_eq!(resolve_ids(&host).unwrap(), None);
    let plan = host::users(&host, false).unwrap();
    let fort = plan.iter().find(|p| p.path == "user fort").unwrap();
    assert_eq!(fort.change, Change::Update { diff: None });
    host::users(&host, true).unwrap();
    assert_eq!(
        *host.2.lock().unwrap(),
        [format!("{} --system fort", bin::GROUPADD)]
    );
}

#[test]
fn new_user_joins_existing_named_group() {
    // contract: SEC-005
    let host = Host(&[("root", 0), ("openshell", 991)], ALL, Mutex::default());
    host::users(&host, true).unwrap();
    let useradd = &host.2.lock().unwrap()[0];
    assert!(useradd.starts_with(bin::USERADD) && useradd.ends_with(" --gid fort fort"));
}
