//! The `ops` suite's pure parts: `fort up`'s step lines, the file snapshot and its diff, and the
//! older-schema fixture builder run on the repository's own migrations.

use std::path::Path;
use std::process::Command;

use crate::setup::{diff, normalise_ruleset, parse_tree};
use crate::steps::backup::repack_args;
use crate::steps::install::step_words;
use crate::steps::migrate::{backup_versions, newest_five};
use crate::util::GUARD_TABLE;

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

#[test]
fn up_step_lines_are_read_without_checks_or_parameters() {
    let out = "S01 pass landlock\nS01 FAIL docker: old (overridden)\nS02 api_addr 127.0.0.1 (flag)\n\
               S07 skip /etc/fort/fortd.toml\nS12 skip /etc/openshell/gateway.toml root:root 0600\n\
               S20 create /var/lib/fort/keys/x\nnot a step line\n";
    let words = step_words(out);
    assert_eq!(words.len(), 3);
    assert_eq!(
        words.iter().map(|(_, w)| w.as_str()).collect::<Vec<_>>(),
        ["skip", "skip", "create"]
    );
}

#[test]
fn a_snapshot_diff_names_changed_added_and_removed_paths() {
    let find = "/etc/fort\t1.0\t755\troot:root\n/etc/fort/a\t2.0\t600\tfort:fort\n/etc/fort/b\t3.0\t644\troot:root\n";
    let sums = "aa  /etc/fort/a\nbb  /etc/fort/b\n";
    let a = parse_tree(find, sums);
    assert_eq!(a.len(), 3);
    assert_eq!(a["/etc/fort/a"].0, "aa");
    assert_eq!(a["/etc/fort"].0, "-", "a directory has no hash");
    assert!(diff(&a, &a).is_empty());
    let b = parse_tree(
        &find
            .replace("3.0", "3.5")
            .replace("/etc/fort/a\t", "/etc/fort/c\t"),
        &sums.replace("/etc/fort/a", "/etc/fort/c"),
    );
    let mut changed = diff(&a, &b);
    changed.sort();
    assert_eq!(changed, ["/etc/fort/a", "/etc/fort/b", "/etc/fort/c"]);
}

const CHECK: &str = r#"
import hashlib, os, sqlite3, sys
db, mig = sys.argv[1], sys.argv[2]
files = sorted(f for f in os.listdir(mig) if f.endswith(".sql"))
c = sqlite3.connect(db)
rows = c.execute("SELECT version, description, success, checksum FROM _sqlx_migrations ORDER BY version").fetchall()
assert [r[0] for r in rows] == list(range(1, len(files))), rows
for (v, d, ok, ck), f in zip(rows, files):
    raw = open(os.path.join(mig, f), "rb").read()
    assert ok == 1 and ck == hashlib.sha384(raw).digest(), f
    assert d == f.split("_", 1)[1][:-4].replace("_", " "), (d, f)
for table, key, value in [("projects", "id", "01JE2EOLDERPROJECT00000000"), ("agents", "id", "01JE2EOLDERAGENT0000000000"),
                          ("approvals", "id", "01JE2EOLDERAPPROVAL0000000"), ("api_requests", "request_id", "e2e-older-request")]:
    assert c.execute(f"SELECT count(*) FROM {table} WHERE {key} = ?", (value,)).fetchone()[0] == 1, table
assert c.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
print("ok")
"#;

#[test]
fn the_older_schema_fixture_is_the_repositorys_migrations_but_the_last() {
    let fixtures = root().join("tests/e2e/fixtures/releases");
    let migrations = root().join("crates/fort-store/migrations/state");
    let out = std::env::temp_dir().join(format!("fort-e2e-older-{}.db", std::process::id()));
    let built = Command::new("python3")
        .arg("-I")
        .arg(fixtures.join("older_state_db.py"))
        .arg("--migrations")
        .arg(&migrations)
        .arg("--rows")
        .arg(fixtures.join("state-rows.sql"))
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&built.stdout).unwrap();
    let n = std::fs::read_dir(&migrations).unwrap().count();
    assert_eq!(report["versions"].as_array().unwrap().len(), n - 1);
    let checked = Command::new("python3")
        .args(["-I", "-c", CHECK])
        .arg(&out)
        .arg(&migrations)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&checked.stdout).trim(),
        "ok",
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", out.display()));
    }
}

#[test]
fn the_builder_refuses_too_few_migrations() {
    let dir = std::env::temp_dir().join(format!("fort-e2e-one-mig-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("0001_initial.sql"),
        "CREATE TABLE schema_meta (key TEXT, value TEXT);\n",
    )
    .unwrap();
    let fixtures = root().join("tests/e2e/fixtures/releases");
    let built = Command::new("python3")
        .arg("-I")
        .arg(fixtures.join("older_state_db.py"))
        .arg("--migrations")
        .arg(&dir)
        .arg("--rows")
        .arg(fixtures.join("state-rows.sql"))
        .arg("--out")
        .arg(dir.join("out.db"))
        .output()
        .unwrap();
    assert!(!built.status.success());
    assert!(String::from_utf8_lossy(&built.stderr).contains("fewer than two"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_corrupt_copy_is_repacked_the_way_fort_packs_once() {
    // `backup/create.rs`: `tar --zstd -cf <archive> -C <files> .`; no member list is passed
    // back, so no directory is archived twice.
    assert_eq!(
        repack_args("/r/copy.tar.zst", "/r/x"),
        ["--zstd", "-cf", "/r/copy.tar.zst", "-C", "/r/x", "."]
    );
}

#[test]
fn the_harness_checkout_is_not_a_change_of_the_install() {
    // contract: OPS-005
    use crate::steps::install::outside;
    let changed = [
        "/opt/fort-src/target/e2e/run/steps.jsonl".to_owned(),
        "/opt/fort-src".to_owned(),
        "/opt/fort/current".to_owned(),
        "/opt/fort-srcx/a".to_owned(),
    ];
    assert_eq!(
        outside(&changed, std::path::Path::new("/opt/fort-src")),
        ["/opt/fort/current", "/opt/fort-srcx/a"]
    );
}

/// A ruleset as `nft list ruleset` prints it; `@GUARD@` is the harness's own table's name.
const RULESET: &str = "table inet fort {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname != \"lo\" tcp dport { 7444, 7450 } counter packets 12 bytes 840 drop
	}
	set seen {
		type ipv4_addr
		flags dynamic,timeout
		elements = { 10.0.0.1 timeout 1m expires 31s, 10.0.0.2 timeout 1m expires 2s }
	}
	set fixed {
		type inet_service
		elements = { 22, 7443 }
	}
}
table inet @GUARD@ {
	set guarded_cgroups {
		type cgroupsv2
		elements = { 1234 }
	}
}
table ip filter {
	chain DOCKER {
		counter packets 7 bytes 400 jump DOCKER-USER
		quota over 10 mbytes used 2 mbytes accept
	}
}
";

#[test]
fn a_firewall_snapshot_leaves_out_counters_dynamic_elements_and_the_harness_table() {
    let ruleset = RULESET.replace("@GUARD@", GUARD_TABLE);
    let base = normalise_ruleset(&ruleset);
    // Traffic, countdowns, dynamic elements and the harness's cgroups change nothing.
    let busier = ruleset
        .replace("packets 12 bytes 840", "packets 900 bytes 64000")
        .replace("packets 7 bytes 400", "packets 70 bytes 9000")
        .replace("expires 31s", "expires 4s")
        .replace(
            "10.0.0.2 timeout 1m expires 2s",
            "10.0.0.9 timeout 1m expires 59s",
        )
        .replace("used 2 mbytes", "used 9 mbytes")
        .replace("elements = { 1234 }", "elements = { 1234, 5678 }");
    assert_eq!(normalise_ruleset(&busier), base);
    assert!(!base.contains(GUARD_TABLE) && !base.contains("packets") && !base.contains("expires"));
    // The configuration itself is kept: a changed rule or a static element is a change.
    assert!(base.contains("tcp dport { 7444, 7450 } counter drop"));
    assert!(base.contains("elements = { 22, 7443 }"));
    assert_ne!(
        normalise_ruleset(&ruleset.replace("7450 }", "7451 }")),
        base
    );
    assert_ne!(
        normalise_ruleset(&ruleset.replace("22, 7443", "22, 8443")),
        base
    );
}

#[test]
fn retention_means_the_newest_five_versions() {
    assert_eq!(newest_five(13), [8, 9, 10, 11, 12]);
    let names: Vec<String> = [
        "state-8-20261109T1.db",
        "state-12-20261109T5.db",
        "state-10-20261109T3.db",
        "state-9-20261109T2.db",
        "state-11-20261109T4.db",
        "ledger-6-20261109T5.db",
        "statex-1-x.db",
    ]
    .map(str::to_owned)
    .to_vec();
    assert_eq!(backup_versions(&names, "state"), newest_five(13));
    assert_eq!(backup_versions(&names, "ledger"), [6]);
    // The final backup plus four stale ones is not the newest five.
    let stale: Vec<String> = [
        "state-5-a.db",
        "state-6-b.db",
        "state-7-c.db",
        "state-8-d.db",
        "state-12-e.db",
    ]
    .map(str::to_owned)
    .to_vec();
    assert_ne!(backup_versions(&stale, "state"), newest_five(13));
}
