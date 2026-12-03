//! Fort's SQLite files read and changed from the host with Python's `sqlite3` (stdlib), never
//! through the product: read-only queries, one transaction of edits under the fortd hold, and an
//! external `BEGIN EXCLUSIVE` held open (OPS-012).

use std::io::Write as _;
use std::process::{Child, Command, Stdio};

use serde_json::{Value, json};

use crate::util::{Context as _, Res, ensure};

/// `state.db` on an install.
pub const STATE_DB: &str = "/var/lib/fort/state.db";
/// `ledger.db` on an install.
pub const LEDGER_DB: &str = "/var/lib/fort/ledger.db";

const QUERY: &str = r#"
import json, sqlite3, sys
db, sql, params = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
c.row_factory = sqlite3.Row
rows = [{k: (r[k].hex() if isinstance(r[k], bytes) else r[k]) for k in r.keys()} for r in c.execute(sql, params)]
print(json.dumps(rows))
"#;

const EDIT: &str = r#"
import json, sqlite3, sys
db, stmts = sys.argv[1], json.loads(sys.argv[2])
c = sqlite3.connect(db, isolation_level=None)
c.execute("PRAGMA foreign_keys = ON")
c.execute("BEGIN IMMEDIATE")
try:
    n = [c.execute(s, p).rowcount for s, p in stmts]
    c.execute("COMMIT")
except Exception as e:
    c.execute("ROLLBACK")
    print(json.dumps({"error": str(e)}))
    sys.exit(1)
print(json.dumps({"changed": n}))
"#;

const EXCLUSIVE: &str = r#"
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], isolation_level=None, timeout=30)
c.execute("BEGIN EXCLUSIVE")
print("locked", flush=True)
sys.stdin.read()
c.execute("ROLLBACK")
"#;

/// The rows of a read-only `sql` with positional `params`; blobs as hex.
pub fn query(db: &str, sql: &str, params: &Value) -> Res<Vec<Value>> {
    let out = crate::util::run(
        "python3",
        &["-I", "-c", QUERY, db, sql, &params.to_string()],
    )?;
    ensure(
        out.status.success(),
        format!(
            "query {db}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    )?;
    let v: Value = serde_json::from_slice(&out.stdout).ctx("query output")?;
    Ok(v.as_array().cloned().unwrap_or_default())
}

/// One column of the first row, as text.
pub fn scalar(db: &str, sql: &str, params: &Value) -> Res<String> {
    let rows = query(db, sql, params)?;
    let row = rows
        .first()
        .and_then(Value::as_object)
        .ctx(&format!("no row for {sql}"))?;
    Ok(row
        .values()
        .next()
        .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
        .unwrap_or_default())
}

/// Runs `stmts` (`(sql, params)`) in one transaction with foreign keys on; the rows each
/// changed. A refused statement rolls everything back and fails.
pub fn edit(db: &str, stmts: &[(&str, Value)]) -> Res<Vec<u64>> {
    let list: Vec<Value> = stmts.iter().map(|(s, p)| json!([s, p])).collect();
    let out = crate::util::run(
        "python3",
        &["-I", "-c", EDIT, db, &Value::Array(list).to_string()],
    )?;
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    ensure(out.status.success(), format!("edit {db}: {}", v["error"]))?;
    Ok(v["changed"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .collect())
}

/// An external `BEGIN EXCLUSIVE` on `db`, held until dropped.
pub struct Exclusive {
    child: Child,
}

impl Exclusive {
    /// Takes the lock and waits until it is held.
    pub fn take(db: &str) -> Res<Self> {
        let mut child = Command::new("python3")
            .args(["-I", "-c", EXCLUSIVE, db])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .ctx("python3")?;
        let mut line = String::new();
        let out = child.stdout.take().ctx("stdout")?;
        std::io::BufRead::read_line(&mut std::io::BufReader::new(out), &mut line).ctx("lock")?;
        ensure(
            line.trim() == "locked",
            format!("BEGIN EXCLUSIVE on {db} failed"),
        )?;
        Ok(Self { child })
    }

    /// Releases the lock.
    pub fn release(mut self) -> Res<()> {
        drop(self.child.stdin.take());
        self.child.wait().ctx("unlock").map(drop)
    }
}

impl Drop for Exclusive {
    fn drop(&mut self) {
        if let Some(mut stdin) = self.child.stdin.take() {
            let _ = stdin.write_all(b"");
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
