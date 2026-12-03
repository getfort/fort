#!/usr/bin/env python3
"""The older-schema state.db fixture (M18c, OPS-004): Python stdlib only.

  older_state_db.py --migrations <dir> --rows <state-rows.sql> --out <file> [--live <state.db>]

Builds a new SQLite file in WAL mode from every migration in <dir> but the last, each in its own
transaction, with `_sqlx_migrations` as sqlx-sqlite 0.9.0 creates it and one row per applied
file (checksum = SHA-384 of the file's bytes, as sqlx-core 0.9.0's `checksum_with` with no
ignored characters). Then it runs <rows> and copies the live install's `schema_meta` rows, so
the fixture belongs to this install. Prints {"versions", "seeded", "keys"} as JSON.
Refuses fewer than two migrations: the case would silently test nothing.
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import time

SQLX = """CREATE TABLE IF NOT EXISTS _sqlx_migrations (
    version BIGINT PRIMARY KEY,
    description TEXT NOT NULL,
    installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    success BOOLEAN NOT NULL,
    checksum BLOB NOT NULL,
    execution_time BIGINT NOT NULL
)"""
NAME = re.compile(r"^(\d+)_(.+)\.sql$")
SEEDED = re.compile(r"^-- seeded: (\w+) (\w+) (.+)$", re.M)


def migrations(directory):
    found = []
    for name in os.listdir(directory):
        m = NAME.match(name)
        if m:
            found.append((int(m.group(1)), m.group(2).replace("_", " "), os.path.join(directory, name)))
    return sorted(found)


def build(directory, rows_path, out, live=None):
    files = migrations(directory)
    if len(files) < 2:
        raise SystemExit("fewer than two migrations: an older schema would test nothing")
    if os.path.exists(out):
        raise SystemExit(f"{out} exists")
    db = sqlite3.connect(out, isolation_level=None)
    db.execute("PRAGMA journal_mode = WAL")
    db.execute(SQLX)
    applied = []
    for version, description, path in files[:-1]:
        with open(path, "rb") as f:
            raw = f.read()
        if raw.startswith(b"-- no-transaction"):
            raise SystemExit(f"{path}: no-transaction migrations are not supported")
        db.execute("BEGIN")
        for statement in split(raw.decode("utf-8")):
            db.execute(statement)
        db.execute("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) "
                   "VALUES (?, ?, 1, ?, 0)", (version, description, hashlib.sha384(raw).digest()))
        db.execute("COMMIT")
        applied.append(version)
    with open(rows_path, encoding="utf-8") as f:
        rows = f.read().replace("${NOW}", str(int(time.time() * 1000)))
    db.execute("BEGIN")
    for statement in split(rows):
        db.execute(statement)
    if live:
        src = sqlite3.connect(f"file:{live}?mode=ro", uri=True)
        for key, value in src.execute("SELECT key, value FROM schema_meta"):
            db.execute("INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?, ?)", (key, value))
        src.close()
    db.execute("COMMIT")
    db.close()
    seeded, keys = {}, {}
    for table, key, value in SEEDED.findall(rows):
        seeded.setdefault(table, []).append(value)
        keys[table] = key
    return {"versions": applied, "seeded": seeded, "keys": keys}


def split(sql):
    """Statements one by one (sqlite3.complete_statement), comments kept with them."""
    out, buf = [], ""
    for line in sql.splitlines(keepends=True):
        buf += line
        if sqlite3.complete_statement(buf):
            if buf.strip() and not all(l.strip().startswith("--") or not l.strip() for l in buf.splitlines()):
                out.append(buf)
            buf = ""
    if buf.strip() and not all(l.strip().startswith("--") or not l.strip() for l in buf.splitlines()):
        raise SystemExit("an unterminated statement")
    return out


def main(argv):
    p = argparse.ArgumentParser()
    p.add_argument("--migrations", required=True)
    p.add_argument("--rows", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--live")
    a = p.parse_args(argv)
    print(json.dumps(build(a.migrations, a.rows, a.out, a.live)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
