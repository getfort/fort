#!/bin/sh
# Rebuilds the old- and new-schema databases the store start-up tests copy (M08i1). fortd's
# tests hold no SQL (ARC-009), so the schemas come from the shipped migrations through
# sqlx-cli, with 512-byte pages to keep the files small. Run from the repository root.
set -eu
out=bins/fortd/tests/fixtures
state=crates/fort-store/migrations/state
ledger=crates/fort-store/migrations/ledger
fresh() {
  rm -f "$1"
  sqlite3 "$1" "PRAGMA page_size = 512; PRAGMA auto_vacuum = INCREMENTAL; VACUUM;"
}
at() { # <db file> <migrations> <version>
  sqlx migrate run --source "$2" --target-version "$3" --database-url "sqlite:$1"
}
future() { # marks <db file> as migrated by a newer binary
  sqlite3 "$1" "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (999, 'from the future', 1, x'00', 0);"
}

fresh "$out/state-v4.db" && at "$out/state-v4.db" "$state" 4
fresh "$out/state-v4-broken.db" && at "$out/state-v4-broken.db" "$state" 4
# Migration 5 adds this column, so its ALTER TABLE fails and rolls back.
sqlite3 "$out/state-v4-broken.db" "ALTER TABLE approval_decisions ADD COLUMN policy_apply_id TEXT;"
fresh "$out/state-v999.db" && at "$out/state-v999.db" "$state" 4 && future "$out/state-v999.db"
fresh "$out/ledger-v999.db" && at "$out/ledger-v999.db" "$ledger" 1 && future "$out/ledger-v999.db"
for f in "$out"/*.db; do sqlite3 "$f" "VACUUM;"; done
