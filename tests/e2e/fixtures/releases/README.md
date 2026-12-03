# Release fixtures (M18c)

There is no real N−1 release yet, so the `ops` suite uses two stand-ins (#216 `M18c 1a`):

- `older_state_db.py` builds an older-schema `state.db` from the repository's own
  `crates/fort-store/migrations/state/`, all but the last, with sqlx's own `_sqlx_migrations`
  rows (SHA-384 checksums) and `state-rows.sql`'s representative rows. The unmodified shipped
  fortd backs it up and migrates it (OPS-004). `ledger/` has one migration, so its half waits
  for a second.
- `synthetic.toml` sets the synthetic forward chain staging builds (OPS-009, OPS-018).

A real N−1 entry (`n-1.toml`: a tag and its schema versions) replaces the builder once a tag
with an older schema exists; that is on RELEASING.md's list when M20a lands.
