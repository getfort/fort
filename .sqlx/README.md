# sqlx offline query metadata

`sqlx::query!` macros read these `query-*.json` files when `DATABASE_URL` is unset, so CI builds
without a database (engineering-standards §2, ARC-010). Commit them with the query that needs them.

`cargo xtask check-query-metadata` (part of `cargo xtask check`) checks them live. Every query
macro in `fort-store` has a reviewed owner in `crates/fort-store/query-metadata/`: `state`,
`ledger` or `both`, from the repository handle it actually runs on. The checker migrates a fresh
`state.db` and a fresh `ledger.db` separately and describes each query on its owner only. Any
difference from the committed file fails, as does a missing or extra file, an unowned call or a
source change since the owners were reviewed. It never edits `.sqlx` or the ownership records.

Never take metadata from one database holding both schemas: a query on a state handle that
names a ledger table would describe fine there and fail at run time.

After adding or changing a `query!` anywhere in `fort-store`:

1. Run `cargo xtask check-query-metadata --bootstrap`. It builds fort-store against a scratch
   database holding both schemas, used only so the macros compile without the new metadata. It
   then prints the new `context` for `context.json`, every call with no reviewed owner, and, for
   each owned call with missing or stale metadata, a candidate described on that call's own
   database in `target/query-metadata/query-<hash>.json`. It never passes as a check.
2. Review the owner of every new or moved call against its receiver and callers. Update its
   record in `crates/fort-store/query-metadata/*.json` and the `context` in `context.json`, then
   run `--bootstrap` again until every call is owned.
3. Review each candidate, copy it into `.sqlx/` (or delete the file of a removed query), and
   run `cargo xtask check-query-metadata`; it must pass offline.

A change in how a newer sqlx infers types shows up the same way; run the check whenever sqlx is
bumped.
