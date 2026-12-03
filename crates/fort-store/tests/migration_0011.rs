//! M08h5: the apply step-up table gains one nullable column; existing rows read back unchanged.
#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "test-only schema inspection"
)]
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

static STATE: Migrator = sqlx::migrate!("migrations/state");

const ROW: &str = "INSERT INTO apply_step_ups (id, purpose, challenger_id, principal_id, \
    bundle_hash, widening_digest, summary_json, binding_digest, nonce, state, created_at, \
    expires_at) VALUES ('c1', 'preapprove', 'sa', 'u1', zeroblob(32), zeroblob(32), '{}', \
    zeroblob(32), 'n', 'waiting', 1, 1000)";

// contract: ARC-011, ARC-013, AUTH-019
#[tokio::test]
async fn arc_011_apply_step_up_local_epoch_is_additive() {
    let p = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .in_memory(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
    STATE.run_to(10, &p).await.unwrap();
    sqlx::query("INSERT INTO principals(id,kind,oidc_iss,oidc_sub,created_at,created_by) VALUES('u1','user','https://idp.example','alice',1,'system')")
        .execute(&p)
        .await
        .unwrap();
    sqlx::query(ROW).execute(&p).await.unwrap();
    STATE.run(&p).await.unwrap();
    // The old row reads back with no epoch and its method unchanged.
    let (method, epoch): (String, Option<i64>) =
        sqlx::query_as("SELECT method, local_credential_epoch FROM apply_step_ups WHERE id = 'c1'")
            .fetch_one(&p)
            .await
            .unwrap();
    assert_eq!((method.as_str(), epoch), ("oidc_device", None));
    // The column takes a positive epoch and refuses zero and a negative one.
    for ok in [1_i64, 7] {
        sqlx::query("UPDATE apply_step_ups SET local_credential_epoch = ?1 WHERE id = 'c1'")
            .bind(ok)
            .execute(&p)
            .await
            .unwrap();
    }
    for bad in [0_i64, -1] {
        assert!(
            sqlx::query("UPDATE apply_step_ups SET local_credential_epoch = ?1 WHERE id = 'c1'")
                .bind(bad)
                .execute(&p)
                .await
                .is_err(),
            "epoch {bad}"
        );
    }
}
