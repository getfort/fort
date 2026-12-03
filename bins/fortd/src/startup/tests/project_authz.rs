//! A project created or removed through fortd rebuilds the authorisation set (SPA-487,
//! design/05 §2.12, §2.13): the first admin reads the project it just made (the VM's failure),
//! and a removal fortd's own reconciler completes drops a project-scoped viewer.

use std::time::Duration;

use fort_proto::v1::project_service_client::ProjectServiceClient;
use fort_proto::v1::{CreateProjectRequest, GetProjectRequest};
use fort_testkit::idp::FakeIdp;
use tonic::Code;
use tonic::transport::Channel;
use ulid::Ulid;

use super::approved::Human;
use super::oidc::{accepted, now_s, with_issuer};
use super::support::stop;
use super::{api, calls, seed, tools};

/// A request carrying `token` as the bearer.
fn bearer<T>(msg: T, token: &str) -> tonic::Request<T> {
    let mut req = tonic::Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    req
}

/// `GetProject name` over `ch`, as `token` when given.
async fn get_project(ch: &Channel, token: Option<&str>, name: &str) -> Result<(), tonic::Status> {
    let msg = GetProjectRequest {
        project: name.to_owned(),
    };
    let req = match token {
        Some(t) => bearer(msg, t),
        None => tonic::Request::new(msg),
    };
    ProjectServiceClient::new(ch.clone())
        .get_project(req)
        .await
        .map(drop)
}

/// `sub` signs in at `idp`; its token and principal id.
async fn sign_in(idp: &FakeIdp, ch: &Channel, sub: &str) -> (String, String) {
    let token = idp.mint(&idp.valid_claims(sub, now_s())).unwrap();
    let id = accepted(ch, &token, Duration::from_secs(5))
        .await
        .unwrap_or_else(|| panic!("{sub}'s token refused"));
    (token, id)
}

/// A bundle declaring only project `keep`, built as `seed::source_tar` builds its own.
fn keep_tar() -> Vec<u8> {
    let dir = std::env::temp_dir().join(format!(
        "fortd-keep-{}-{}",
        std::process::id(),
        Ulid::generate()
    ));
    let files = [
        ("fort.yaml", "kind: Bundle\nschema_version: 1\n"),
        ("projects/keep/project.yaml", "kind: Project\nname: keep\n"),
    ];
    for (path, body) in files {
        let p = dir.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    let out =
        fort_warden_policy::canonical_bundle(&fort_warden_policy::BundleSource::Dir(dir.clone()));
    std::fs::remove_dir_all(&dir).unwrap();
    out.unwrap().tar
}

/// Polls `f` every 250 ms for up to `within`; true once it holds.
async fn eventually<F: AsyncFnMut() -> bool>(within: Duration, mut f: F) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if f().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

// contract: RBAC-002
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_admin_creates_and_reads_a_project() {
    let idp = FakeIdp::start().await.unwrap();
    let install = with_issuer(&idp).await;
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let ca = std::fs::read_to_string(install.path("tls/ca.pem")).unwrap();
    let ch = api::tls(running.cfg.api.listen, &ca).await;
    // `root` holds admin at global, as `bootstrap-admin` did on the VM.
    let (root, root_id) = sign_in(&idp, &ch, "root").await;
    let admin = api::admin(&running.cfg.api.admin_socket).await;
    api::bind_global(&admin, "admin", &root_id).await.unwrap();
    let create = CreateProjectRequest {
        name: "smoke".to_owned(),
        request_id: calls::rid(),
    };
    let made = ProjectServiceClient::new(ch.clone())
        .create_project(bearer(create, &root))
        .await;
    made.unwrap();
    // On the VM this answered `permission denied` until a restart.
    get_project(&ch, Some(&root), "smoke").await.unwrap();
    stop(running).await;
}

// contract: RBAC-002
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completed_removal_through_fortds_reconciler_denies_a_project_viewer() {
    // design/05 §2.12: a binding to a deleted project matches nothing. The reconciler runs on
    // the deps `serve.rs` assembles, so this fails if it is given the bare store.
    let idp = FakeIdp::start().await.unwrap();
    let mut install = with_issuer(&idp).await;
    tools::fast_resync(&mut install);
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let ca = std::fs::read_to_string(install.path("tls/ca.pem")).unwrap();
    let tls = api::tls(running.cfg.api.listen, &ca).await;
    let admin = api::admin(&running.cfg.api.admin_socket).await;
    sign_in(&idp, &tls, "root").await;
    let (carol, carol_id) = sign_in(&idp, &tls, "carol").await;

    // Project `acme` with agent `bot`; then carol is a viewer on acme (an identity change, so
    // its rebuild has acme in the set whatever the create path does).
    let human = Human::sign_in(&idp, &install, &running).await;
    let applied = human.apply(&admin, seed::source_tar(""), "").await.unwrap();
    let agents = calls::agents(&admin).await.unwrap();
    let bot = agents.iter().find(|a| a.name == "bot").unwrap();
    let scope = format!("project:{}", bot.project_id);
    api::bind(&admin, "viewer", &scope, &carol_id)
        .await
        .unwrap();

    // Her read of bot's ledger is allowed once the apply's entry is written (the outbox
    // drains asynchronously, so an early read can be NOT_FOUND).
    let allowed = eventually(
        Duration::from_secs(15),
        async || match api::query_agent_ledger(&tls, &carol, &bot.id).await {
            Ok(()) => true,
            Err(st) if st.code() == Code::PermissionDenied => panic!("denied before: {st:?}"),
            Err(_) => false,
        },
    )
    .await;
    assert!(allowed, "carol never read bot's ledger");

    // acme and bot become absent; the reconciler deletes bot, then acme (`set_state(Deleted)`).
    let hash = applied.bundle_hash;
    human
        .apply_with(&admin, keep_tar(), &hash, true)
        .await
        .unwrap();
    let gone = eventually(Duration::from_mins(1), async || {
        let missing = get_project(&admin, None, "acme").await;
        missing.is_err_and(|st| st.code() == Code::NotFound)
    })
    .await;
    assert!(gone, "the reconciler never finished removing acme");
    let denied = eventually(Duration::from_secs(10), async || {
        let read = api::query_agent_ledger(&tls, &carol, &bot.id).await;
        read.is_err_and(|st| st.code() == Code::PermissionDenied)
    })
    .await;
    assert!(
        denied,
        "carol's binding to the removed acme still reads its agent's ledger"
    );
    stop(running).await;
}

/// Turns on a checkpoint after every entry and every second, so a stream has one at once.
fn quick_checkpoints(install: &mut super::support::Install) {
    let ledger = install
        .table
        .entry("ledger")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .unwrap();
    ledger.insert("checkpoint_every_entries".into(), toml::Value::Integer(1));
    ledger.insert("checkpoint_every_secs".into(), toml::Value::Integer(1));
}

/// Whether `ch`/`token` reads agent `bot`'s signed checkpoint and a valid, non-empty range.
async fn reads_stream(ch: &Channel, token: &str, bot: &str) -> Result<(), tonic::Status> {
    let cp = api::get_checkpoint(ch, token, bot).await?;
    assert!(!cp.checkpoint_json.is_empty() && !cp.signature.is_empty());
    let report = api::verify_range(ch, token, bot).await?;
    assert!(report.valid && report.entries_checked > 0, "{report:?}");
    Ok(())
}

fn denied(r: &Result<(), tonic::Status>) -> bool {
    r.as_ref()
        .is_err_and(|st| st.code() == Code::PermissionDenied)
}

// contract: RBAC-002
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    reason = "one removal, every ledger call before and after"
)]
async fn removed_projects_stream_calls_follow_the_global_rule() {
    // SPA-491 (owner: 1a, 2a): once a project is removed, a global holder's GetCheckpoint and
    // VerifyRange on its agent's stream work, as QueryLedger and ExportLedger already did; a
    // holder bound to the removed project, or to another project, is still refused; nothing
    // else on the removed objects opens. This checks the wiring (fortd hands the listener the
    // API's own lookup); the cache clear itself is guarded in `project_set_tests.rs`.
    let idp = FakeIdp::start().await.unwrap();
    let mut install = with_issuer(&idp).await;
    tools::fast_resync(&mut install);
    quick_checkpoints(&mut install);
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let ca = std::fs::read_to_string(install.path("tls/ca.pem")).unwrap();
    let tls = api::tls(running.cfg.api.listen, &ca).await;
    let admin = api::admin(&running.cfg.api.admin_socket).await;
    let (root, root_id) = sign_in(&idp, &tls, "root").await;
    let (carol, carol_id) = sign_in(&idp, &tls, "carol").await;
    let (dave, dave_id) = sign_in(&idp, &tls, "dave").await;
    // `root` holds admin at global.
    api::bind_global(&admin, "admin", &root_id).await.unwrap();

    let human = Human::sign_in(&idp, &install, &running).await;
    let applied = human.apply(&admin, seed::source_tar(""), "").await.unwrap();
    let agents = calls::agents(&admin).await.unwrap();
    let bot = agents.iter().find(|a| a.name == "bot").unwrap();
    api::bind(
        &admin,
        "viewer",
        &format!("project:{}", bot.project_id),
        &carol_id,
    )
    .await
    .unwrap();

    // On the live project: root and carol (a viewer there) read a signed checkpoint and a valid
    // range with entries. The apply's entries and a checkpoint arrive asynchronously.
    for (who, token) in [("root", &root), ("carol", &carol)] {
        let ok = eventually(Duration::from_secs(30), async || {
            match reads_stream(&tls, token, &bot.id).await {
                Ok(()) => true,
                Err(st) if st.code() == Code::PermissionDenied => panic!("{who} denied: {st:?}"),
                Err(_) => false,
            }
        })
        .await;
        assert!(ok, "{who} never read the live stream");
    }

    // acme and bot are removed; keep appears. dave is bound to keep (live) afterwards.
    human
        .apply_with(&admin, keep_tar(), &applied.bundle_hash, true)
        .await
        .unwrap();
    let gone = eventually(Duration::from_mins(1), async || {
        let missing = get_project(&admin, None, "acme").await;
        missing.is_err_and(|st| st.code() == Code::NotFound)
    })
    .await;
    assert!(gone, "the reconciler never finished removing acme");
    let keep = project_id(&admin, "keep").await;
    api::bind(&admin, "viewer", &format!("project:{keep}"), &dave_id)
        .await
        .unwrap();

    // The rebuild and the cache clear follow the soft delete, so every check is polled.
    let root_reads = eventually(Duration::from_secs(20), async || {
        reads_stream(&tls, &root, &bot.id).await.is_ok()
    })
    .await;
    assert!(root_reads, "root cannot read the removed project's stream");
    for (who, token) in [("carol", &carol), ("dave", &dave)] {
        let refused = eventually(Duration::from_secs(20), async || {
            let cp = api::get_checkpoint(&tls, token, &bot.id).await.map(drop);
            let range = api::verify_range(&tls, token, &bot.id).await.map(drop);
            denied(&cp) && denied(&range)
        })
        .await;
        assert!(refused, "{who} can still read the removed project's stream");
    }
    // Reach 2(a): the removed agent's own record stays refused for the global admin.
    let record = api::get_agent(&tls, &root, &bot.id).await;
    assert_eq!(
        record.unwrap_err().code(),
        Code::PermissionDenied,
        "GetAgent of a removed agent"
    );
    // Regression checks that already held: the list-scoped calls for a global holder, and a
    // call naming the removed project itself answers not found.
    api::query_agent_ledger(&tls, &root, &bot.id).await.unwrap();
    api::export_agent_ledger(&tls, &root, &bot.id)
        .await
        .unwrap();
    let named = api::query_project_ledger(&tls, &root, "acme").await;
    assert_eq!(named.unwrap_err().code(), Code::NotFound);
    stop(running).await;
}

/// The id of project `name`, over the admin channel.
async fn project_id(ch: &Channel, name: &str) -> String {
    let got = ProjectServiceClient::new(ch.clone())
        .get_project(GetProjectRequest {
            project: name.to_owned(),
        })
        .await
        .unwrap();
    got.into_inner().project.unwrap().id
}
