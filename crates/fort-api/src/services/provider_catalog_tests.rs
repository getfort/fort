use std::collections::BTreeSet;

use fort_core::ProjectId;
use fort_core::policy_ir::{EnvName, HostPattern};
use fort_core::provider::{
    CredentialMode, ProfileCatalogSource, ProfileError, ProviderEnv, ProviderId, ProviderKind,
    ProviderName, ProviderParams, ProviderProfiles, ProviderRecord, ProviderStatus,
    RenderedProfile,
};
use fort_core::toolhost::HostOrNet;
use sha2::{Digest, Sha256};
use ulid::Ulid;

use super::{Catalog, CatalogError};

/// Renders `arc-<name>` with a body naming the record, so a changed record changes the hash.
struct Names;

fn rendered(id: &str, body: &str) -> RenderedProfile {
    let yaml = format!("id: \"{id}\"\n{body}\n");
    RenderedProfile {
        id: id.to_owned(),
        sha256: Sha256::digest(yaml.as_bytes()).into(),
        yaml,
    }
}

impl ProviderProfiles for Names {
    fn render(&self, p: &ProviderRecord) -> Result<RenderedProfile, ProfileError> {
        let body = format!("# {} {}", p.name.as_str(), p.template_version);
        Ok(rendered(&format!("arc-{}", p.name.as_str()), &body))
    }

    fn endpoints(&self, _: &ProviderRecord) -> Vec<HostOrNet> {
        Vec::new()
    }

    fn shipped_hosts(&self) -> Vec<(ProviderKind, HostPattern)> {
        Vec::new()
    }

    fn shipped_env_names(&self) -> BTreeSet<EnvName> {
        BTreeSet::new()
    }
}

fn sentinel() -> RenderedProfile {
    rendered("arc-fort-probe-sentinel", "# sentinel")
}

fn record(n: u128, name: &str) -> ProviderRecord {
    let mut p = ProviderRecord {
        id: ProviderId::from_ulid(Ulid(n)),
        project_id: ProjectId::from_ulid(Ulid(1)),
        name: ProviderName::new(name).unwrap(),
        kind: ProviderKind::Openai,
        mode: CredentialMode::ApiKey,
        params: ProviderParams::Openai {},
        template_version: 1,
        profile_id: String::new(),
        profile_sha256: [0; 32],
        env: ProviderEnv::default(),
        status: ProviderStatus::Ready {},
    };
    let r = Names.render(&p).unwrap();
    (p.profile_id, p.profile_sha256) = (r.id, r.sha256);
    p
}

/// The sentinel is always served, so an install with no provider still has a catalogue
/// (design/08 §2.5, §9 #11).
#[test]
fn prv_catalog_always_serves_the_sentinel() {
    let c = Catalog::build(&[], &Names, sentinel()).unwrap();
    assert_eq!(c.ids(), ["arc-fort-probe-sentinel"]);
    assert_eq!(c.sentinel_id(), "arc-fort-probe-sentinel");
}

/// Every row, `deleting` too, sorted by id with the sentinel; a change publishes a new
/// revision, and the same set gives the same revision.
#[test]
fn prv_catalog_revision_tracks_the_set() {
    let mut deleting = record(2, "beta");
    deleting.status = ProviderStatus::Deleting {};
    let rows = [record(1, "alpha"), deleting];
    let c = Catalog::build(&rows, &Names, sentinel()).unwrap();
    assert_eq!(
        c.ids(),
        ["arc-alpha", "arc-beta", "arc-fort-probe-sentinel"]
    );
    let r1 = c.snapshot().revision;
    assert_eq!(r1.len(), 64);
    let again = Catalog::build(&rows, &Names, sentinel()).unwrap();
    assert_eq!(again.snapshot().revision, r1);
    c.with(rendered("arc-gamma", "# gamma")).unwrap();
    let r2 = c.snapshot().revision;
    assert_ne!(r2, r1);
    c.without("arc-gamma");
    assert_eq!(c.snapshot().revision, r1);
    c.without("arc-unknown");
    assert_eq!(c.snapshot().revision, r1);
}

/// §6.2: a stored hash the template no longer renders refuses the build (fortd does not start).
#[test]
fn prv_catalog_drift_refuses() {
    let mut p = record(1, "alpha");
    p.profile_sha256 = [9; 32];
    let built = Catalog::build(std::slice::from_ref(&p), &Names, sentinel());
    assert!(matches!(built, Err(CatalogError::Drift { provider }) if provider == p.id));
}

/// C6: no profile may take the sentinel's id, from a row or from the service.
#[test]
fn prv_catalog_sentinel_id_reserved() {
    let mut p = record(1, "fort-probe-sentinel");
    p.name = ProviderName::new("fort-probe-sentinel").unwrap();
    let built = Catalog::build(std::slice::from_ref(&p), &Names, sentinel());
    assert!(matches!(built, Err(CatalogError::Reserved)));
    let c = Catalog::build(&[], &Names, sentinel()).unwrap();
    let clash = rendered("arc-fort-probe-sentinel", "# a provider");
    assert_eq!(c.with(clash), Err(CatalogError::Reserved));
    assert_eq!(c.snapshot().profiles, [sentinel()]);
}
