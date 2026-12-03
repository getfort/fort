use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fort_core::provider::{CatalogSnapshot, ProfileCatalogSource, RenderedProfile};

use super::ProfileCache;
use crate::profiles::sentinel::sentinel;

/// A catalogue the test sets, counting reads.
struct Source {
    now: Mutex<CatalogSnapshot>,
    reads: AtomicUsize,
}

impl Source {
    fn new(revision: &str, profiles: Vec<RenderedProfile>) -> Arc<Self> {
        Arc::new(Self {
            now: Mutex::new(CatalogSnapshot {
                revision: revision.to_owned(),
                profiles,
            }),
            reads: AtomicUsize::new(0),
        })
    }

    fn set(&self, revision: &str, profiles: Vec<RenderedProfile>) {
        *self.now.lock().unwrap() = CatalogSnapshot {
            revision: revision.to_owned(),
            profiles,
        };
    }
}

impl ProfileCatalogSource for Source {
    fn snapshot(&self) -> CatalogSnapshot {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.now.lock().unwrap().clone()
    }
}

/// A rendered profile with a key the converter does not know.
fn unconvertible() -> RenderedProfile {
    let mut p = sentinel();
    p.id = "arc-proj-broken".to_owned();
    p.yaml = p
        .yaml
        .replace("arc-fort-probe-sentinel", "arc-proj-broken")
        .replace("binaries: []", "binaries: []\nsurprise: true");
    p
}

#[test]
fn snapshot_serves_the_source_and_reconverts_on_a_new_revision() {
    let source = Source::new("r1", vec![sentinel()]);
    let cache = ProfileCache::new(source.clone());
    let first = cache.snapshot().unwrap();
    assert_eq!(first.revision, "r1");
    let ids: Vec<_> = first.profiles.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, ["arc-fort-probe-sentinel"]);
    assert_eq!(cache.snapshot().unwrap(), first);
    let mut other = sentinel();
    other.id = "arc-proj-anthropic".to_owned();
    other.yaml = other
        .yaml
        .replace("arc-fort-probe-sentinel", "arc-proj-anthropic");
    source.set("r2", vec![other, sentinel()]);
    let second = cache.snapshot().unwrap();
    assert_eq!(second.revision, "r2");
    assert_eq!(second.profiles.len(), 2);
    assert_eq!(source.reads.load(Ordering::Relaxed), 3);
}

/// Fail closed: one profile that does not convert serves nothing, never the rest.
#[test]
fn snapshot_refuses_a_catalogue_that_does_not_convert() {
    let source = Source::new("r1", vec![sentinel(), unconvertible()]);
    let cache = ProfileCache::new(source.clone());
    assert!(cache.snapshot().is_err());
    source.set("r2", vec![sentinel()]);
    assert_eq!(cache.snapshot().unwrap().profiles.len(), 1);
}
