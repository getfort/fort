//! The provider-profile catalogue (design/08 §2.5, §6.2; M10c C4): one rendered profile per
//! registered provider plus the fixed sentinel, held as core types only (ARC-001), and handed to
//! the interceptor as a [`ProfileCatalogSource`]. It is rebuilt at start from every row and
//! changed by the provider service; a profile leaves it only once OpenShell has no provider of
//! that type.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, PoisonError, RwLock};

use fort_core::provider::{
    CatalogSnapshot, ProfileCatalogSource, ProfileError, ProviderId, ProviderProfiles,
    ProviderRecord, RenderedProfile,
};
use sha2::{Digest, Sha256};

/// Why the catalogue cannot hold a profile.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CatalogError {
    /// A stored provider's template now renders another profile (§6.2): fortd does not start.
    #[error("provider {provider}: its profile no longer matches its template")]
    Drift {
        /// The provider.
        provider: ProviderId,
    },
    /// A profile would take the sentinel's id (C6).
    #[error("the profile id is reserved")]
    Reserved,
    /// A stored provider does not render.
    #[error("provider {provider}: {error}")]
    Render {
        /// The provider.
        provider: ProviderId,
        /// Why.
        error: ProfileError,
    },
}

/// The served catalogue.
pub struct Catalog {
    sentinel: RenderedProfile,
    profiles: RwLock<BTreeMap<String, RenderedProfile>>,
    current: RwLock<Arc<CatalogSnapshot>>,
}

impl Catalog {
    /// The catalogue of `rows`, re-rendered with `templates`. Every row counts, `deleting` ones
    /// too: their OpenShell provider may still exist, and the catalogue must keep its type.
    pub fn build(
        rows: &[ProviderRecord],
        templates: &dyn ProviderProfiles,
        sentinel: RenderedProfile,
    ) -> Result<Self, CatalogError> {
        let mut profiles = BTreeMap::new();
        for p in rows {
            let rendered = templates.render(p).map_err(|error| CatalogError::Render {
                provider: p.id,
                error,
            })?;
            if rendered.sha256 != p.profile_sha256 || rendered.id != p.profile_id {
                return Err(CatalogError::Drift { provider: p.id });
            }
            if rendered.id == sentinel.id {
                return Err(CatalogError::Reserved);
            }
            profiles.insert(rendered.id.clone(), rendered);
        }
        let current = Arc::new(snapshot(&profiles, &sentinel));
        Ok(Self {
            sentinel,
            profiles: RwLock::new(profiles),
            current: RwLock::new(current),
        })
    }

    /// The sentinel's id: no provider may render it.
    pub fn sentinel_id(&self) -> &str {
        &self.sentinel.id
    }

    /// Adds or replaces `p`, publishing a new revision.
    pub fn with(&self, p: RenderedProfile) -> Result<(), CatalogError> {
        if p.id == self.sentinel.id {
            return Err(CatalogError::Reserved);
        }
        self.change(|m| {
            m.insert(p.id.clone(), p);
        });
        Ok(())
    }

    /// Removes the profile `id`, publishing a new revision; an unknown id changes nothing.
    pub fn without(&self, id: &str) {
        self.change(|m| {
            m.remove(id);
        });
    }

    /// The profile ids served now, the sentinel included.
    pub fn ids(&self) -> Vec<String> {
        self.snapshot().profiles.into_iter().map(|p| p.id).collect()
    }

    fn change(&self, f: impl FnOnce(&mut BTreeMap<String, RenderedProfile>)) {
        let mut profiles = self
            .profiles
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        f(&mut profiles);
        let next = Arc::new(snapshot(&profiles, &self.sentinel));
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = next;
    }
}

impl ProfileCatalogSource for Catalog {
    fn snapshot(&self) -> CatalogSnapshot {
        let now = self.current.read().unwrap_or_else(PoisonError::into_inner);
        CatalogSnapshot::clone(&now)
    }
}

/// Every profile and the sentinel, sorted by id, with the revision: the hex SHA-256 of the JCS
/// of the sorted `[[id, hex sha256], …]` list (§2.5).
fn snapshot(
    profiles: &BTreeMap<String, RenderedProfile>,
    sentinel: &RenderedProfile,
) -> CatalogSnapshot {
    let mut all: Vec<RenderedProfile> = profiles.values().cloned().collect();
    all.push(sentinel.clone());
    all.sort_by(|a, b| a.id.cmp(&b.id));
    let list: Vec<[String; 2]> = all.iter().map(|p| [p.id.clone(), hex(&p.sha256)]).collect();
    // Strings in arrays always serialize, so the JCS of `list` cannot fail.
    let jcs = serde_jcs::to_vec(&list).unwrap_or_default();
    CatalogSnapshot {
        revision: hex(&Sha256::digest(&jcs)),
        profiles: all,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[cfg(test)]
#[path = "provider_catalog_tests.rs"]
mod tests;
