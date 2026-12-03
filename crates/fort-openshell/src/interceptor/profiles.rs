//! `SnapshotProviderProfiles` (design/08 §2.5, R20; M10c C4): the gateway's provider-profile
//! catalogue is exactly what fortd's [`ProfileCatalogSource`] holds, converted here so no
//! OpenShell type leaves this crate (ARC-001). Each revision converts once; a catalogue that
//! does not convert serves nothing (fail closed), never a part of itself.

use std::sync::{Arc, Mutex, PoisonError};

use fort_core::provider::{CatalogSnapshot, ProfileCatalogSource};

use crate::pb::openshell::gateway_interceptor::v1::ProviderProfileSnapshot;
use crate::profiles::ConvertError;
use crate::profiles::to_proto::convert;

/// The catalogue as the gateway reads it, cached by revision.
pub(crate) struct ProfileCache {
    source: Arc<dyn ProfileCatalogSource>,
    last: Mutex<Option<ProviderProfileSnapshot>>,
}

impl ProfileCache {
    pub(crate) fn new(source: Arc<dyn ProfileCatalogSource>) -> Self {
        Self {
            source,
            last: Mutex::new(None),
        }
    }

    /// The current catalogue: the cached one while the revision holds, else a fresh conversion.
    pub(crate) fn snapshot(&self) -> Result<ProviderProfileSnapshot, ConvertError> {
        let now = self.source.snapshot();
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(cached) = last.as_ref().filter(|c| c.revision == now.revision) {
            return Ok(cached.clone());
        }
        let fresh = snapshot_of(&now)?;
        *last = Some(fresh.clone());
        Ok(fresh)
    }
}

/// `s` as the gateway's message: every profile converted, or the first error.
pub(crate) fn snapshot_of(s: &CatalogSnapshot) -> Result<ProviderProfileSnapshot, ConvertError> {
    Ok(ProviderProfileSnapshot {
        revision: s.revision.clone(),
        profiles: s.profiles.iter().map(convert).collect::<Result<_, _>>()?,
    })
}

#[cfg(test)]
#[path = "profiles_tests.rs"]
mod tests;
