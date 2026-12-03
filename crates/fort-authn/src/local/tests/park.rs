//! A `LocalAccountRepo` over the fake store that can park one `get_local` after its read, so a
//! test drives a verification's interleaving with a revocation deterministically.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::identity::PrincipalId;
use fort_core::local_auth::LocalUsername;
use fort_store::StoreError;
use fort_store::repos::LocalAccountRepo;
use fort_store::types::*;
use fort_testkit::FakeStore;
use tokio::sync::Semaphore;

/// `(reached, release)`: the parked read adds a permit to `reached`, then waits on `release`.
pub(crate) type Gate = (Arc<Semaphore>, Arc<Semaphore>);

pub(crate) struct Parking {
    pub(crate) inner: Arc<FakeStore>,
    pub(crate) next: Mutex<Option<Gate>>,
    /// Reads to let through before `next` parks one.
    pub(crate) skip: Mutex<usize>,
    /// Parks the next `change_password` after it committed.
    pub(crate) write: Mutex<Option<Gate>>,
}

impl Parking {
    pub(crate) fn new(inner: Arc<FakeStore>) -> Self {
        Self {
            inner,
            next: Mutex::new(None),
            skip: Mutex::new(0),
            write: Mutex::new(None),
        }
    }

    /// Parks the next `change_password` after its commit, before it returns.
    pub(crate) fn park_next_write(&self) -> Gate {
        let gate = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
        *self.write.lock().unwrap() = Some(gate.clone());
        gate
    }

    /// Parks the read after `skip` more reads have passed.
    pub(crate) fn park_after(&self, skip: usize) -> Gate {
        *self.skip.lock().unwrap() = skip;
        self.park_next()
    }

    /// The gate for this read, if it is the one to park.
    fn gate(&self) -> Option<Gate> {
        let mut skip = self.skip.lock().unwrap();
        if *skip > 0 {
            *skip -= 1;
            return None;
        }
        self.next.lock().unwrap().take()
    }

    /// Parks the next `find_local` or `get_local` after it read.
    pub(crate) fn park_next(&self) -> Gate {
        let gate = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
        *self.next.lock().unwrap() = Some(gate.clone());
        gate
    }
}

#[async_trait]
impl LocalAccountRepo for Parking {
    async fn find_local(
        &self,
        org: &OrgId,
        username: &LocalUsername,
    ) -> Result<Option<LocalAccount>, StoreError> {
        let out = self.inner.find_local(org, username).await;
        let gate = self.gate();
        if let Some((reached, release)) = gate {
            reached.add_permits(1);
            release.acquire().await.unwrap().forget();
        }
        out
    }

    async fn get_local(
        &self,
        org: &OrgId,
        principal: &PrincipalId,
    ) -> Result<Option<LocalAccount>, StoreError> {
        let out = self.inner.get_local(org, principal).await;
        let gate = self.gate();
        if let Some((reached, release)) = gate {
            reached.add_permits(1);
            release.acquire().await.unwrap().forget();
        }
        out
    }

    async fn provision_local(&self, u: &NewLocalAccount) -> Result<LocalAccount, StoreError> {
        self.inner.provision_local(u).await
    }

    async fn provision_bootstrap(
        &self,
        u: &NewLocalAccount,
    ) -> Result<BootstrapProvision, StoreError> {
        self.inner.provision_bootstrap(u).await
    }

    async fn activate_delivery(&self, u: &LocalDelivery) -> Result<LocalAccount, StoreError> {
        self.inner.activate_delivery(u).await
    }

    async fn exchange_temporary(
        &self,
        u: &LocalTemporaryExchange,
    ) -> Result<LocalSetupTicket, StoreError> {
        self.inner.exchange_temporary(u).await
    }

    async fn activate_password(
        &self,
        u: &LocalPasswordActivation,
    ) -> Result<LocalAccount, StoreError> {
        self.inner.activate_password(u).await
    }

    async fn change_password(&self, u: &LocalPasswordChange) -> Result<LocalAccount, StoreError> {
        let out = self.inner.change_password(u).await;
        let gate = self.write.lock().unwrap().take();
        if let Some((reached, release)) = gate {
            reached.add_permits(1);
            release.acquire().await.unwrap().forget();
        }
        out
    }

    async fn reset_temporary(&self, u: &LocalTemporaryReset) -> Result<LocalAccount, StoreError> {
        self.inner.reset_temporary(u).await
    }

    async fn revoke_credentials(
        &self,
        u: &LocalCredentialRevocation,
    ) -> Result<LocalAccount, StoreError> {
        self.inner.revoke_credentials(u).await
    }

    async fn attest_person(&self, u: &LocalPersonAttestation) -> Result<LocalAccount, StoreError> {
        self.inner.attest_person(u).await
    }
}
