//! Providers and their credential refresh (design/08 §2.4): `Create/Update/Delete/ListProviders`,
//! `ConfigureProviderRefresh`, `RotateProviderCredential`, `GetProviderRefreshStatus` and
//! `GetSandboxProviderStatus`, and `LintProviderProfiles`. Refresh outcomes, per-sandbox readiness
//! and lint answers are scripted; by default a refresh is `refreshed`, every receipt `READY`, and
//! the lint finds nothing and keeps `stable_placeholder`. Credentials are stored as sent and never
//! returned (`(openshell.options.v1.secret)`).

use std::collections::{BTreeMap, BTreeSet};

use tonic::Status;

use crate::pb::openshell::datamodel::v1 as dm;
use crate::pb::openshell::v1;

#[derive(Default)]
struct Prov {
    provider: dm::Provider,
    epoch: u64,
    refresh: Option<v1::ProviderCredentialRefreshStatus>,
}

/// Every provider, by `(workspace, name)`, plus scripts.
#[derive(Default)]
pub(crate) struct Providers {
    by_name: BTreeMap<(String, String), Prov>,
    refresh_script: BTreeMap<(String, String), (String, i32, String)>,
    receipt_script: BTreeMap<(String, String, String), v1::ProviderReadinessState>,
    issued: BTreeMap<String, v1::ProviderMutationReceipt>,
    /// `set_lint`: whether the lint drops `stable_placeholder`, and the ids it rejects.
    lint_script: (bool, BTreeSet<String>),
    /// `set_managed_profiles`: the source a gateway says manages some profiles, and their ids.
    managed: (String, BTreeSet<String>),
    next_id: u64,
    next_receipt: u64,
    next_mutation: u64,
}

fn key(ws: &str, name: &str) -> (String, String) {
    (ws.to_owned(), name.to_owned())
}

fn public(p: &dm::Provider) -> dm::Provider {
    dm::Provider {
        credentials: std::collections::HashMap::default(),
        ..p.clone()
    }
}

impl Providers {
    pub fn any_in(&self, ws: &str) -> bool {
        self.by_name.keys().any(|(w, _)| w == ws)
    }

    /// Stores a new provider; the gateway owns its id, workspace and resource version.
    pub fn create(
        &mut self,
        ws: &str,
        mut p: dm::Provider,
    ) -> Result<v1::ProviderResponse, Status> {
        let name = p
            .metadata
            .as_ref()
            .map(|m| m.name.clone())
            .unwrap_or_default();
        if fort_core::provider::ProviderName::new(name.clone()).is_err() {
            return Err(Status::invalid_argument(format!(
                "provider name '{name}' must match ^[a-z][a-z0-9-]{{0,30}}$"
            )));
        }
        let k = key(ws, &name);
        if self.by_name.contains_key(&k) {
            return Err(Status::already_exists(format!(
                "provider '{name}' already exists"
            )));
        }
        self.next_id = self.next_id.saturating_add(1);
        let meta = p.metadata.get_or_insert_with(Default::default);
        meta.id = format!("provider-{}", self.next_id);
        ws.clone_into(&mut meta.workspace);
        meta.resource_version = 1;
        let response = v1::ProviderResponse {
            provider: Some(public(&p)),
            ..Default::default()
        };
        self.by_name.insert(
            k,
            Prov {
                provider: p,
                ..Default::default()
            },
        );
        Ok(response)
    }

    /// One receipt per `(sandbox id, sandbox name)` in `sandboxes` that attaches the provider,
    /// naming that sandbox in `desired`, kept for `GetSandboxProviderStatus`.
    pub fn update(
        &mut self,
        ws: &str,
        p: dm::Provider,
        sandboxes: &[(String, String)],
    ) -> Result<v1::ProviderResponse, Status> {
        let name = p
            .metadata
            .as_ref()
            .map(|m| m.name.clone())
            .unwrap_or_default();
        let entry = self
            .by_name
            .get_mut(&key(ws, &name))
            .ok_or_else(|| Status::not_found(format!("provider '{name}' not found")))?;
        // The stored identity stays; the resource version moves.
        let stored = entry.provider.metadata.clone().unwrap_or_default();
        let mut p = p;
        let meta = p.metadata.get_or_insert_with(Default::default);
        meta.id = stored.id;
        meta.workspace = stored.workspace;
        meta.resource_version = stored.resource_version.saturating_add(1);
        entry.provider = p;
        let public_provider = public(&entry.provider);
        // One identity per update, even with no target, shared by its receipts.
        self.next_mutation = self.next_mutation.saturating_add(1);
        let mutation_id = format!("mutation-{}", self.next_mutation);
        let receipts: Vec<_> = sandboxes
            .iter()
            .map(|(id, sandbox)| {
                self.next_receipt = self.next_receipt.saturating_add(1);
                v1::ProviderMutationReceipt {
                    receipt_id: format!("receipt-{}", self.next_receipt),
                    mutation_id: mutation_id.clone(),
                    provider: name.clone(),
                    workspace: ws.to_owned(),
                    desired: Some(v1::ProviderDesiredIdentity {
                        sandbox_id: id.clone(),
                        sandbox: sandbox.clone(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }
            })
            .collect();
        for r in &receipts {
            self.issued.insert(r.receipt_id.clone(), r.clone());
        }
        Ok(v1::ProviderResponse {
            provider: Some(public_provider),
            target_receipts: receipts,
            mutation_id,
        })
    }

    pub fn delete(
        &mut self,
        ws: &str,
        name: &str,
        allow_missing: bool,
    ) -> Result<v1::DeletionOutcome, Status> {
        match self.by_name.remove(&key(ws, name)) {
            Some(_) => Ok(v1::DeletionOutcome::Completed),
            None if allow_missing => Ok(v1::DeletionOutcome::AlreadyAbsent),
            None => Err(Status::not_found(format!("provider '{name}' not found"))),
        }
    }

    /// `GetProvider`: the stored provider without its credentials, as `ListProviders` shows it.
    pub fn get(&self, ws: &str, name: &str) -> Result<v1::ProviderResponse, Status> {
        let p = self
            .by_name
            .get(&key(ws, name))
            .ok_or_else(|| Status::not_found(format!("provider '{name}' not found")))?;
        Ok(v1::ProviderResponse {
            provider: Some(public(&p.provider)),
            ..Default::default()
        })
    }

    /// The credentials stored as sent (tests read them back; the RPCs never return them).
    pub fn credentials(&self, ws: &str, name: &str) -> Option<BTreeMap<String, String>> {
        let p = self.by_name.get(&key(ws, name))?;
        let creds = &p.provider.credentials;
        Some(creds.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
    }

    pub fn list(&self, ws: &str) -> Vec<dm::Provider> {
        self.by_name
            .iter()
            .filter(|((w, _), _)| w == ws)
            .map(|(_, p)| public(&p.provider))
            .collect()
    }

    fn status(
        &self,
        ws: &str,
        name: &str,
        credential_key: &str,
    ) -> v1::ProviderCredentialRefreshStatus {
        let (status, recovery_action, failure_code) = self
            .refresh_script
            .get(&key(ws, name))
            .cloned()
            .unwrap_or_else(|| ("refreshed".to_owned(), 0, String::new()));
        v1::ProviderCredentialRefreshStatus {
            provider: name.to_owned(),
            credential_key: credential_key.to_owned(),
            status,
            recovery_action,
            failure_code,
            ..Default::default()
        }
    }

    /// A new authorisation epoch (design/08 §2.4).
    pub fn configure_refresh(
        &mut self,
        ws: &str,
        req: &v1::ConfigureProviderRefreshRequest,
    ) -> Result<v1::ProviderCredentialRefreshStatus, Status> {
        let mut status = self.status(ws, &req.provider, &req.credential_key);
        status.strategy = req.strategy;
        let entry = self
            .by_name
            .get_mut(&key(ws, &req.provider))
            .ok_or_else(|| Status::not_found(format!("provider '{}' not found", req.provider)))?;
        entry.epoch = entry.epoch.saturating_add(1);
        entry.refresh = Some(status.clone());
        Ok(status)
    }

    /// Re-mints within the same epoch.
    pub fn rotate(
        &mut self,
        ws: &str,
        name: &str,
        credential_key: &str,
    ) -> Result<v1::ProviderCredentialRefreshStatus, Status> {
        let status = self.status(ws, name, credential_key);
        let entry = self
            .by_name
            .get_mut(&key(ws, name))
            .ok_or_else(|| Status::not_found(format!("provider '{name}' not found")))?;
        entry.refresh = Some(status.clone());
        Ok(status)
    }

    pub fn refresh_status(
        &self,
        ws: &str,
        name: &str,
        credential_key: &str,
    ) -> Result<Vec<v1::ProviderCredentialRefreshStatus>, Status> {
        if !self.by_name.contains_key(&key(ws, name)) {
            return Err(Status::not_found(format!("provider '{name}' not found")));
        }
        Ok(vec![self.status(ws, name, credential_key)])
    }

    /// A receipt's readiness; an unknown receipt, or one for another workspace, provider or
    /// sandbox (by name and id, so not for a recreated sandbox of the same name), is
    /// `NOT_FOUND`.
    pub fn readiness(
        &self,
        ws: &str,
        (sandbox, sandbox_id): (&str, &str),
        name: &str,
        receipt_id: &str,
    ) -> Result<v1::ProviderReadinessStatus, Status> {
        let ours = |r: &v1::ProviderMutationReceipt| {
            r.workspace == ws
                && r.provider == name
                && r.desired
                    .as_ref()
                    .is_some_and(|d| d.sandbox == sandbox && d.sandbox_id == sandbox_id)
        };
        // Only an empty receipt id asks for the current desired state (the protocol).
        let receipt = match self.issued.get(receipt_id) {
            Some(r) if ours(r) => r.clone(),
            Some(_) => return Err(Status::not_found("receipt is for another target")),
            None if !receipt_id.is_empty() => return Err(Status::not_found("unknown receipt")),
            None => v1::ProviderMutationReceipt {
                receipt_id: receipt_id.to_owned(),
                provider: name.to_owned(),
                workspace: ws.to_owned(),
                ..Default::default()
            },
        };
        let state = self
            .receipt_script
            .get(&(ws.to_owned(), sandbox.to_owned(), name.to_owned()))
            .copied()
            .unwrap_or(v1::ProviderReadinessState::Ready);
        Ok(v1::ProviderReadinessStatus {
            receipt: Some(receipt),
            state: state.into(),
            ..Default::default()
        })
    }

    /// The authorisation epoch (starts at 0, +1 per `ConfigureProviderRefresh`).
    pub fn epoch(&self, ws: &str, name: &str) -> Option<u64> {
        self.by_name.get(&key(ws, name)).map(|p| p.epoch)
    }

    pub fn script_refresh(&mut self, ws: &str, name: &str, script: (String, i32, String)) {
        self.refresh_script.insert(key(ws, name), script);
    }

    /// `LintProviderProfiles`: one error diagnostic per scripted id among `profiles`, and, for a
    /// sent profile a source manages (`script_managed`), the real gateway's answer: an error on
    /// field `id`, `managed by source '<source>' and cannot be overwritten`, with `valid` false.
    pub fn lint(
        &self,
        profiles: &[v1::ProviderProfileImportItem],
    ) -> v1::LintProviderProfilesResponse {
        let (no_stable, reject) = &self.lint_script;
        let (source, managed) = &self.managed;
        let sent = profiles
            .iter()
            .filter_map(|i| Some((i, i.profile.as_ref()?)));
        let scripted = sent
            .clone()
            .filter(|(_, p)| reject.contains(&p.id))
            .map(|(_, p)| v1::ProviderProfileDiagnostic {
                source: "fake".to_owned(),
                profile_id: p.id.clone(),
                field: "id".to_owned(),
                message: format!("profile '{}' is rejected by script", p.id),
                severity: "error".to_owned(),
            });
        let managed_answers = sent
            .filter(|(_, p)| managed.contains(&p.id))
            .map(|(i, p)| v1::ProviderProfileDiagnostic {
                source: i.source.clone(),
                profile_id: p.id.clone(),
                field: "id".to_owned(),
                message: format!(
                    "provider profile '{}' is managed by source '{source}' and cannot be overwritten",
                    p.id
                ),
                severity: "error".to_owned(),
            });
        let diagnostics: Vec<_> = scripted.chain(managed_answers).collect();
        v1::LintProviderProfilesResponse {
            valid: diagnostics.is_empty(),
            diagnostics,
            supports_stable_placeholder: !no_stable,
        }
    }

    pub fn script_managed(&mut self, source: &str, ids: Vec<String>) {
        self.managed = (source.to_owned(), ids.into_iter().collect());
    }

    pub fn script_lint(&mut self, stable_placeholder: bool, reject_ids: Vec<String>) {
        self.lint_script = (!stable_placeholder, reject_ids.into_iter().collect());
    }

    pub fn script_receipt(
        &mut self,
        ws: &str,
        sandbox: &str,
        name: &str,
        state: v1::ProviderReadinessState,
    ) {
        self.receipt_script
            .insert((ws.to_owned(), sandbox.to_owned(), name.to_owned()), state);
    }
}
