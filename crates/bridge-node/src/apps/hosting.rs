//! Hosting consent (docs/07 §11.6, ADR 0038): a node takes an app it does not host yet only from the member key in
//! its own folder (its operator - the "own nodes" of a PC share it), with its operator's consent, or with
//! `--host-apps anyone`. Everything else is kept as a request (`403 ASKED`) that the operator accepts or declines;
//! the operator can also leave an app at any time. Decisions are signed with the **node key**: only who has the
//! node's folder decides. Apps hosted already count as accepted.
//!
//! Also the state of an app here (`/v4/app/host-state`, anybody) and at every host of an app hosted here
//! (`/v4/admin/app-host-states`, this node's key) for the hosts dialog.

use std::time::Duration;

use bridge_core::app::AppManifest;
use bridge_core::{CLOCK_SKEW_MS, Id, KeyCard, SignedRequest};
use bridge_net::valid_hosts;
use bridge_store::{Asked, Consent, ConsentLimits, ConsentRow};
use serde_json::{Map, Value, json};
use tokio::task::JoinSet;

use super::{MAX_QUERY_BYTES, Version};
use crate::keyfile::{KEEPER_KEY_FILE, load_existing};
use crate::{HostApps, Node, NodeError, NodeResult, body_object, lock};

const DAY_MS: i64 = 24 * 3600 * 1000;
/// How long a request waits for the operator (at most until its version expires).
const ASK_MS: i64 = 30 * DAY_MS;
/// How long a consent holds.
const ACCEPT_MS: i64 = 365 * DAY_MS;
/// How long a decline (or a leave) holds.
const DECLINE_MS: i64 = 90 * DAY_MS;
/// Bounds of the consent table: open requests per owner and in all, rows in all.
pub(crate) const CONSENT_LIMITS: ConsentLimits = ConsentLimits { max_asked: 32, per_owner: 4, max_rows: 4096 };
/// Longest wait for the state of one host.
const STATE_TIMEOUT: Duration = Duration::from_secs(5);
/// The states a host may report.
const HOST_STATES: [&str; 5] = ["serving", "fetching", "asked", "declined", "none"];

fn app_field(fields: &Map<String, Value>) -> NodeResult<Id> {
    Ok(Id::parse(fields.get("app").and_then(Value::as_str).unwrap_or_default())?)
}

/// A host's answer to `/v4/app/host-state`: one of [`HOST_STATES`], else `unreachable`.
fn reported_state(body: &Map<String, Value>) -> &'static str {
    let state = body.get("state").and_then(Value::as_str).unwrap_or_default();
    HOST_STATES.into_iter().find(|known| *known == state).unwrap_or("unreachable")
}

impl Node {
    /// The member key in this node's folder (its operator, docs/07 §11.1), if there is a readable one.
    pub(crate) async fn own_keeper(&self) -> Option<Id> {
        let path = self.inner.data_dir.join(KEEPER_KEY_FILE);
        tokio::task::spawn_blocking(move || load_existing(&path).ok().flatten().map(|identity| identity.id().clone()))
            .await
            .ok()
            .flatten()
    }

    /// Whether this node may take `version` of an app it does not host (the caller holds the lock of changes): its
    /// owner is this node's own member key, the operator accepted this app of this owner, or the node hosts apps of
    /// anyone. Otherwise the version is kept as a request (`403 ASKED`; `ASK_FULL` beyond the bounds, `DECLINED`
    /// after a decline - both without storing).
    pub(super) async fn consent(&self, version: &Version, now: i64) -> NodeResult<()> {
        if self.inner.host_apps == HostApps::Anyone {
            return Ok(());
        }
        let owner = version.manifest.owner.clone();
        if self.own_keeper().await.as_ref() == Some(&owner) {
            return Ok(());
        }
        let (_, exp) = version.statement.times();
        let row = ConsentRow {
            app: version.manifest.app.to_string(),
            owner: owner.to_string(),
            state: Consent::Asked,
            version: version.manifest.version,
            at: now,
            until: now.saturating_add(ASK_MS).min(exp),
            statement: Some(version.bytes()),
        };
        let app = version.manifest.app.clone();
        match self.blocking(move |store| store.consent_ask(&row, &CONSENT_LIMITS, now)).await? {
            Asked::Decided(Consent::Accepted) => Ok(()),
            Asked::Decided(_) => {
                Err(NodeError::new(403, "DECLINED", "the operator of this node declined to host this app"))
            }
            Asked::Full => Err(NodeError::new(403, "ASK_FULL", "this node has too many open hosting requests")),
            Asked::Stored | Asked::Older => {
                tracing::info!(%app, %owner, "hosting request kept: it waits for the operator of this node");
                Err(NodeError::new(403, "ASKED", "the operator of this node was asked to host this app"))
            }
        }
    }

    /// A request signed with this node's own key for `op`: fresh, for this node, used once. Returns its body.
    fn own_request(&self, body: &[u8], op: &str, now: i64) -> NodeResult<Map<String, Value>> {
        let request = SignedRequest::parse(body)?;
        request.check(self.inner.identity.id(), now)?;
        if request.op() != op {
            return Err(NodeError::bad_format(format!("op: expected {op}")));
        }
        if request.iss() != self.inner.identity.id() {
            return Err(NodeError::forbidden("only the key of this node decides what it hosts"));
        }
        request.verify(&self.inner.card)?;
        self.inner.guard.remember_nonce(
            request.iss(),
            request.nonce(),
            request.iat().saturating_add(CLOCK_SKEW_MS),
            now,
        )?;
        let Value::Object(fields) = request.body().clone() else {
            return Err(NodeError::bad_format("body: not an object"));
        };
        Ok(fields)
    }

    /// `POST /v4/admin/hosting` `{"app","do":"accept"|"decline"|"leave"}` (this node's key).
    pub(crate) async fn admin_hosting(&self, body: &[u8], now: i64) -> NodeResult<Vec<u8>> {
        let fields = self.own_request(body, "hosting", now)?;
        if fields.len() != 2 {
            return Err(NodeError::bad_format("body: exactly app and do"));
        }
        let app = app_field(&fields)?;
        match fields.get("do").and_then(Value::as_str).unwrap_or_default() {
            "accept" => self.decide(app, true, now).await,
            "decline" => self.decide(app, false, now).await,
            "leave" => self.leave(app, now).await,
            _ => Err(NodeError::bad_format("do: accept, decline or leave")),
        }
    }

    /// Accepts or declines the open request for `app`. Accepting records the consent first, then takes the stored
    /// version like an offer (an error - expired, quota - comes back, the consent stays).
    async fn decide(&self, app: Id, accept: bool, now: i64) -> NodeResult<Vec<u8>> {
        let key = app.to_string();
        let row = self
            .blocking(move |store| store.consent_get(&key, now))
            .await?
            .filter(|row| row.state == Consent::Asked)
            .ok_or_else(|| NodeError::new(404, "NOT_FOUND", "no open hosting request for this app"))?;
        let (state, keep) = if accept { (Consent::Accepted, ACCEPT_MS) } else { (Consent::Declined, DECLINE_MS) };
        let (key, owner, until) = (row.app.clone(), row.owner.clone(), now.saturating_add(keep));
        let stored =
            self.blocking(move |store| store.consent_decide(&key, &owner, state, until, &CONSENT_LIMITS, now)).await?;
        if !stored {
            return Err(NodeError { retry_after: Some(3600), ..NodeError::quota() });
        }
        tracing::info!(%app, owner = %row.owner, accepted = accept, "hosting request decided");
        if !accept {
            return Ok(json!({"ok": true, "state": "declined"}).to_string().into_bytes());
        }
        let statement = AppManifest::parse_statement(row.statement.as_deref().unwrap_or_default())?;
        let (version, hosts) = self.check_version(statement, now)?;
        if version.manifest.app != app || version.manifest.owner.as_str() != row.owner {
            return Err(NodeError::bad_format("app: inconsistent request"));
        }
        let taken = self.take_version(version, &hosts, now).await?;
        Ok(json!({"ok": true, "state": "accepted", "active": taken.active()}).to_string().into_bytes())
    }

    /// Stops hosting an app of another owner at once (like a stop, the rank stays) and declines it.
    async fn leave(&self, app: Id, now: i64) -> NodeResult<Vec<u8>> {
        let owner = lock(&self.inner.apps.hosted)
            .get(&app)
            .map(|hosted| hosted.owner.clone())
            .ok_or_else(|| NodeError::new(404, "NOT_FOUND", "this node does not host this app"))?;
        if self.own_keeper().await.as_ref() == Some(&owner) {
            return Err(NodeError::forbidden("an own app: change its hosts or delete it"));
        }
        let changes = self.inner.apps.changes.lock().await;
        self.stop_locked(&changes, &app, None, "its operator left").await;
        let (key, text, until) = (app.to_string(), owner.to_string(), now.saturating_add(DECLINE_MS));
        let stored = self
            .blocking(move |store| store.consent_decide(&key, &text, Consent::Declined, until, &CONSENT_LIMITS, now))
            .await;
        drop(changes);
        if !matches!(stored, Ok(true)) {
            tracing::warn!(%app, "left the app, but could not note the decline");
        }
        Ok(json!({"ok": true, "state": "declined"}).to_string().into_bytes())
    }

    /// This node's state for `app`: `serving`, `fetching`, `asked`, `declined` or `none`.
    async fn host_state(&self, app: &Id, now: i64) -> NodeResult<&'static str> {
        let hosted = lock(&self.inner.apps.hosted)
            .get(app)
            .map(|hosted| if hosted.current.is_some() { "serving" } else { "fetching" });
        if let Some(state) = hosted {
            return Ok(state);
        }
        let key = app.to_string();
        let row = self.blocking(move |store| store.consent_get(&key, now)).await?;
        Ok(match row.map(|row| row.state) {
            Some(Consent::Asked) => "asked",
            Some(Consent::Declined) => "declined",
            Some(Consent::Accepted) | None => "none",
        })
    }

    /// `POST /v4/app/host-state` `{"app"}` (anybody, read limit) → `{"state"}`.
    pub(crate) async fn app_host_state(&self, body: &[u8], now: i64) -> NodeResult<Vec<u8>> {
        let fields = body_object(body, MAX_QUERY_BYTES)?;
        if fields.len() != 1 {
            return Err(NodeError::bad_format("body: exactly app"));
        }
        let state = self.host_state(&app_field(&fields)?, now).await?;
        Ok(json!({"state": state}).to_string().into_bytes())
    }

    /// `POST /v4/admin/app-host-states` `{"app"}` (this node's key) → `{"hosts":[{"id","state"}]}`: the state at every
    /// host of the newest version of an app hosted here, asked at once; `unreachable` after [`STATE_TIMEOUT`],
    /// `no_web` for a listed node that does not count as a host.
    pub(crate) async fn admin_app_host_states(&self, body: &[u8], now: i64) -> NodeResult<Vec<u8>> {
        let fields = self.own_request(body, "app-host-states", now)?;
        if fields.len() != 1 {
            return Err(NodeError::bad_format("body: exactly app"));
        }
        let app = app_field(&fields)?;
        let version = self.inner.apps.newest(&app).ok_or_else(NodeError::not_found)?;
        let counted: Vec<(Id, Option<KeyCard>)> =
            self.with_core(|core| valid_hosts(&core.state, &version.manifest, now))?;
        let me = self.inner.identity.id().clone();
        let query = json!({"app": app.as_str()}).to_string().into_bytes();
        let mut states: Vec<&'static str> = vec!["unreachable"; version.manifest.hosts.len()];
        let mut jobs = JoinSet::new();
        for (index, host) in version.manifest.hosts.iter().enumerate() {
            if host == &me {
                states[index] = self.host_state(&app, now).await?;
                continue;
            }
            let Some(entry) = counted.iter().find(|(id, _)| id == host) else {
                states[index] = "no_web";
                continue;
            };
            let Some(card) = entry.1.as_ref() else { continue };
            let endpoints = self.endpoints_of(host, card.tls().copied(), card.urls());
            if endpoints.is_empty() {
                continue;
            }
            let (node, body) = (self.clone(), query.clone());
            jobs.spawn(async move {
                let asked = node.peer_post_any(&endpoints, "/v4/app/host-state", body);
                let state = match tokio::time::timeout(STATE_TIMEOUT, asked).await {
                    Ok(Ok(answer)) if answer.status == 200 => reported_state(&answer.body),
                    _ => "unreachable",
                };
                (index, state)
            });
        }
        while let Some(done) = jobs.join_next().await {
            if let Ok((index, state)) = done
                && let Some(slot) = states.get_mut(index)
            {
                *slot = state;
            }
        }
        let hosts: Vec<Value> = version
            .manifest
            .hosts
            .iter()
            .zip(states)
            .map(|(id, state)| json!({"id": id.as_str(), "state": state}))
            .collect();
        Ok(json!({"hosts": hosts}).to_string().into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_states_pass_on() {
        let answer = |state: &str| {
            let Value::Object(body) = json!({"state": state}) else { return Map::new() };
            body
        };
        for state in HOST_STATES {
            assert_eq!(reported_state(&answer(state)), state);
        }
        assert_eq!(reported_state(&answer("<script>")), "unreachable");
        assert_eq!(reported_state(&Map::new()), "unreachable");
    }
}
