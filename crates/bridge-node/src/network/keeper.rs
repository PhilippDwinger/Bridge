//! The keeper of this node (docs/07 §11.1, ADR 0037): the member key of the person behind the node lies in its data
//! folder (`owner-key.json`). The node names it in the log - a `keeper` entry signed by both - and renews it in time:
//! as the log operator itself, as a gateway at the log operator, otherwise through a gateway
//! (`POST /v4/node/keeper`). With the entry the keeper is a member and may log in here to upload its apps.

use bridge_core::{Identity, KeyCard, SignedRequest, Statement};
use bridge_net::keeper::MAX_KEEPER_LIFETIME_MS;
use bridge_net::statements::DAY_MS;
use bridge_net::{Body as _, JoinMode, Keeper, Kind};
use serde_json::{Value, json};

use crate::keyfile::{KEEPER_KEY_FILE, load_existing};
use crate::{Node, NodeError, NodeResult, lock};

/// An entry with less than this left is renewed.
const RENEW_BEFORE_MS: i64 = 60 * DAY_MS;
/// Gateways asked per attempt (a node that is none).
const MAX_GATEWAYS_ASKED: usize = 4;

impl Node {
    /// One keeper round: if the data folder holds a member key and no entry with it holds for at least
    /// [`RENEW_BEFORE_MS`], a new one (a year) is signed and submitted. Not in closed networks (only admins admit
    /// there), not before the node has a level itself. After an attempt - done or not - the next one waits thirty
    /// rounds: the log needs a moment to show the entry, and each node has only a few entries a day.
    pub(crate) async fn keeper_round(&self) {
        let Some(network) = self.network() else { return };
        let now = self.now();
        if now < *lock(&network.keeper_next) {
            return;
        }
        let keeper = match load_existing(&self.inner.data_dir.join(KEEPER_KEY_FILE)) {
            Ok(Some(keeper)) => keeper,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(%error, "the member key of this node's folder is unreadable - no keeper entry");
                *lock(&network.keeper_next) = now.saturating_add(self.keeper_pause());
                return;
            }
        };
        let me = self.inner.identity.id().clone();
        let due = self.with_core(|core| {
            let closed = matches!(core.state.manifest().join.mode, JoinMode::Closed);
            let fresh = core
                .state
                .keeper_of(&me, now)
                .is_some_and(|(kept_by, exp)| &kept_by == keeper.id() && exp.saturating_sub(now) > RENEW_BEFORE_MS);
            !closed && !fresh && core.state.level(&me, now).is_some()
        });
        if due != Ok(true) {
            return;
        }
        *lock(&network.keeper_next) = now.saturating_add(self.keeper_pause());
        match self.submit_keeper(&keeper, now).await {
            Ok(()) => {
                tracing::info!(keeper = %keeper.id(), "keeper entry submitted");
                network.wake_sync.notify_one();
            }
            Err(error) => tracing::info!(%error, "keeper entry not submitted (tried again later)"),
        }
    }

    fn keeper_pause(&self) -> i64 {
        let round = self.network().map_or(10_000, |network| network.timing.keeper.as_millis());
        i64::try_from(round).unwrap_or(i64::MAX).saturating_mul(30)
    }

    /// Signs the entry (node and keeper) and hands it to the log.
    async fn submit_keeper(&self, keeper: &Identity, now: i64) -> Result<(), String> {
        let body = Keeper::new(self.inner.card.clone(), keeper, now).map_err(|e| e.to_string())?;
        let exp = now.saturating_add(MAX_KEEPER_LIFETIME_MS);
        let statement =
            body.sign_keeper(&self.inner.net, now, exp, &self.inner.identity, keeper).map_err(|e| e.to_string())?;
        let me = self.inner.identity.id().clone();
        let (operator, gateway) =
            self.with_core(|core| (core.is_active_operator(), core.is_gateway(&me, now))).map_err(text)?;
        if operator || gateway {
            self.with_core(|core| core.state.validate_candidate(&statement, now))
                .map_err(text)?
                .map_err(|e| e.to_string())?;
            self.submit_to_operator(&statement).await.map_err(text)?;
            return Ok(());
        }
        let gateways: Vec<(bridge_core::Id, KeyCard)> = self
            .with_core(|core| core.state.gateways(now))
            .map_err(text)?
            .into_iter()
            .filter_map(|(id, card)| card.map(|card| (id, card)))
            .filter(|(id, _)| id != &me)
            .take(MAX_GATEWAYS_ASKED)
            .collect();
        let mut last = String::from("no gateway with an address");
        for (gateway, card) in gateways {
            let endpoints = self.endpoints_of(&gateway, card.tls().copied(), card.urls());
            let request = self.signed(&gateway, "keeper", json!({"statement": statement.to_value()}))?;
            match self.peer_post_any(&endpoints, "/v4/node/keeper", request).await {
                Ok(answer) if answer.status == 200 => return Ok(()),
                Ok(answer) => last = format!("{gateway} answered {} {}", answer.status, answer.code()),
                Err(error) => last = format!("{gateway}: {error}"),
            }
        }
        Err(last)
    }

    /// `POST /v4/node/keeper` (gateway): a node hands in its own `keeper` entry - signed request of the node
    /// (`op:"keeper"`, `body:{"statement":…}`), checked like the log operator checks it, then passed on.
    pub(crate) async fn keeper_in(&self, body: &[u8], now: i64) -> NodeResult<Vec<u8>> {
        let me = self.inner.identity.id().clone();
        if !self.with_core(|core| core.is_gateway(&me, now))? {
            return Err(NodeError::forbidden("this node is no gateway of the network"));
        }
        let request = SignedRequest::parse(body)?;
        request.check(&me, now)?;
        if request.op() != "keeper" {
            return Err(NodeError::bad_format("op: expected keeper"));
        }
        let fields = request.body().as_object().ok_or_else(|| NodeError::bad_format("body: not an object"))?;
        if fields.len() != 1 {
            return Err(NodeError::bad_format("body: exactly statement"));
        }
        let statement = Statement::from_value(fields.get("statement").cloned().unwrap_or(Value::Null))?;
        if statement.net() != &self.inner.net {
            return Err(NodeError::bad_format("statement: other network"));
        }
        if Kind::parse(statement.kind()) != Some(Kind::Keeper) {
            return Err(NodeError::bad_format("statement: a keeper entry"));
        }
        let keeper = Keeper::from_statement(&statement)?;
        if &keeper.node != request.iss() {
            return Err(NodeError::forbidden("only the node itself hands in its keeper entry"));
        }
        request.verify(&keeper.node_card)?;
        self.inner.guard.remember_nonce(
            request.iss(),
            request.nonce(),
            request.iat().saturating_add(bridge_core::CLOCK_SKEW_MS),
            now,
        )?;
        self.inner.guard.admit_send(request.iss(), now)?;
        self.with_core(|core| core.state.validate_candidate(&statement, now))??;
        let appended = self.submit_to_operator(&statement).await?;
        Ok(json!({"ok": true, "hash": statement.hash(), "index": appended.index}).to_string().into_bytes())
    }
}

fn text(error: NodeError) -> String {
    format!("{} {}", error.code, error.message)
}
