//! Moving a device to the network's new login node (docs/11 §21, ADR 0027 addendum 4). After a switch (§18.4) the
//! old node still confirms a device's move with the old passkey; the new login node takes the device's new passkey.
//!
//! - `POST /v4/login/move/start` at the **old** node: the login node's address **from the log** - `to` (its origin,
//!   what the old passkey confirms) and `url` (where its move page is) -, a fresh `nonce`, `exp` (now + 10 min) and the
//!   challenge the old passkey signs ([`move_challenge`]). Only at a node that is not the login node and has an
//!   address a passkey can be for. Nothing is kept: every holder checks the confirmation itself later.
//! - `POST /v4/login/move` at the **new** login node: the confirmation (`grant`, from the browser) and the new
//!   passkey's create ceremony. Checked here: the confirmation is for this node's origin, not over, made at the
//!   address of another holder of the accounts (its host the relying party); the ceremony as for registering. Then
//!   the entry `move` - which every holder checks again (`bridge-core::login`).
//! - `move_from` in `GET /v4/login/info` (at the login node): where devices may come from - the addresses of the
//!   other holders (at most [`MAX_MOVE_FROM`]).

use bridge_core::encoding::{b64, b64_fixed, b64_var};
use bridge_core::login::{Account, Approval, Entry, MOVE_GRANT_MS, MOVE_NONCE_BYTES, move_challenge};
use bridge_core::webauthn::{MAX_AUTH_DATA, MAX_CLIENT_DATA, MAX_CREDENTIAL_ID, MAX_SIGNATURE, check_auth_data};
use bridge_transport::Request;
use rand_core::{OsRng, RngCore};
use serde_json::{Map, Value, json};

use crate::login::{MAX_LOGIN_BODY, credential_of, field, login_url_of};
use crate::{Node, NodeError, NodeResult, body_object};

/// Most other holders offered as "logged in at another address before" (docs/11 §21.2).
pub(crate) const MAX_MOVE_FROM: usize = 4;
/// Leeway for the clock of the old node.
const SKEW_MS: i64 = 2 * 60 * 1000;
/// Longest origin taken from client data.
const MAX_ORIGIN: usize = 200;

/// The `origin` of WebAuthn client data.
fn origin_of(client_data: &[u8]) -> NodeResult<String> {
    let value: Value = serde_json::from_slice(client_data).map_err(|_| NodeError::bad_format("grant: client data"))?;
    value
        .get("origin")
        .and_then(Value::as_str)
        .filter(|origin| origin.len() <= MAX_ORIGIN)
        .map(str::to_owned)
        .ok_or_else(|| NodeError::bad_format("grant: origin"))
}

/// The confirmation as the browser brings it: `{to, nonce, exp, credential_id, client_data, auth_data, signature}`.
fn grant_of(body: &Map<String, Value>) -> NodeResult<(String, [u8; MOVE_NONCE_BYTES], i64, Approval)> {
    let grant = body.get("grant").and_then(Value::as_object).ok_or_else(|| NodeError::bad_format("grant"))?;
    let to = field(grant, "to")?.to_owned();
    let nonce = b64_fixed::<MOVE_NONCE_BYTES>(field(grant, "nonce")?, "nonce")?;
    let exp = grant.get("exp").and_then(Value::as_i64).ok_or_else(|| NodeError::bad_format("grant: exp"))?;
    let approval = Approval {
        credential_id: b64_var(field(grant, "credential_id")?, "credential_id", MAX_CREDENTIAL_ID)?,
        client_data: b64_var(field(grant, "client_data")?, "client_data", MAX_CLIENT_DATA)?,
        auth_data: b64_var(field(grant, "auth_data")?, "auth_data", MAX_AUTH_DATA)?,
        signature: b64_var(field(grant, "signature")?, "signature", MAX_SIGNATURE)?,
    };
    Ok((to, nonce, exp, approval))
}

impl Node {
    /// The addresses of the other holders of the accounts, as offered to visitors (`login_url_of`), with their
    /// relying party (RP ID, origin) - at most `max`.
    fn other_holders(&self, now: i64, max: usize) -> Vec<(String, String, String)> {
        let me = self.inner.identity.id().clone();
        let holders = self.with_core(|core| core.state.account_holders(now)).unwrap_or_default();
        holders
            .into_iter()
            .filter(|(id, _)| id != &me)
            .filter_map(|(_, card)| login_url_of(card.as_ref()?))
            .filter_map(|url| {
                let (rp_id, origin) = bridge_core::webauthn::relying_party(&url)?;
                Some((url, rp_id, origin))
            })
            .take(max)
            .collect()
    }

    /// `move_from` of `GET /v4/login/info`: only at the login node, else empty.
    pub(crate) fn move_from(&self, now: i64) -> Vec<String> {
        if self.login_blocker(now).is_some() {
            return Vec::new();
        }
        self.other_holders(now, MAX_MOVE_FROM).into_iter().map(|(url, _, _)| url).collect()
    }

    /// `POST /v4/login/move/start` (see module docs).
    pub(crate) fn move_start(&self, now: i64) -> NodeResult<Vec<u8>> {
        let (rp_id, _) = self
            .relying_party()
            .ok_or_else(|| NodeError::forbidden("this node has no public address - no passkey can be for it"))?;
        let url = match self.login_elsewhere(now) {
            ("here", _) => {
                return Err(NodeError::forbidden("this is the login node - a move starts at the old address"));
            }
            ("elsewhere", Some(url)) => url,
            ("elsewhere", None) => return Err(NodeError::forbidden("the login node has no public address")),
            _ => return Err(NodeError::forbidden("this network has no login node")),
        };
        let (_, to) = bridge_core::webauthn::relying_party(&url)
            .ok_or_else(|| NodeError::forbidden("the login node has no public address"))?;
        let mut nonce = [0u8; MOVE_NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce);
        let exp = now.saturating_add(MOVE_GRANT_MS);
        let challenge = move_challenge(&to, &nonce, exp)?;
        Ok(json!({
            "to": to, "url": url, "nonce": b64(&nonce), "exp": exp, "challenge": b64(&challenge), "rp_id": rp_id,
        })
        .to_string()
        .into_bytes())
    }

    /// `POST /v4/login/move` (see module docs).
    pub(crate) async fn move_finish(&self, request: &Request, now: i64) -> NodeResult<Vec<u8>> {
        let (_, origin) = self.login_ready(now)?;
        let body = body_object(&request.body, MAX_LOGIN_BODY)?;
        let (to, nonce, exp, approval) = grant_of(&body)?;
        if to != origin {
            return Err(NodeError::forbidden("the confirmation is for another address"));
        }
        if exp < now {
            return Err(NodeError::forbidden("the confirmation expired - start again at the old address"));
        }
        if exp > now.saturating_add(MOVE_GRANT_MS + SKEW_MS) {
            return Err(NodeError::forbidden("the confirmation is good for too long"));
        }
        // Confirmed at the address of another holder of the accounts - with a passkey for its host.
        let confirmed_at = origin_of(&approval.client_data)?;
        let (_, rp_id, _) =
            self.other_holders(now, usize::MAX).into_iter().find(|(_, _, holder)| holder == &confirmed_at).ok_or_else(
                || NodeError::forbidden("confirmed at an address that holds no accounts of this network"),
            )?;
        check_auth_data(&approval.auth_data, &rp_id)?;
        // The new passkey, made here just now.
        let credential = credential_of(body.get("credential"))?;
        self.check_ceremony(&body, "webauthn.create", now)?;
        let (net, cred_id) = (self.inner.net.to_string(), approval.credential_id.clone());
        let state = self
            .blocking(move |store| store.login_account_by_credential(&net, &cred_id))
            .await?
            .ok_or_else(|| NodeError::forbidden("unknown passkey"))?;
        let account = Account::from_value(&serde_json::from_str(&state).map_err(|_| NodeError::unavailable())?)?;
        let entry = Entry::Move {
            account: account.id.clone(),
            version: account.version.saturating_add(1),
            credential,
            to,
            nonce,
            exp,
            at: now,
            approval,
        };
        let moved = self.apply_entry(&entry).await?;
        Ok(json!({"account": moved.id.as_str(), "name": moved.name}).to_string().into_bytes())
    }
}
