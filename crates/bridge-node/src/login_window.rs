//! The login window (docs/11 §23, ADR 0039): a frame at another node opens the login node's window; the window logs
//! in here as usual and gets a **website key** for the frame's website and origin, which the frame trades here for app
//! tokens - the visitor stays on the website.
//!
//! - `POST /v4/login/window {session, app, name, origin, credential_id, remember}` (from the window, same origin):
//!   the session holds and is this node's, the device belongs to the account, the account allowed the website, `name`
//!   points to `app`, and `origin` may show the website ([`Node::origin_shows`]) → `{key, key_exp, token, user, name,
//!   exp}`.
//! - `POST /v4/login/site {key, app}` (from the frame at its own origin, CORS without cookies like all of `/v4/`): a new
//!   app token while the key holds - not expired, its app, its device still in the account, the consent still given,
//!   its origin still allowed; else the key goes and the answer is `401`.
//! - The Bridge-Browser (docs/11 §23.7): a page on the visitor's own PC (`http://127.0.0.1:<port>`) is on no card, so
//!   `window` takes it only with `via` - a fresh request (`op` [`VIA_OP`], at most [`VIA_MS`] old, used once) to this
//!   node, signed by an identity with an active seal, for exactly this app and origin ([`Node::vouched_by`]). The key
//!   keeps the voucher and ends when its seal does.
//! - `POST /v4/login/site/end {key}`: the key goes; `{"ok":true}` either way.
//! - `POST /v4/login/report {session, app, name, origin?, reason, text}` (docs/11 §25, ADR 0042): an account reports
//!   the website `name` - from the window (with the opener's `origin`, which must show the website) or from the frame
//!   here (without). No consent to the website needed; this node signs and hands on the report
//!   ([`Node::login_report`]).
//! - Only the key's SHA-256 is kept (`login_site_keys`): 12 hours, or 30 days with "stay logged in"; at most
//!   `MAX_SITE_KEYS_PER_ACCOUNT` per account. A key gives app tokens for its one app - no session, no account ID.

use bridge_core::crypto::sha256;
use bridge_core::encoding::{b64, b64_fixed, b64_var};
use bridge_core::login::Account;
use bridge_core::webauthn::{MAX_CREDENTIAL_ID, relying_party};
use bridge_core::{CLOCK_SKEW_MS, Id, KeyCard, SignedRequest};
use bridge_net::{NetState, shows_hosted_apps};
use bridge_store::SiteKey;
use bridge_transport::Request;
use rand_core::{OsRng, RngCore};
use serde_json::{Map, Value, json};

use crate::login::{MAX_LOGIN_BODY, field};
use crate::remember::REMEMBER_MS;
use crate::{Node, NodeError, NodeResult, body_object};

/// How long a website key holds without "stay logged in" - as long as a session.
const SITE_KEY_MS: i64 = bridge_core::login::SESSION_LIFETIME_MS;
/// Longest origin taken.
const MAX_ORIGIN: usize = 200;
/// The operation a node signs to vouch for the Bridge-Browser on its PC (docs/11 §23.7).
pub const VIA_OP: &str = "browser-login";
/// How old a vouch may be: time to log in in the window, also with a new account.
pub const VIA_MS: i64 = 30 * 60 * 1000;

/// Whether `origin` is a page on the visitor's own PC (docs/11 §23.7): `http://127.0.0.1:<port>` or
/// `http://localhost:<port>`, the port 1-65535 as a browser writes it (no sign, no leading zero).
#[must_use]
pub fn local_origin(origin: &str) -> bool {
    let Some(port) = origin.strip_prefix("http://127.0.0.1:").or_else(|| origin.strip_prefix("http://localhost:"))
    else {
        return false;
    };
    port.parse::<u16>().is_ok_and(|number| number != 0 && number.to_string() == port)
}

/// The card of `id` if it has an active seal in the network (not banned) - who may vouch for a page on its PC.
fn sealed_card(state: &NetState, id: &Id, now: i64) -> Option<KeyCard> {
    if state.seals(id, now).is_empty() {
        return None;
    }
    state.card_of(id).cloned()
}

/// The origin of an address as a browser writes it (docs/11 §23.3): `scheme://host[:port]` as for a relying party
/// (`https`, or `http` only for `localhost`), the default port left out - `None` for anything else.
pub(crate) fn site_origin(url: &str) -> Option<String> {
    let (_, origin) = relying_party(url)?;
    let default = if origin.starts_with("https://") { ":443" } else { ":80" };
    Some(origin.strip_suffix(default).map_or_else(|| origin.clone(), str::to_owned))
}

/// Whether `card` names a public address with exactly this origin.
fn card_has_origin(card: Option<&KeyCard>, origin: &str) -> bool {
    card.is_some_and(|card| card.urls().iter().any(|url| site_origin(url).as_deref() == Some(origin)))
}

/// The website key in a body: exactly 32 bytes as Base64url.
fn key_of(body: &Map<String, Value>) -> NodeResult<[u8; 32]> {
    Ok(b64_fixed::<32>(field(body, "key")?, "key")?)
}

/// The answer for a key that does not hold (any more).
fn not_allowed() -> NodeError {
    NodeError::new(403, "ORIGIN_NOT_ALLOWED", "this page may not use the login of this network")
}

fn ended() -> NodeError {
    NodeError::new(401, "NO_SESSION", "this website key does not hold (any more) - log in again")
}

impl Node {
    /// `/v4/login/window`, `/v4/login/site`, `/v4/login/site/end` (see module docs).
    pub(crate) async fn route_window(&self, path: &str, request: &Request, now: i64) -> NodeResult<Vec<u8>> {
        self.login_ready(now)?;
        let body = body_object(&request.body, MAX_LOGIN_BODY)?;
        let answer = match path {
            "/v4/login/window" => self.window_grant(&body, now).await?,
            "/v4/login/site" => self.site_token(&body, now).await?,
            "/v4/login/report" => self.account_report(&body, now).await?,
            _ => self.site_end(&body).await?,
        };
        Ok(answer.to_string().into_bytes())
    }

    async fn window_grant(&self, body: &Map<String, Value>, now: i64) -> NodeResult<Value> {
        let account = self.session_account(body, now).await?;
        let app = Id::parse(field(body, "app")?)?;
        self.website_label(field(body, "name")?, &app, now)?;
        let origin = field(body, "origin")?;
        let via = body.get("via");
        if via.is_some() {
            if !local_origin(origin) {
                return Err(NodeError::bad_format("via: only for a page on this PC (http://127.0.0.1:<port>)"));
            }
        } else if origin.len() > MAX_ORIGIN || site_origin(origin).as_deref() != Some(origin) {
            return Err(NodeError::bad_format("origin: scheme://host[:port] of the page"));
        }
        let cred_id = b64_var(field(body, "credential_id")?, "credential_id", MAX_CREDENTIAL_ID)?;
        let remember = match body.get("remember") {
            None => false,
            Some(value) => value.as_bool().ok_or_else(|| NodeError::bad_format("remember: true or false"))?,
        };
        if account.device(&cred_id).is_none() {
            return Err(NodeError::forbidden("this device is not part of the account"));
        }
        if !account.allows(&app) {
            return Err(NodeError::new(403, "CONSENT_NEEDED", "this website is not allowed to use the login yet"));
        }
        // Last: a vouch is used up only by a grant (the window asks again after "Allow").
        let via = match via {
            Some(via) => Some(self.vouched_by(via, &app, origin, now)?.to_string()),
            None if self.origin_shows(&app, origin, now).await => None,
            None => return Err(not_allowed()),
        };
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let key_exp = now.saturating_add(if remember { REMEMBER_MS } else { SITE_KEY_MS });
        let stored = SiteKey {
            account: account.id.to_string(),
            cred_id,
            app: app.to_string(),
            origin: origin.to_owned(),
            via,
            exp: key_exp,
        };
        let (net, hash) = (self.inner.net.to_string(), sha256(&key));
        self.blocking(move |store| store.login_site_key_add(&net, &hash, &stored, now)).await?;
        let mut answer = self.app_token(&account, &app, now)?;
        answer["key"] = json!(b64(&key));
        answer["key_exp"] = json!(key_exp);
        Ok(answer)
    }

    /// An account reports a website (docs/11 §25.3): its session here, the website's name pointing to its app, the
    /// opener's origin (if any) allowed to show it.
    async fn account_report(&self, body: &Map<String, Value>, now: i64) -> NodeResult<Value> {
        const FIELDS: [&str; 6] = ["session", "app", "name", "origin", "reason", "text"];
        if let Some(unknown) = body.keys().find(|key| !FIELDS.contains(&key.as_str())) {
            return Err(NodeError::bad_format(format!("{unknown}: not a field of a report")));
        }
        let account = self.session_account(body, now).await?;
        let app = Id::parse(field(body, "app")?)?;
        self.website_label(field(body, "name")?, &app, now)?;
        let (reason, text) = (field(body, "reason")?, field(body, "text")?);
        if let Some(origin) = body.get("origin") {
            let origin = origin.as_str().unwrap_or_default();
            if origin.len() > MAX_ORIGIN || site_origin(origin).as_deref() != Some(origin) {
                return Err(NodeError::bad_format("origin: scheme://host[:port] of the page"));
            }
            if !self.origin_shows(&app, origin, now).await {
                return Err(not_allowed());
            }
        }
        self.login_report(&account.id, &app, reason, text, now).await
    }

    async fn site_token(&self, body: &Map<String, Value>, now: i64) -> NodeResult<Value> {
        let key = key_of(body)?;
        let app = Id::parse(field(body, "app")?)?;
        let (net, hash) = (self.inner.net.to_string(), sha256(&key));
        let stored = self.blocking(move |store| store.login_site_key(&net, &hash, now)).await?.ok_or_else(ended)?;
        if stored.app != app.as_str() {
            // Somebody else's app: the key stays for its own (no oracle beyond "does not hold").
            return Err(ended());
        }
        match self.site_account(&stored, &app, now).await? {
            Some(account) => self.app_token(&account, &app, now),
            None => {
                let (net, hash) = (self.inner.net.to_string(), sha256(&key));
                self.blocking(move |store| store.login_site_key_remove(&net, &hash)).await?;
                Err(ended())
            }
        }
    }

    /// The account of a stored key if the key still holds: the device is in the account, the consent is given, the
    /// origin may show the website.
    async fn site_account(&self, stored: &SiteKey, app: &Id, now: i64) -> NodeResult<Option<Account>> {
        let Ok(id) = Id::parse(&stored.account) else { return Ok(None) };
        let Some(account) = self.account(&id).await? else { return Ok(None) };
        if account.device(&stored.cred_id).is_none() || !account.allows(app) {
            return Ok(None);
        }
        let shows = match &stored.via {
            Some(via) => Id::parse(via)
                .is_ok_and(|via| self.with_core(|core| sealed_card(&core.state, &via, now).is_some()).unwrap_or(false)),
            None => self.origin_shows(app, &stored.origin, now).await,
        };
        Ok(shows.then_some(account))
    }

    /// Who vouches for a page of the Bridge-Browser at `origin` on its PC (docs/11 §23.7): `via` is a request to this
    /// node, `op` [`VIA_OP`], at most [`VIA_MS`] old, for exactly `app` and `origin`, signed by an identity with an
    /// active seal, its nonce not seen before. Its form wrong: `400`; anything else: `403 ORIGIN_NOT_ALLOWED`.
    fn vouched_by(&self, via: &Value, app: &Id, origin: &str, now: i64) -> NodeResult<Id> {
        let request = SignedRequest::from_value(via.clone())?;
        let fresh = request.iat() <= now.saturating_add(CLOCK_SKEW_MS) && now.saturating_sub(request.iat()) <= VIA_MS;
        if request.aud() != self.inner.identity.id() || request.op() != VIA_OP || !fresh {
            return Err(not_allowed());
        }
        if request.body() != &json!({"app": app.as_str(), "origin": origin}) {
            return Err(not_allowed());
        }
        let card = self.with_core(|core| sealed_card(&core.state, request.iss(), now)).ok().flatten();
        if !card.is_some_and(|card| request.verify(&card).is_ok()) {
            return Err(not_allowed());
        }
        let until = request.iat().saturating_add(VIA_MS + CLOCK_SKEW_MS);
        self.inner.guard.remember_nonce(request.iss(), request.nonce(), until, now)?;
        Ok(request.iss().clone())
    }

    async fn site_end(&self, body: &Map<String, Value>) -> NodeResult<Value> {
        let key = key_of(body)?;
        let (net, hash) = (self.inner.net.to_string(), sha256(&key));
        self.blocking(move |store| store.login_site_key_remove(&net, &hash)).await?;
        Ok(json!({"ok": true}))
    }

    /// Whether a page at `origin` may hold a website key for `app` (docs/11 §23.3): `origin` is the origin of a public
    /// address of a website entrance (level 3, it shows every website) or of a host that counts for the current version
    /// of `app` - fetched and checked by the reader - and shows the websites it hosts (§22.1).
    pub(crate) async fn origin_shows(&self, app: &Id, origin: &str, now: i64) -> bool {
        let entrance = self
            .with_core(|core| {
                core.state.website_entrances(now).iter().any(|(_, card)| card_has_origin(card.as_ref(), origin))
            })
            .unwrap_or(false);
        if entrance {
            return true;
        }
        let Some((_, hosts)) = self.app_view(app, true, now).await else { return false };
        self.with_core(|core| {
            hosts
                .iter()
                .any(|(id, card)| card_has_origin(card.as_ref(), origin) && shows_hosted_apps(&core.state, id, now))
        })
        .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_as_browsers_write_them() {
        assert_eq!(
            site_origin("https://pc.tail1234.ts.net/bridge4/testnetz").as_deref(),
            Some("https://pc.tail1234.ts.net")
        );
        assert_eq!(site_origin("https://pc.example:8443/x").as_deref(), Some("https://pc.example:8443"));
        assert_eq!(site_origin("https://PC.example:443/").as_deref(), Some("https://pc.example"), "default port away");
        assert_eq!(site_origin("http://localhost:7390").as_deref(), Some("http://localhost:7390"));
        assert_eq!(site_origin("http://localhost:80/").as_deref(), Some("http://localhost"));
        for bad in ["http://pc.example", "https://192.168.1.2", "ftp://x.example", "https://user@x.example", "x"] {
            assert_eq!(site_origin(bad), None, "{bad}");
        }
    }

    #[test]
    fn local_origins_are_this_pc_with_a_port() {
        for good in ["http://127.0.0.1:7390", "http://localhost:7390", "http://127.0.0.1:1", "http://127.0.0.1:65535"] {
            assert!(local_origin(good), "{good}");
        }
        for bad in [
            "http://127.0.0.1",
            "http://127.0.0.1:",
            "http://127.0.0.1:0",
            "http://127.0.0.1:07390",
            "http://127.0.0.1:+7390",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:7390/",
            "https://127.0.0.1:7390",
            "http://127.0.0.2:7390",
            "http://127.0.0.1.evil.example:7390",
            "http://LOCALHOST:7390",
            "http://[::1]:7390",
            "null",
        ] {
            assert!(!local_origin(bad), "{bad}");
        }
    }
}
