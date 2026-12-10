//! Hosting consent (schema 17, docs/07 §11.6, ADR 0038): which apps the operator of this node agreed to host,
//! declined, or was asked about. Only this node's decision - not in the log.
//!
//! The store checks nothing cryptographic - the node verified the version before. It enforces the bounds atomically
//! with the write: at most `per_owner` open requests of one owner and `max_asked` in all (beyond: [`Asked::Full`],
//! nothing stored), at most `max_rows` rows (a full table forgets its oldest decided row, never an open request).
//! Expired rows are deleted on the way and never returned. One row per app: a version of another owner replaces it.

use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::{Store, StoreResult};

/// The state of a consent row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    /// An owner asked: a version naming this node waits for the operator.
    Asked,
    /// The operator agreed to host this app of this owner.
    Accepted,
    /// The operator declined (or left): offers are refused without storing.
    Declined,
}

impl Consent {
    /// Wire and database name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Asked => "asked",
            Self::Accepted => "accepted",
            Self::Declined => "declined",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "asked" => Some(Self::Asked),
            "accepted" => Some(Self::Accepted),
            "declined" => Some(Self::Declined),
            _ => None,
        }
    }
}

/// One consent row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRow {
    /// App ID.
    pub app: String,
    /// Owner of the app (member ID) the decision is about.
    pub owner: String,
    /// State.
    pub state: Consent,
    /// Version number of the stored request (0 once decided).
    pub version: u64,
    /// When the row was written last (ms).
    pub at: i64,
    /// When it is forgotten (ms).
    pub until: i64,
    /// The asked version (canonical statement bytes) - only while asked.
    pub statement: Option<Vec<u8>>,
}

/// Bounds of the consent table (decided by the node).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsentLimits {
    /// Most open requests in all.
    pub max_asked: u64,
    /// Most open requests of one owner.
    pub per_owner: u64,
    /// Most rows in all.
    pub max_rows: u64,
}

/// What became of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// Stored (new, or it replaced an older version of the same request).
    Stored,
    /// Kept as it was: the stored request has a newer version.
    Older,
    /// Not stored: too many open requests (of this owner or in all).
    Full,
    /// Already decided for this owner (accepted or declined): nothing stored.
    Decided(Consent),
}

const COLUMNS: &str = "app, owner, state, version, at, until, statement";

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Option<ConsentRow>> {
    let state: String = row.get(2)?;
    let Some(state) = Consent::parse(&state) else { return Ok(None) };
    let version: i64 = row.get(3)?;
    Ok(Some(ConsentRow {
        app: row.get(0)?,
        owner: row.get(1)?,
        state,
        version: u64::try_from(version).unwrap_or(0),
        at: row.get(4)?,
        until: row.get(5)?,
        statement: row.get(6)?,
    }))
}

/// Makes room for one more row: forgets the oldest decided row. `false`: the table holds only open requests.
fn make_room(transaction: &rusqlite::Transaction<'_>, max_rows: u64) -> rusqlite::Result<bool> {
    let rows: i64 = transaction.query_row("SELECT COUNT(*) FROM app_consent", [], |row| row.get(0))?;
    if u64::try_from(rows).unwrap_or(u64::MAX) < max_rows {
        return Ok(true);
    }
    let removed = transaction.execute(
        "DELETE FROM app_consent WHERE app = (SELECT app FROM app_consent WHERE state != 'asked' ORDER BY at, app
         LIMIT 1)",
        [],
    )?;
    Ok(removed > 0)
}

impl Store {
    /// The consent row of `app`, if one holds at `now`.
    pub fn consent_get(&self, app: &str, now: i64) -> StoreResult<Option<ConsentRow>> {
        let connection = self.lock()?;
        let row = connection
            .query_row(
                &format!("SELECT {COLUMNS} FROM app_consent WHERE app = ?1 AND until > ?2"),
                params![app, now],
                read_row,
            )
            .optional()?;
        Ok(row.flatten())
    }

    /// Stores an open request (`row.state` is ignored: it becomes [`Consent::Asked`]); see [`Asked`].
    pub fn consent_ask(&self, row: &ConsentRow, limits: &ConsentLimits, now: i64) -> StoreResult<Asked> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute("DELETE FROM app_consent WHERE until <= ?1", [now])?;
        let known: Option<(String, String, i64)> = transaction
            .query_row("SELECT owner, state, version FROM app_consent WHERE app = ?1", [&row.app], |found| {
                Ok((found.get(0)?, found.get(1)?, found.get(2)?))
            })
            .optional()?;
        let version = i64::try_from(row.version).unwrap_or(i64::MAX);
        if let Some((owner, state, stored)) = known {
            let state = Consent::parse(&state).unwrap_or(Consent::Declined);
            if owner == row.owner {
                if state != Consent::Asked {
                    return Ok(Asked::Decided(state));
                }
                if stored > version {
                    return Ok(Asked::Older);
                }
                transaction.execute(
                    "UPDATE app_consent SET version = ?2, at = ?3, until = ?4, statement = ?5 WHERE app = ?1",
                    params![row.app, version, now, row.until, row.statement],
                )?;
                transaction.commit()?;
                return Ok(Asked::Stored);
            }
            // Another owner: its decision does not count for this one.
            transaction.execute("DELETE FROM app_consent WHERE app = ?1", [&row.app])?;
        }
        let count = |sql: &str, owner: Option<&str>| -> rusqlite::Result<u64> {
            let found: i64 = match owner {
                Some(owner) => transaction.query_row(sql, [owner], |found| found.get(0))?,
                None => transaction.query_row(sql, [], |found| found.get(0))?,
            };
            Ok(u64::try_from(found).unwrap_or(u64::MAX))
        };
        let of_owner =
            count("SELECT COUNT(*) FROM app_consent WHERE state = 'asked' AND owner = ?1", Some(&row.owner))?;
        let asked = count("SELECT COUNT(*) FROM app_consent WHERE state = 'asked'", None)?;
        if of_owner >= limits.per_owner || asked >= limits.max_asked || !make_room(&transaction, limits.max_rows)? {
            return Ok(Asked::Full);
        }
        transaction.execute(
            "INSERT INTO app_consent (app, owner, state, version, at, until, statement)
             VALUES (?1, ?2, 'asked', ?3, ?4, ?5, ?6)",
            params![row.app, row.owner, version, now, row.until, row.statement],
        )?;
        transaction.commit()?;
        Ok(Asked::Stored)
    }

    /// Records a decision (accepted or declined) about `app` of `owner` until `until`: replaces any row of the app
    /// (the stored request is dropped). `false`: the table is full of open requests.
    pub fn consent_decide(
        &self,
        app: &str,
        owner: &str,
        state: Consent,
        until: i64,
        limits: &ConsentLimits,
        now: i64,
    ) -> StoreResult<bool> {
        let mut connection = self.lock()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute("DELETE FROM app_consent WHERE until <= ?1 OR app = ?2", params![now, app])?;
        if !make_room(&transaction, limits.max_rows)? {
            return Ok(false);
        }
        transaction.execute(
            "INSERT INTO app_consent (app, owner, state, version, at, until, statement)
             VALUES (?1, ?2, ?3, 0, ?4, ?5, NULL)",
            params![app, owner, state.as_str(), now, until],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    /// The rows in `state` that hold at `now`, newest first (at most `max`).
    pub fn consent_list(&self, state: Consent, max: usize, now: i64) -> StoreResult<Vec<ConsentRow>> {
        let connection = self.lock()?;
        let mut statement = connection.prepare(&format!(
            "SELECT {COLUMNS} FROM app_consent WHERE state = ?1 AND until > ?2 ORDER BY at DESC, app LIMIT ?3"
        ))?;
        let max = i64::try_from(max).unwrap_or(i64::MAX);
        let rows = statement.query_map(params![state.as_str(), now, max], read_row)?;
        let mut list = Vec::new();
        for row in rows {
            if let Some(row) = row? {
                list.push(row);
            }
        }
        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_794_200_000_000;
    const LIMITS: ConsentLimits = ConsentLimits { max_asked: 3, per_owner: 2, max_rows: 5 };

    fn ask(app: &str, owner: &str, version: u64) -> ConsentRow {
        ConsentRow {
            app: app.into(),
            owner: owner.into(),
            state: Consent::Asked,
            version,
            at: 0,
            until: NOW + 1000,
            statement: Some(format!("{app}-{version}").into_bytes()),
        }
    }

    #[test]
    fn a_request_is_stored_replaced_and_decided() -> StoreResult<()> {
        let store = Store::open_in_memory()?;
        assert_eq!(store.consent_get("a", NOW)?, None);
        assert_eq!(store.consent_ask(&ask("a", "o", 1), &LIMITS, NOW)?, Asked::Stored);
        assert_eq!(store.consent_ask(&ask("a", "o", 3), &LIMITS, NOW)?, Asked::Stored);
        assert_eq!(store.consent_ask(&ask("a", "o", 2), &LIMITS, NOW)?, Asked::Older);
        let row = store.consent_get("a", NOW)?.ok_or(crate::StoreError::Poisoned)?;
        assert_eq!((row.state, row.version, row.statement.as_deref()), (Consent::Asked, 3, Some(&b"a-3"[..])));
        assert_eq!(store.consent_list(Consent::Asked, 10, NOW)?.len(), 1);
        assert!(store.consent_decide("a", "o", Consent::Declined, NOW + 5000, &LIMITS, NOW)?);
        let row = store.consent_get("a", NOW)?.ok_or(crate::StoreError::Poisoned)?;
        assert_eq!((row.state, row.statement), (Consent::Declined, None));
        // Declined: a new version of the same owner is not stored.
        assert_eq!(store.consent_ask(&ask("a", "o", 4), &LIMITS, NOW)?, Asked::Decided(Consent::Declined));
        // Another owner of the same app ID asks anew.
        assert_eq!(store.consent_ask(&ask("a", "x", 1), &LIMITS, NOW)?, Asked::Stored);
        assert_eq!(store.consent_get("a", NOW)?.map(|row| row.owner), Some("x".into()));
        Ok(())
    }

    #[test]
    fn requests_are_bounded_per_owner_and_in_all() -> StoreResult<()> {
        let store = Store::open_in_memory()?;
        assert_eq!(store.consent_ask(&ask("a1", "o", 1), &LIMITS, NOW)?, Asked::Stored);
        assert_eq!(store.consent_ask(&ask("a2", "o", 1), &LIMITS, NOW)?, Asked::Stored);
        assert_eq!(store.consent_ask(&ask("a3", "o", 1), &LIMITS, NOW)?, Asked::Full, "per owner");
        assert_eq!(store.consent_ask(&ask("b1", "p", 1), &LIMITS, NOW)?, Asked::Stored);
        assert_eq!(store.consent_ask(&ask("c1", "q", 1), &LIMITS, NOW)?, Asked::Full, "in all");
        // A decision frees a slot of the open requests.
        assert!(store.consent_decide("a1", "o", Consent::Accepted, NOW + 5000, &LIMITS, NOW)?);
        assert_eq!(store.consent_ask(&ask("c1", "q", 1), &LIMITS, NOW)?, Asked::Stored);
        assert_eq!(store.consent_list(Consent::Asked, 10, NOW)?.len(), 3);
        assert_eq!(store.consent_list(Consent::Accepted, 10, NOW)?.len(), 1);
        Ok(())
    }

    #[test]
    fn a_full_table_forgets_the_oldest_decision_and_rows_expire() -> StoreResult<()> {
        let store = Store::open_in_memory()?;
        for (i, app) in ["d1", "d2", "d3", "d4"].into_iter().enumerate() {
            let at = NOW + i64::try_from(i).unwrap_or(0);
            assert!(store.consent_decide(app, "o", Consent::Declined, NOW + 5000, &LIMITS, at)?);
        }
        assert_eq!(store.consent_ask(&ask("a1", "o", 1), &LIMITS, NOW + 10)?, Asked::Stored);
        // Five rows: the next decision forgets the oldest decided one (d1), never the open request.
        assert!(store.consent_decide("d5", "o", Consent::Declined, NOW + 5000, &LIMITS, NOW + 11)?);
        assert_eq!(store.consent_get("d1", NOW + 11)?, None);
        assert!(store.consent_get("a1", NOW + 11)?.is_some());
        // Expired rows are neither returned nor counted.
        assert_eq!(store.consent_get("a1", NOW + 1000)?, None);
        assert!(store.consent_list(Consent::Asked, 10, NOW + 1000)?.is_empty());
        assert_eq!(store.consent_ask(&ask("a2", "o", 1), &LIMITS, NOW + 6000)?, Asked::Stored);
        Ok(())
    }

    #[test]
    fn a_table_of_open_requests_takes_no_decision() -> StoreResult<()> {
        let store = Store::open_in_memory()?;
        let tight = ConsentLimits { max_asked: 10, per_owner: 10, max_rows: 2 };
        assert_eq!(store.consent_ask(&ask("a1", "o", 1), &tight, NOW)?, Asked::Stored);
        assert_eq!(store.consent_ask(&ask("a2", "o", 1), &tight, NOW)?, Asked::Stored);
        assert_eq!(store.consent_ask(&ask("a3", "o", 1), &tight, NOW)?, Asked::Full);
        assert!(!store.consent_decide("x", "o", Consent::Declined, NOW + 5000, &tight, NOW)?);
        // Deciding an app that has a row replaces it (no extra room needed).
        assert!(store.consent_decide("a1", "o", Consent::Accepted, NOW + 5000, &tight, NOW)?);
        Ok(())
    }
}
