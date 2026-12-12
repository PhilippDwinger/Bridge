//! The network state (docs/06 §6, ADR 0009): built only by replaying the log in order. Every node computes it
//! itself and gets the same result - [`NetState`] is a pure function of the entries.
//!
//! Rules (precisely):
//! - Entry 0 must be the genesis manifest, otherwise the whole log is invalid.
//! - Every further entry is checked at its position and at its time `t = max(iat, log clock)`; the log clock is
//!   the largest `t` of all accepted entries so far (monotonic, from the entries alone - no head times, so all nodes
//!   agree). An entry is skipped (does not count, stops nothing) if any check fails: canonical form, network, log
//!   kind, `exp > t`, not revoked/replaced, rights of all signers at `t`, signatures, limits.
//! - Grants (delegation, invite, member, seal) are active at time T if `iat − 5 min ≤ T < exp` and they are still
//!   current (not revoked, not replaced by a newer one). A newer grant for the same thing replaces the older one
//!   (newer = larger `iat`, ties by hash); replaced statements count as revoked, so they can never come back.
//!   Statements are identified by their hash *without signatures* (`Statement::hash_bytes`), so another set of
//!   signers for the same content is the same statement.
//! - A membership is replaced only by its issuer, by an admin with `members` (or the master), or once it has
//!   expired; a replacement by a non-admin never shortens it (no gateway can evict members it did not admit).
//! - Restrictions (ban, revoke) take effect at their position and stay until `exp` (bans) or forever (revoke) -
//!   fail closed.
//! - `revoke identity X` (master, or an admin with `members` + `seals` if X is not an active admin) removes
//!   everything X received (delegation only by the master, membership, seals) and voids every grant for X with
//!   `iat ≤ t` (so old statements can not be re-appended). New grants with a later `iat` are possible.
//! - `cascade: true` (master only) additionally marks X as compromised for good: X can no longer sign or receive
//!   anything, and every invite, member, seal and ban X issued (alone or as one of several signers) is removed.
//!   Revocations X issued stay (undo them one by one with new grants).
//! - A start gateway that was ever revoked as identity stays out of the start-gateway exception for good (a
//!   bounded set; when it is full, the exception ends for all start gateways - fail closed).
//! - `revoke statement H`: the master, an original signer of H, or an admin with the matching right (members for
//!   member/invite, seals for seal, bans for ban; delegations only by the master). Manifests and revocations can
//!   not be revoked (a new manifest version / a new grant is the way).
//! - Entries signed by the master key do not count against `limits.log_entries_per_day`; revoke and ban have a
//!   reserve of 10 % above the limit, so admins can still act after a flood. Each admin bans at most
//!   [`MAX_BANS_PER_ADMIN_PER_DAY`] identities per day; the master key is exempt and has a reserve in the ban table
//!   that admins can not fill.
//! - The log rules (operators, witnesses, threshold) for a head of size n are those of the manifest in force after
//!   the first n − 1 entries (docs/06 §5): a head that ends exactly with a manifest change is still checked
//!   against the rules from before it. [`NetState::rules_for_head`] answers this from a bounded history. The
//!   transition head of a change by a manifest signed by the net key alone may carry the net key's cosignature
//!   instead of the witness quorum - if the head is signed by the *first* log operator of the rules before it
//!   (rescue, ADR 0012, [`NetState::check_witnessed`]).
//! - A follower that passes a change of the log rules while catching up takes the new rules only with that change's
//!   transition head under the old ones ([`NetState::apply_tracked`], [`Transitions::verify`],
//!   [`Transitions::endorsement`], ADR 0013).
//! - Key cards (`card_of`): for sealed identities the newest card among their current seals, newest by
//!   `min(card iat, seal iat)` (docs/06 §2, §6). A seal whose card's `iat` is more than 5 minutes after the seal's
//!   own `iat` is skipped - a card from the future would otherwise win for good.
//!
//! - Watchers (docs/06 §11, ADR 0016): an identity with an active seal of level ≥ 2 with the service `watch` and its
//!   card signs level-1 seals alone ([`NetState::check_watch_seal`]): subject a member (not the watcher), either a
//!   member seal (no card, no services, membership at least `member_age` old and the last ban ended at least that
//!   long ago) or a node seal (node card with addresses, services ⊆ [`WATCH_SERVICES`]); lifetime ≤ `seal_s`; it
//!   replaces only its own level-1 seal or an orphaned one (issued by a watcher that is none any more); at most
//!   `seals_per_day` seals per watcher and day (replay time). No cascade when a watcher ends.
//! - Seals of watchers live in their own table, bounded by `limits.members` (one level-1 seal per member, plus room
//!   for the churn of members); seals of admins and the master key keep all of [`MAX_SEALS`] (review 8). Entries of
//!   watchers (their seals and the revocations of them) count against their own pool of `log_entries_per_day`, not
//!   against the one of admins and gateways. A membership's age counts from the replay time it was accepted at (the
//!   log clock), not from its `iat` - a back-dated membership is not older.
//!
//! - Names and labels (docs/08 §3-§5, review 9): names count in their own pool of `log_entries_per_day` (with the
//!   revocations of names by their own signers), at most quota + [`NAME_ENTRIES_EXTRA_PER_DAY`] name entries per owner
//!   and day, a change of the same name at most once a day outside the last 30 days before its expiry. Replaced or
//!   revoked name statements are not remembered in the revocation table but as one floor per name (bounded, fail
//!   closed). A label of a name holds only for the owner it was accepted under; 18+ from any side wins.
//!
//! Only the log operator additionally refuses manifest changes whose log rules can not be met (first operator and
//! `witness_threshold` witnesses sealed with a card and the service - [`NetState::validate_candidate`]); replay does
//! not check that.
//!
//! Expired grants are forgotten once the log clock is 5 minutes past their `exp`; all maps are bounded.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bridge_core::statement::MAX_STATEMENT_LIFETIME_MS;
use bridge_core::{CLOCK_SKEW_MS, Id, KeyCard, Statement};

use crate::Cards;
use crate::backup::{Backup, MAX_BACKUP_LIFETIME_MS};
use crate::error::{NetError, NetResult};
use crate::federation::{Federation, MAX_FEDERATIONS};
use crate::keeper::{KEEPER_ENTRIES_PER_DAY, Keeper, MAX_KEEPER_LEVEL, MAX_KEEPER_LIFETIME_MS, MAX_NODES_PER_KEEPER};
use crate::log::{Head, MAX_ENTRY_BYTES, WitnessedHead, parse_entry, verify_head};
use crate::merkle::{Hash, MAX_TREE_SIZE, Tree};
use crate::names::{
    AdultPolicy, Category, Label, LabelTarget, MAX_NAME_LIFETIME_MS, Name, NameKind, NameRules,
    description_is_reserved, fold, name_is_reserved, reserved_skeletons, search_words, skeleton, split_address,
};
use crate::retire::{MAX_RETIRE_LIFETIME_MS, MIN_RETIRE_LIFETIME_MS, Retire};
use crate::statements::{
    Ban, Body, DAY_MS, Delegation, Invite, JoinMode, Kind, LogRules, Manifest, Member, Revoke, RevokeTarget, Right,
    Rights, Seal, Service, Services, WATCH_SERVICES, WatchRules,
};

/// Maximum number of admins (current delegations).
pub const MAX_ADMINS: usize = 10_000;
/// Maximum number of current seals signed by admins or the master key (one per subject and level). Seals of watchers
/// have their own table ([`NetState::watch_seal_limit`]): they can never fill this one (review 8).
pub const MAX_SEALS: usize = 10_000;
/// Maximum number of current bans issued by admins.
pub const MAX_BANS: usize = 10_000;
/// Room in the ban table that only the master key can use (admins can never block it).
pub const MASTER_BAN_RESERVE: usize = 1_000;
/// Maximum number of bans one admin issues per day (by replay time).
pub const MAX_BANS_PER_ADMIN_PER_DAY: u32 = 1_000;
/// Maximum number of current bans of one identity.
pub const MAX_BANS_PER_SUBJECT: usize = 8;
/// Maximum number of current invites.
pub const MAX_INVITES: usize = 10_000;
/// Maximum number of identities revoked with `cascade`.
pub const MAX_COMPROMISED: usize = 10_000;
/// Maximum number of remembered revoked or replaced statements that have not expired yet.
pub const MAX_REVOKED: usize = 1_000_000;
/// Maximum number of remembered identity revocations.
pub const MAX_IDENTITY_REVOCATIONS: usize = 1_000_000;
/// Maximum number of start gateways remembered as revoked for good (beyond: the start-gateway exception ends).
pub const MAX_REVOKED_START_GATEWAYS: usize = 1_024;
/// Maximum number of remembered changes of the log rules (a head needs at most the last two).
pub const MAX_RULES_HISTORY: usize = 64;
/// Most signature checks [`NetState::rules_ahead`] makes for the entries ahead of one head (manifests and the
/// delegations of their signers). More: the head is refused, nothing is replayed (fail closed).
pub const MAX_AHEAD_CHECKS: usize = 64;
/// Most identities whose latest ban end the state remembers for the watchers' member rule (docs/06 §11.2).
pub const MAX_BAN_HISTORY: usize = 100_000;
/// How long the end of a ban is remembered: the longest `member_age_s` plus the longest watcher seal (a seal's `iat`
/// can lie that far before the log clock) plus a day.
pub const BAN_MEMORY_MS: i64 = (365 + 90 + 1) * DAY_MS;
/// Most names in a network (docs/08 §3).
pub const MAX_NAMES: usize = 100_000;
/// Most labels in a network (docs/08 §5).
pub const MAX_LABELS: usize = 100_000;
/// Most deleted apps (`retire`) in effect at once (docs/07 §10; beyond: no further deletion, fail closed).
pub const MAX_RETIRED: usize = 100_000;
/// Most results of one name search.
pub const MAX_SEARCH_RESULTS: usize = 50;
/// Longest search query (characters).
pub const MAX_QUERY_CHARS: usize = 64;
/// Most names whose standing one search checks (review 9): the work of a search is bounded whatever the query - one
/// pass of cheap string comparisons over the names, then at most this many standing checks, best rank first.
pub const MAX_SEARCH_CHECKS: usize = 2_000;
/// Most names on a public start page (docs/11 §4).
pub const MAX_PUBLIC_NAMES: usize = 100;
/// Name entries one owner may make per day (replay time) on top of the quota of its level (review 9): new names,
/// renewals and changes together.
pub const NAME_ENTRIES_EXTRA_PER_DAY: u64 = 2;
/// The same owner changes or renews a name in effect at most once per this time - except within
/// [`NAME_RENEWAL_WINDOW_MS`] before it expires (review 9).
pub const NAME_CHANGE_INTERVAL_MS: i64 = DAY_MS;
/// A name in effect may be renewed at any time this close to its expiry.
pub const NAME_RENEWAL_WINDOW_MS: i64 = 30 * DAY_MS;
/// Most remembered "floors" of names no longer in effect (review 9): the newest statement of a name that was removed,
/// so no older one can come back. Beyond: name statements up to the newest dropped floor are refused (fail closed).
pub const MAX_NAME_FLOORS: usize = 200_000;
/// Most key cards taken from entries ahead.
const MAX_AHEAD_CARDS: usize = 4_096;
/// Most manifests (in the version window) and most `rules` delegations kept from entries ahead.
const MAX_AHEAD_MANIFESTS: usize = 256;
const MAX_AHEAD_DELEGATIONS: usize = 1_024;

/// What replaying one entry did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// The entry is valid and changed the state.
    Accepted,
    /// The entry is invalid and does not count (the reason is given).
    Skipped(NetError),
}

// ---------------------------------------------------------------------------------------------------------------
// Grants

/// Identifies a current grant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Delegation(Id),
    Member(Id),
    Seal(Id, u8),
    Ban(Id, Hash),
    Invite(Hash),
    Name(String),
    Label(LabelTarget),
    Federation(Id),
    Retire(Id),
    /// The owner backup (docs/12 §10): one per network.
    Backup,
    /// The keeper of a node (docs/07 §11.1), by node.
    Keeper(Id),
}

#[derive(Debug, Clone, PartialEq)]
enum Data {
    Delegation {
        rights: Rights,
        card: Box<KeyCard>,
    },
    /// `accepted`: the replay time the membership was accepted at (its age for the watchers counts from there).
    Member {
        accepted: i64,
    },
    /// `by_watcher`: signed by a watcher alone (docs/06 §11) - such a seal is orphaned once its issuer is no watcher.
    Seal {
        services: Services,
        card: Option<Box<KeyCard>>,
        by_watcher: bool,
    },
    Ban,
    Invite {
        uses: u32,
        used: u32,
    },
    Name(Box<NameData>),
    /// `owner`: for a label of a name, the owner of that name when the label was accepted (`None`: nobody held it) -
    /// the label holds only while the name has this owner (review 9).
    Label {
        category: Category,
        owner: Option<Id>,
    },
    /// A connection to another network (docs/10 §6): its gateways and the statement itself (clients check it).
    Federation(Box<FederationData>),
    /// An app deleted by its owner (docs/07 §10).
    Retire {
        owner: Id,
    },
    /// The app holding the owner backup (docs/12 §10).
    Backup {
        app: Id,
    },
    /// The keeper of a node (docs/07 §11.1) and both cards (they verify revocations by node or keeper).
    Keeper {
        keeper: Id,
        node_card: Box<KeyCard>,
        card: Box<KeyCard>,
    },
}

/// A federation in effect.
#[derive(Debug, Clone, PartialEq)]
struct FederationData {
    body: Federation,
    statement: Vec<u8>,
}

/// A federation in effect, as the node needs it (docs/10 §6).
#[derive(Debug, Clone, PartialEq)]
pub struct FederationInfo {
    /// The other network's gateways listed by this network.
    pub gateways: Vec<KeyCard>,
    /// The `federation` statement (canonical bytes, signatures included) - clients check it themselves.
    pub statement: Vec<u8>,
}

/// A name in effect: its body, its confusable skeleton (docs/08 §3, §4) and what the search and the checks need
/// precomputed (review 9 - nothing is cloned or computed per search hit).
#[derive(Debug, Clone, PartialEq)]
struct NameData {
    body: Name,
    skeleton: String,
    /// The name or one of its tags contains a reserved word of the current manifest.
    reserved: bool,
    /// A word of the description contains a reserved word of the current manifest.
    description_reserved: bool,
    /// The description's words for the search ([`search_words`]).
    words: String,
    /// The replay time it was accepted at (the interval between changes counts from there).
    accepted: i64,
}

impl NameData {
    fn new(body: Name, reserved: &[String], accepted: i64) -> Self {
        let skeleton = skeleton(&body.name);
        let words = search_words(&body.description);
        let mut data = Self { body, skeleton, reserved: false, description_reserved: false, words, accepted };
        data.mark_reserved(reserved);
        data
    }

    /// Computes the reserved flags (again after the manifest changed its reserved words).
    fn mark_reserved(&mut self, reserved: &[String]) {
        self.reserved = name_is_reserved(&self.skeleton, &self.body.tags, reserved);
        self.description_reserved = description_is_reserved(&self.body.description, reserved);
    }
}

/// A statement that is currently in effect.
#[derive(Debug, Clone, PartialEq)]
struct Grant {
    hash: Hash,
    iat: i64,
    exp: i64,
    issuers: Vec<Id>,
    data: Data,
}

impl Grant {
    fn active(&self, at: i64) -> bool {
        self.iat.saturating_sub(CLOCK_SKEW_MS) <= at && at < self.exp
    }

    fn newer_than(&self, other: &Grant) -> bool {
        (self.iat, self.hash) > (other.iat, other.hash)
    }
}

/// All current grants, with an index by statement hash (revocation) and by expiry (forgetting).
#[derive(Debug, Clone, Default, PartialEq)]
struct Grants {
    delegations: BTreeMap<Id, Grant>,
    members: BTreeMap<Id, Grant>,
    seals: BTreeMap<(Id, u8), Grant>,
    bans: BTreeMap<(Id, Hash), Grant>,
    invites: BTreeMap<Hash, Grant>,
    names: BTreeMap<String, Grant>,
    federations: BTreeMap<Id, Grant>,
    /// Deleted apps (`retire`), by app ID.
    retired: BTreeMap<Id, Grant>,
    /// The owner backup (`backup`).
    backup: Option<Grant>,
    /// Keepers of nodes (`keeper`), by node, and the nodes of each keeper.
    keepers: BTreeMap<Id, Grant>,
    nodes_by_keeper: BTreeMap<Id, BTreeSet<Id>>,
    /// Labels of names and of IDs (two maps, so a lookup needs no allocation).
    name_labels: BTreeMap<String, Grant>,
    id_labels: BTreeMap<Id, Grant>,
    /// Skeleton → the name that holds it (one per skeleton: confusables can not both hold).
    name_skeletons: BTreeMap<String, String>,
    names_by_owner: BTreeMap<Id, BTreeSet<String>>,
    names_by_target: BTreeMap<Id, BTreeSet<String>>,
    by_hash: BTreeMap<Hash, Key>,
    by_exp: BTreeSet<(i64, Key)>,
    /// How many of `seals` were signed by a watcher alone (their own table, review 8).
    watch_seals: usize,
    /// Names no longer in effect → `(iat, hash)` of their newest statement (review 9): no statement of that name that
    /// is not newer can come back. Replaced and revoked name statements are not kept in `revoked` (renewals would
    /// fill it), this one entry per name is enough. Forgotten when every older statement has expired.
    name_floors: Expiring<String, (i64, Hash)>,
    /// The floors were full: name statements issued up to this time are refused (fail closed).
    name_floor_closed: Option<i64>,
}

/// Whether a grant is a seal signed by a watcher alone.
fn by_watcher(grant: &Grant) -> bool {
    matches!(grant.data, Data::Seal { by_watcher: true, .. })
}

impl Grants {
    fn get(&self, key: &Key) -> Option<&Grant> {
        match key {
            Key::Delegation(id) => self.delegations.get(id),
            Key::Member(id) => self.members.get(id),
            Key::Seal(id, level) => self.seals.get(&(id.clone(), *level)),
            Key::Ban(id, hash) => self.bans.get(&(id.clone(), *hash)),
            Key::Invite(code) => self.invites.get(code),
            Key::Name(name) => self.names.get(name),
            Key::Label(LabelTarget::Name(name)) => self.name_labels.get(name),
            Key::Label(LabelTarget::Id(id)) => self.id_labels.get(id),
            Key::Federation(peer) => self.federations.get(peer),
            Key::Retire(app) => self.retired.get(app),
            Key::Backup => self.backup.as_ref(),
            Key::Keeper(node) => self.keepers.get(node),
        }
    }

    fn label_count(&self) -> usize {
        self.name_labels.len().saturating_add(self.id_labels.len())
    }

    /// Inserts or replaces; returns the replaced grant (a replaced name leaves no floor: the new one is newer).
    fn insert(&mut self, key: Key, grant: Grant) -> Option<Grant> {
        let old = self.remove_inner(&key, false);
        self.by_hash.insert(grant.hash, key.clone());
        self.by_exp.insert((grant.exp, key.clone()));
        if by_watcher(&grant) {
            self.watch_seals = self.watch_seals.saturating_add(1);
        }
        if let (Key::Name(name), Data::Name(data)) = (&key, &grant.data) {
            self.name_skeletons.insert(data.skeleton.clone(), name.clone());
            self.names_by_owner.entry(data.body.owner.clone()).or_default().insert(name.clone());
            self.names_by_target.entry(data.body.target.clone()).or_default().insert(name.clone());
        }
        if let (Key::Keeper(node), Data::Keeper { keeper, .. }) = (&key, &grant.data) {
            self.nodes_by_keeper.entry(keeper.clone()).or_default().insert(node.clone());
        }
        match key {
            Key::Delegation(id) => self.delegations.insert(id, grant),
            Key::Member(id) => self.members.insert(id, grant),
            Key::Seal(id, level) => self.seals.insert((id, level), grant),
            Key::Ban(id, hash) => self.bans.insert((id, hash), grant),
            Key::Invite(code) => self.invites.insert(code, grant),
            Key::Name(name) => self.names.insert(name, grant),
            Key::Label(LabelTarget::Name(name)) => self.name_labels.insert(name, grant),
            Key::Label(LabelTarget::Id(id)) => self.id_labels.insert(id, grant),
            Key::Federation(peer) => self.federations.insert(peer, grant),
            Key::Retire(app) => self.retired.insert(app, grant),
            Key::Backup => self.backup.replace(grant),
            Key::Keeper(node) => self.keepers.insert(node, grant),
        };
        old
    }

    /// Removes a grant; a removed name leaves its floor.
    fn remove(&mut self, key: &Key) -> Option<Grant> {
        self.remove_inner(key, true)
    }

    fn remove_inner(&mut self, key: &Key, floor: bool) -> Option<Grant> {
        let grant = match key {
            Key::Delegation(id) => self.delegations.remove(id),
            Key::Member(id) => self.members.remove(id),
            Key::Seal(id, level) => self.seals.remove(&(id.clone(), *level)),
            Key::Ban(id, hash) => self.bans.remove(&(id.clone(), *hash)),
            Key::Invite(code) => self.invites.remove(code),
            Key::Name(name) => self.names.remove(name),
            Key::Label(LabelTarget::Name(name)) => self.name_labels.remove(name),
            Key::Label(LabelTarget::Id(id)) => self.id_labels.remove(id),
            Key::Federation(peer) => self.federations.remove(peer),
            Key::Retire(app) => self.retired.remove(app),
            Key::Backup => self.backup.take(),
            Key::Keeper(node) => self.keepers.remove(node),
        }?;
        if let (Key::Keeper(node), Data::Keeper { keeper, .. }) = (key, &grant.data) {
            if let Some(set) = self.nodes_by_keeper.get_mut(keeper) {
                set.remove(node);
                if set.is_empty() {
                    self.nodes_by_keeper.remove(keeper);
                }
            }
        }
        if let (Key::Name(name), Data::Name(data)) = (key, &grant.data) {
            if self.name_skeletons.get(&data.skeleton) == Some(name) {
                self.name_skeletons.remove(&data.skeleton);
            }
            unindex(&mut self.names_by_owner, &data.body.owner, name);
            unindex(&mut self.names_by_target, &data.body.target, name);
            if floor {
                self.note_floor(name, &grant);
            }
        }
        self.by_hash.remove(&grant.hash);
        self.by_exp.remove(&(grant.exp, key.clone()));
        if by_watcher(&grant) {
            self.watch_seals = self.watch_seals.saturating_sub(1);
        }
        Some(grant)
    }

    /// Forgets every grant with `exp ≤ before` (amortized O(log n) per grant).
    fn prune(&mut self, before: i64) {
        while let Some((exp, key)) = self.by_exp.first() {
            if *exp > before {
                break;
            }
            let key = key.clone();
            self.remove(&key);
        }
        self.name_floors.prune(before);
    }

    /// Remembers that no statement of `name` up to `grant` may come back: until every such statement has expired
    /// (their `iat` is not later, their lifetime at most a year). A full table closes all of them (fail closed).
    fn note_floor(&mut self, name: &str, grant: &Grant) {
        let floor = (grant.iat, grant.hash);
        if self.name_floors.get(name).is_some_and(|known| *known >= floor) {
            return;
        }
        if !self.name_floors.contains(name) && self.name_floors.len() >= MAX_NAME_FLOORS {
            self.name_floor_closed = Some(self.name_floor_closed.map_or(grant.iat, |closed| closed.max(grant.iat)));
            return;
        }
        let forget = grant.iat.saturating_add(MAX_NAME_LIFETIME_MS).saturating_add(CLOCK_SKEW_MS);
        self.name_floors.insert(name.to_owned(), forget, floor);
    }

    /// Whether a statement of `name` with `(iat, hash)` is not newer than one that was removed (or the floors were full
    /// up to its `iat`).
    fn below_floor(&self, name: &str, iat: i64, hash: &Hash) -> bool {
        self.name_floor_closed.is_some_and(|closed| iat <= closed)
            || self.name_floors.get(name).is_some_and(|floor| (iat, *hash) <= *floor)
    }

    fn seals_of<'a>(&'a self, id: &Id) -> impl DoubleEndedIterator<Item = (u8, &'a Grant)> + 'a {
        self.seals.range((id.clone(), 0)..=(id.clone(), u8::MAX)).map(|((_, level), grant)| (*level, grant))
    }

    fn bans_of<'a>(&'a self, id: &Id) -> impl Iterator<Item = &'a Grant> + 'a {
        self.bans.range((id.clone(), [0u8; 32])..=(id.clone(), [0xffu8; 32])).map(|(_, grant)| grant)
    }

    /// Keys of all grants and bans that `issuer` signed (delegations are only signed by the master).
    fn issued_by(&self, issuer: &Id) -> Vec<Key> {
        let mut keys = Vec::new();
        let issued = |grant: &Grant| grant.issuers.contains(issuer);
        keys.extend(self.members.iter().filter(|(_, g)| issued(g)).map(|(id, _)| Key::Member(id.clone())));
        keys.extend(self.seals.iter().filter(|(_, g)| issued(g)).map(|((id, l), _)| Key::Seal(id.clone(), *l)));
        keys.extend(self.invites.iter().filter(|(_, g)| issued(g)).map(|(code, _)| Key::Invite(*code)));
        keys.extend(self.bans.iter().filter(|(_, g)| issued(g)).map(|((id, hash), _)| Key::Ban(id.clone(), *hash)));
        keys.extend(self.names.iter().filter(|(_, g)| issued(g)).map(|(name, _)| Key::Name(name.clone())));
        keys.extend(
            self.name_labels
                .iter()
                .filter(|(_, g)| issued(g))
                .map(|(name, _)| Key::Label(LabelTarget::Name(name.clone()))),
        );
        keys.extend(
            self.id_labels.iter().filter(|(_, g)| issued(g)).map(|(id, _)| Key::Label(LabelTarget::Id(id.clone()))),
        );
        keys.extend(self.keepers.iter().filter(|(_, g)| issued(g)).map(|(node, _)| Key::Keeper(node.clone())));
        keys
    }

    /// The names of `id` as owner or target (for an identity revocation).
    fn names_of_identity(&self, id: &Id) -> BTreeSet<String> {
        let mut names = self.names_by_owner.get(id).cloned().unwrap_or_default();
        names.extend(self.names_by_target.get(id).iter().flat_map(|set| set.iter().cloned()));
        names
    }
}

/// Removes `name` from the set of `id` (and the set when it is empty).
fn unindex(index: &mut BTreeMap<Id, BTreeSet<String>>, id: &Id, name: &str) {
    if let Some(set) = index.get_mut(id) {
        set.remove(name);
        if set.is_empty() {
            index.remove(id);
        }
    }
}

/// A map whose entries are forgotten after their expiry (amortized O(log n)).
#[derive(Debug, Clone, PartialEq)]
struct Expiring<K: Ord + Clone, V> {
    items: BTreeMap<K, (i64, V)>,
    by_exp: BTreeSet<(i64, K)>,
}

impl<K: Ord + Clone, V> Default for Expiring<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord + Clone, V> Expiring<K, V> {
    fn new() -> Self {
        Self { items: BTreeMap::new(), by_exp: BTreeSet::new() }
    }

    fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: std::borrow::Borrow<Q>,
    {
        self.items.get(key).map(|(_, value)| value)
    }

    fn contains<Q: Ord + ?Sized>(&self, key: &Q) -> bool
    where
        K: std::borrow::Borrow<Q>,
    {
        self.items.contains_key(key)
    }

    fn len(&self) -> usize {
        self.items.len()
    }

    fn insert(&mut self, key: K, exp: i64, value: V) {
        if let Some((old_exp, _)) = self.items.insert(key.clone(), (exp, value)) {
            self.by_exp.remove(&(old_exp, key.clone()));
        }
        self.by_exp.insert((exp, key));
    }

    fn prune(&mut self, before: i64) {
        while let Some((exp, key)) = self.by_exp.first() {
            if *exp > before {
                break;
            }
            let key = key.clone();
            self.by_exp.remove(&(*exp, key.clone()));
            self.items.remove(&key);
        }
    }
}

/// Grants for an identity with `iat` up to these times are void (identity revocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cutoff {
    grants: i64,
    delegation: i64,
}

/// One change of the log rules (docs/06 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RulesChange {
    /// Log index of the manifest entry (0: the genesis).
    index: u64,
    /// The rules from then on.
    rules: LogRules,
    /// The manifest was signed by the net key alone: its transition head may carry the net key's cosignature instead
    /// of the witness quorum (rescue, ADR 0012).
    master_alone: bool,
}

/// What an accepted entry changes.
enum Effect {
    Manifest(Box<Manifest>, Hash),
    Grant(Key, Grant),
    Ban(Key, Grant, Option<Id>),
    Member(Key, Grant, Option<Hash>),
    /// The seal, whether it makes a gateway, and the watcher that signed it alone (counts against its budget).
    Seal(Key, Grant, bool, Option<Id>),
    RevokeStatement(Key),
    RevokeIdentity {
        id: Id,
        cascade: bool,
        by_master: bool,
    },
}

/// Which pool of `limits.log_entries_per_day` an entry counts against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pool {
    /// Signed by the master key: counts nowhere.
    Master,
    /// Admins, gateways, everybody else.
    General,
    /// A watcher's seal or its revocation of one (docs/06 §11.2, review 8).
    Watch,
    /// A name, or the revocation of a name by its owner or app key (review 9): names can not use up the entries of
    /// admins, gateways and watchers.
    Names,
}

/// A seal in effect, as the watchers see it (docs/06 §11).
#[derive(Debug, Clone, PartialEq)]
pub struct SealInfo {
    /// Level 1-3.
    pub level: u8,
    /// Hash of the statement (for `revoke`).
    pub hash: Hash,
    /// Issued at.
    pub iat: i64,
    /// Expires.
    pub exp: i64,
    /// Who signed it.
    pub issuers: Vec<Id>,
    /// Its services.
    pub services: Services,
    /// The subject's card in it.
    pub card: Option<KeyCard>,
    /// Signed by a watcher alone.
    pub by_watcher: bool,
}

impl SealInfo {
    fn of(level: u8, grant: &Grant) -> Option<Self> {
        match &grant.data {
            Data::Seal { services, card, by_watcher } => Some(Self {
                level,
                hash: grant.hash,
                iat: grant.iat,
                exp: grant.exp,
                issuers: grant.issuers.clone(),
                services: *services,
                card: card.as_deref().cloned(),
                by_watcher: *by_watcher,
            }),
            _ => None,
        }
    }

    /// Whether the seal is in effect at `at` (`iat − 5 min ≤ at < exp`).
    #[must_use]
    pub fn active(&self, at: i64) -> bool {
        self.iat.saturating_sub(CLOCK_SKEW_MS) <= at && at < self.exp
    }
}

// ---------------------------------------------------------------------------------------------------------------
// NetState

/// The state of one network, computed from its log (see module docs for the exact rules).
#[derive(Debug, Clone, PartialEq)]
pub struct NetState {
    net: Id,
    manifest: Manifest,
    manifest_hash: Hash,
    clock: i64,
    size: u64,
    day: i64,
    day_count: u64,
    /// Entries of watchers on `day` (their own pool, review 8).
    watch_day_count: u64,
    /// Name entries on `day` (their own pool, review 9).
    names_day_count: u64,
    /// Name entries per owner on `name_day` (cleared when the day changes; review 9).
    name_day: i64,
    names_today: BTreeMap<Id, u64>,
    /// `keeper` entries per node on `keeper_day` (cleared when the day changes).
    keeper_day: i64,
    keepers_today: BTreeMap<Id, u64>,
    /// The name rules of the current manifest, and the skeletons of its reserved words.
    name_rules: NameRules,
    reserved: Vec<String>,
    gateway_sealed: bool,
    grants: Grants,
    revoked: Expiring<Hash, ()>,
    cutoffs: Expiring<Id, Cutoff>,
    compromised: BTreeSet<Id>,
    /// Start gateways that were revoked as identity: never start gateways again (bounded).
    revoked_starts: BTreeSet<Id>,
    /// The start-gateway exception is over for everybody (the set above was full).
    starts_over: bool,
    /// Bans per admin on `ban_day` (cleared when the day changes).
    ban_day: i64,
    bans_today: BTreeMap<Id, u32>,
    /// Changes of the log rules (bounded, oldest first); the first is the genesis.
    rules: VecDeque<RulesChange>,
    /// Seals per watcher on `watch_day` (cleared when the day changes; docs/06 §11.2).
    watch_day: i64,
    watch_today: BTreeMap<Id, u64>,
    /// Latest end of a ban per identity, forgotten [`BAN_MEMORY_MS`] after it (bounded).
    ban_ends: Expiring<Id, i64>,
    /// The ban history was full: no member seal of a watcher before this time (fail closed).
    ban_history_closed_until: i64,
}

impl NetState {
    /// The state after the genesis manifest (log entry 0). Fails if it is not a valid genesis of `net`.
    pub fn genesis(net: &Id, entry: &[u8]) -> NetResult<Self> {
        let statement = parse_entry(entry)?;
        let manifest = Manifest::genesis(&statement, net)?;
        let clock = statement.times().0;
        let rules = VecDeque::from([RulesChange { index: 0, rules: manifest.log_rules(), master_alone: true }]);
        let name_rules = manifest.name_rules();
        let reserved = reserved_skeletons(&name_rules.reserved);
        Ok(Self {
            net: net.clone(),
            manifest,
            manifest_hash: statement.hash_bytes(),
            clock,
            size: 1,
            day: clock.div_euclid(DAY_MS),
            day_count: 0,
            watch_day_count: 0,
            names_day_count: 0,
            name_day: i64::MIN,
            names_today: BTreeMap::new(),
            keeper_day: i64::MIN,
            keepers_today: BTreeMap::new(),
            name_rules,
            reserved,
            gateway_sealed: false,
            grants: Grants::default(),
            revoked: Expiring::new(),
            cutoffs: Expiring::new(),
            compromised: BTreeSet::new(),
            revoked_starts: BTreeSet::new(),
            starts_over: false,
            ban_day: i64::MIN,
            bans_today: BTreeMap::new(),
            rules,
            watch_day: i64::MIN,
            watch_today: BTreeMap::new(),
            ban_ends: Expiring::new(),
            ban_history_closed_until: i64::MIN,
        })
    }

    /// Replays a whole log. Fails only if entry 0 is not a valid genesis (or the log is impossibly large); invalid
    /// later entries are skipped. Linear in the number of entries.
    pub fn replay(net: &Id, entries: &[Vec<u8>]) -> NetResult<Self> {
        if entries.len() as u64 > MAX_TREE_SIZE {
            return Err(NetError::TooLarge("log".into()));
        }
        let (genesis, rest) = entries.split_first().ok_or_else(|| NetError::NotFound("genesis entry".into()))?;
        let mut state = Self::genesis(net, genesis)?;
        for entry in rest {
            state.apply(entry);
        }
        Ok(state)
    }

    /// Applies the next log entry (index = [`NetState::size`] before the call). Never fails: invalid entries are
    /// skipped and the reason is returned.
    pub fn apply(&mut self, entry: &[u8]) -> Applied {
        self.size = self.size.saturating_add(1);
        let checked = parse_entry(entry).and_then(|statement| {
            let at = self.time_of(&statement);
            let (effect, pool) = self.check(&statement, at)?;
            Ok((statement, at, effect, pool))
        });
        match checked {
            Ok((statement, at, effect, pool)) => {
                self.commit(&statement, at, effect, pool);
                Applied::Accepted
            }
            Err(reason) => Applied::Skipped(reason),
        }
    }

    /// What a log operator asks before appending `statement` at real time `now_ms`: valid now (`iat` at most 5
    /// minutes ahead, not expired), at most 64 KiB, and it would be accepted as the next entry - with rights that
    /// hold both at its replay time and now (so expired admins can not slip in back-dated statements). A manifest
    /// that changes the log rules is only taken if they can be met (docs/06 §4 "Vorbeugung"): the first log
    /// operator has an active seal with its card and the service `log`, and at least `witness_threshold` of the
    /// witnesses have one with the service `witness`. Replay does not check this (it is no rule of the state).
    pub fn validate_candidate(&self, statement: &Statement, now_ms: i64) -> NetResult<()> {
        if statement.canonical_bytes().len() > MAX_ENTRY_BYTES {
            return Err(NetError::TooLarge("log entry".into()));
        }
        statement.check_time(now_ms)?;
        let at = self.time_of(statement);
        self.check(statement, at)?;
        let now = now_ms.max(self.clock);
        if now > at {
            self.check(statement, now)?;
        }
        if Kind::parse(statement.kind()) == Some(Kind::Manifest) {
            let rules = Manifest::from_body(statement.body())?.log_rules();
            if rules != self.manifest.log_rules() {
                self.check_rules_reachable(&rules, at)?;
                self.check_rules_reachable(&rules, now)?;
            }
        }
        Ok(())
    }

    /// The log rules can be met at `at`: the first operator and `witness_threshold` witnesses are sealed for it.
    fn check_rules_reachable(&self, rules: &LogRules, at: i64) -> NetResult<()> {
        let first = rules.logs.first().ok_or_else(|| NetError::format("manifest: no log operator"))?;
        if !self.sealed_for(first, Service::Log, at) {
            return Err(NetError::forbidden(
                "manifest: the first log operator needs an active seal with its card and the service log",
            ));
        }
        let ready = rules.witnesses.iter().filter(|witness| self.sealed_for(witness, Service::Witness, at)).count();
        if ready < rules.witness_threshold {
            return Err(NetError::forbidden(format!(
                "manifest: only {ready} of the {} needed witnesses have an active seal with their card and the \
                 service witness",
                rules.witness_threshold
            )));
        }
        Ok(())
    }

    /// `id` is not banned or compromised and has a seal active at `at` that carries its card and `service`.
    fn sealed_for(&self, id: &Id, service: Service, at: i64) -> bool {
        !self.excluded(id, at)
            && self.grants.seals_of(id).any(|(_, grant)| {
                grant.active(at)
                    && matches!(&grant.data, Data::Seal { services, card: Some(_), .. } if services.has(service))
            })
    }

    fn time_of(&self, statement: &Statement) -> i64 {
        statement.times().0.max(self.clock)
    }

    // --- checks (pure) -----------------------------------------------------------------------------------------

    fn check(&self, statement: &Statement, at: i64) -> NetResult<(Effect, Pool)> {
        if statement.net() != &self.net {
            return Err(NetError::format("entry: other network"));
        }
        let kind = Kind::parse(statement.kind())
            .filter(|kind| kind.is_log_kind())
            .ok_or_else(|| NetError::format("entry: not a log kind"))?;
        if statement.times().1 <= at {
            return Err(NetError::Expired);
        }
        if self.revoked.contains(&statement.hash_bytes()) {
            return Err(NetError::forbidden("statement revoked or replaced"));
        }
        let signers: Vec<Id> = statement.claimed_signers().into_iter().cloned().collect();
        let by_master = signers.contains(&self.net);
        let effect = match kind {
            Kind::Manifest => self.check_manifest(statement, &signers, by_master, at)?,
            Kind::Delegation => self.check_delegation(statement, &signers, at)?,
            Kind::Invite => self.check_invite(statement, &signers, at)?,
            Kind::Member => self.check_member(statement, &signers, at)?,
            Kind::Seal => self.check_seal(statement, &signers, by_master, at)?,
            Kind::Revoke => self.check_revoke(statement, &signers, at)?,
            Kind::Ban => self.check_ban(statement, &signers, at)?,
            Kind::Name => self.check_name(statement, &signers, at)?,
            Kind::Label => self.check_label(statement, &signers, at)?,
            Kind::Federation => self.check_federation(statement, &signers, at)?,
            Kind::Retire => self.check_retire(statement, &signers, at)?,
            Kind::Backup => self.check_backup(statement, &signers, at)?,
            Kind::Keeper => self.check_keeper(statement, &signers, at)?,
            Kind::Head | Kind::Cosign | Kind::Home | Kind::App | Kind::Blocklist | Kind::Agent => {
                return Err(NetError::format("entry: not a log kind"));
            }
        };
        // Effects that remember a revoked or replaced statement need room for it (soft cap; a cascade may add a
        // bounded number more). Names leave a floor instead (review 9), they never fill this table.
        let remembers = match &effect {
            Effect::RevokeStatement(key) => !matches!(key, Key::Name(_)),
            Effect::RevokeIdentity { .. } => true,
            Effect::Grant(key, _) | Effect::Member(key, ..) | Effect::Seal(key, ..) => {
                !matches!(key, Key::Name(_)) && self.grants.get(key).is_some()
            }
            Effect::Manifest(..) | Effect::Ban(..) => false,
        };
        if remembers && self.revoked.len() >= MAX_REVOKED {
            return Err(NetError::quota("remembered revocations"));
        }
        let pool = if by_master {
            Pool::Master
        } else if self.is_watch_entry(&effect, &signers, at) {
            Pool::Watch
        } else if self.is_names_entry(&effect, &signers, at) {
            Pool::Names
        } else {
            Pool::General
        };
        self.check_quota(kind, pool, at)?;
        // Most expensive last: standing and signatures of every signer. A name carries the cards of its signers
        // (members of level 0/1 have none in the log).
        match &effect {
            Effect::Grant(_, Grant { data: Data::Name(data), .. }) => {
                self.verify_carried(statement, &signers, at, &data.body.cards())?;
            }
            Effect::Grant(_, Grant { data: Data::Retire { .. }, .. }) => {
                let body = Retire::from_body(statement.body())?;
                self.verify_carried(statement, &signers, at, &body.cards())?;
            }
            Effect::Grant(_, Grant { data: Data::Keeper { node_card, card, .. }, .. }) => {
                self.verify_carried(statement, &signers, at, &[node_card, card])?;
            }
            _ => self.verify_signers(statement, &signers, at)?,
        }
        Ok((effect, pool))
    }

    /// A watcher's entry (its own pool of log entries, review 8): a seal signed by a watcher alone, or the revocation
    /// of such a seal by its only issuer when that one is no admin.
    fn is_watch_entry(&self, effect: &Effect, signers: &[Id], at: i64) -> bool {
        match effect {
            Effect::Seal(.., watcher) => watcher.is_some(),
            Effect::RevokeStatement(key) => match (signers, self.grants.get(key)) {
                ([signer], Some(grant)) => {
                    by_watcher(grant)
                        && grant.issuers.as_slice() == signers
                        && self.admin_rights_at(signer, at).is_empty()
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// A name entry (its own pool, review 9): a name, a deletion or a keeper, or the revocation of a name or keeper by
    /// one of its signers that is no admin. Admins revoke them from the general pool (with its reserve). Entries of
    /// members can not use up the entries of admins, gateways and watchers.
    fn is_names_entry(&self, effect: &Effect, signers: &[Id], at: i64) -> bool {
        match effect {
            Effect::Grant(Key::Name(_) | Key::Retire(_) | Key::Keeper(_), _) => true,
            Effect::RevokeStatement(key @ (Key::Name(_) | Key::Keeper(_))) => match (signers, self.grants.get(key)) {
                ([signer], Some(grant)) => {
                    grant.issuers.contains(signer) && self.admin_rights_at(signer, at).is_empty()
                }
                _ => false,
            },
            _ => false,
        }
    }

    fn check_manifest(&self, statement: &Statement, signers: &[Id], by_master: bool, at: i64) -> NetResult<Effect> {
        let manifest = Manifest::from_body(statement.body())?;
        if manifest.card.id() != &self.net {
            return Err(NetError::format("manifest: card is not the net key"));
        }
        if manifest.version != self.manifest.version.saturating_add(1) {
            return Err(NetError::forbidden("manifest: version must be the current one + 1"));
        }
        if !by_master {
            self.require_admins(signers, Right::Rules, self.manifest.approvals.rules, at)?;
        }
        Ok(Effect::Manifest(Box::new(manifest), statement.hash_bytes()))
    }

    fn check_delegation(&self, statement: &Statement, signers: &[Id], at: i64) -> NetResult<Effect> {
        if one_signer(signers)? != &self.net {
            return Err(NetError::forbidden("delegation: only the net key delegates"));
        }
        let delegation = Delegation::from_body(statement.body())?;
        let iat = statement.times().0;
        self.check_subject(&delegation.admin, iat, at, true)?;
        let key = Key::Delegation(delegation.admin.clone());
        let data = Data::Delegation { rights: delegation.rights, card: Box::new(delegation.card) };
        let grant = self.new_grant(statement, signers, data);
        self.check_replace(&key, &grant, self.grants.delegations.len(), MAX_ADMINS)?;
        Ok(Effect::Grant(key, grant))
    }

    fn check_invite(&self, statement: &Statement, signers: &[Id], at: i64) -> NetResult<Effect> {
        let issuer = one_signer(signers)?;
        self.require_right(issuer, Right::Members, at)?;
        let invite = Invite::from_body(statement.body())?;
        let key = Key::Invite(invite.code_hash);
        if self.grants.get(&key).is_some() {
            return Err(NetError::forbidden("invite: code already exists"));
        }
        if self.grants.invites.len() >= MAX_INVITES {
            return Err(NetError::quota("invites"));
        }
        let grant = self.new_grant(statement, signers, Data::Invite { uses: invite.uses, used: 0 });
        Ok(Effect::Grant(key, grant))
    }

    fn check_member(&self, statement: &Statement, signers: &[Id], at: i64) -> NetResult<Effect> {
        let issuer = one_signer(signers)?;
        let member = Member::from_body(statement.body())?;
        let by_admin = issuer == &self.net || self.admin_rights_at(issuer, at).has(Right::Members);
        if !by_admin {
            if !self.is_gateway_at(issuer, at) {
                return Err(NetError::forbidden("member: only admins with members or gateways admit members"));
            }
            match self.manifest.join.mode {
                JoinMode::Open => {}
                JoinMode::Invite if member.invite.is_some() => {}
                JoinMode::Invite => return Err(NetError::forbidden("member: invite code required")),
                JoinMode::Closed => return Err(NetError::forbidden("member: closed network, only admins admit")),
            }
        }
        self.check_subject(&member.member, statement.times().0, at, false)?;
        if let Some(code) = &member.invite {
            let invite = self.grants.invites.get(code).ok_or_else(|| NetError::NotFound("invite".into()))?;
            if !invite.active(at) {
                return Err(NetError::Expired);
            }
            if matches!(invite.data, Data::Invite { uses, used } if used >= uses) {
                return Err(NetError::quota("invite used up"));
            }
        }
        let key = Key::Member(member.member.clone());
        let grant = self.new_grant(statement, signers, Data::Member { accepted: at });
        if let Some(current) = self.grants.members.get(&member.member) {
            // Only the issuer of the membership, an admin with `members` (or the master) replaces it - or anybody
            // once it has expired. A gateway that did not admit the member can not evict it.
            let expired = at >= current.exp;
            if !(by_admin || expired || current.issuers.contains(issuer)) {
                return Err(NetError::forbidden("member: only its issuer or an admin replaces a membership"));
            }
            if !by_admin && grant.exp < current.exp {
                return Err(NetError::forbidden("member: a replacement must not shorten the membership"));
            }
        }
        let limit = usize::try_from(self.manifest.limits.members).unwrap_or(usize::MAX);
        self.check_replace(&key, &grant, self.grants.members.len(), limit)?;
        Ok(Effect::Member(key, grant, member.invite))
    }

    fn check_seal(&self, statement: &Statement, signers: &[Id], by_master: bool, at: i64) -> NetResult<Effect> {
        let seal = Seal::from_body(statement.body())?;
        // A card from the future would be the "newest" card of the node for good (`seal_card`): the card may be at
        // most the clock skew younger than the seal that carries it (review 6, finding 6).
        if seal.card.as_ref().is_some_and(|card| card.iat() > statement.times().0.saturating_add(CLOCK_SKEW_MS)) {
            return Err(NetError::forbidden("seal: the card is issued more than 5 minutes after the seal"));
        }
        let mut watcher = None;
        if !by_master {
            let needed = if seal.level == 3 { self.manifest.approvals.seal3 } else { 1 };
            if let Err(error) = self.require_admins(signers, Right::Seals, needed, at) {
                // Not carried by admins: only a watcher alone, within its rules (docs/06 §11.2).
                let [only] = signers else { return Err(error) };
                if !self.is_watcher(only, at) {
                    return Err(error);
                }
                let (iat, exp) = statement.times();
                self.check_watch_seal(only, &seal, iat, exp, at)?;
                watcher = Some(only.clone());
            }
        }
        self.check_subject(&seal.subject, statement.times().0, at, false)?;
        if seal.services.has(Service::Login) {
            // The one login node of the network (docs/11 §18): trusted, and never a second one.
            if seal.level < 3 {
                return Err(NetError::forbidden("seal: the service login only at level 3"));
            }
            if self.login_node(at).is_some_and(|(node, _)| node != seal.subject) {
                return Err(NetError::forbidden("seal: the network has a login node already (docs/11 §18)"));
            }
            // Logins happen at its public address (the passkeys' relying party): without one it could take none.
            let card = seal.card.as_ref().or_else(|| self.card_of(&seal.subject));
            if !card.is_some_and(|card| card.urls().iter().any(|url| login_address(url))) {
                return Err(NetError::forbidden("seal: the login node needs a public https address on its card"));
            }
        }
        let key = Key::Seal(seal.subject.clone(), seal.level);
        let gateway = seal.level >= 2 && seal.services.has(Service::Gateway);
        let data = Data::Seal { services: seal.services, card: seal.card.map(Box::new), by_watcher: watcher.is_some() };
        let grant = self.new_grant(statement, signers, data);
        self.check_seal_room(&key, &grant)?;
        Ok(Effect::Seal(key, grant, gateway, watcher))
    }

    /// A seal may be stored: newer than the one in effect, and room in its table - watchers' seals in theirs
    /// ([`NetState::watch_seal_limit`]), all others in [`MAX_SEALS`]. Replacing a seal of the other table counts as
    /// a new one (an admin seal over a watcher's moves it into the admins' table).
    fn check_seal_room(&self, key: &Key, grant: &Grant) -> NetResult<()> {
        let current = self.grants.get(key);
        if current.is_some_and(|current| !grant.newer_than(current)) {
            return Err(NetError::forbidden("not newer than the statement in effect"));
        }
        let watcher = by_watcher(grant);
        if current.is_some_and(|current| by_watcher(current) == watcher) {
            return Ok(());
        }
        let (count, limit) = if watcher {
            (self.grants.watch_seals, self.watch_seal_limit())
        } else {
            (self.grants.seals.len().saturating_sub(self.grants.watch_seals), MAX_SEALS)
        };
        if count >= limit {
            return Err(NetError::quota(if watcher { "seals of watchers" } else { "seals" }));
        }
        Ok(())
    }

    fn check_ban(&self, statement: &Statement, signers: &[Id], at: i64) -> NetResult<Effect> {
        let issuer = one_signer(signers)?;
        self.require_right(issuer, Right::Bans, at)?;
        let ban = Ban::from_body(statement.body())?;
        if ban.subject == self.net {
            return Err(NetError::forbidden("ban: the net key can not be banned"));
        }
        let key = Key::Ban(ban.subject.clone(), statement.hash_bytes());
        if self.grants.get(&key).is_some() {
            return Err(NetError::forbidden("ban: already applied"));
        }
        let grant = self.new_grant(statement, signers, Data::Ban);
        if issuer == &self.net {
            // The master key has its own reserve: admins can never fill the table (or a subject's slots) for it.
            if self.grants.bans.len() >= MAX_BANS + MASTER_BAN_RESERVE {
                return Err(NetError::quota("bans"));
            }
            return Ok(Effect::Ban(key, grant, None));
        }
        let today = if at.div_euclid(DAY_MS) == self.ban_day { self.bans_today.get(issuer).copied() } else { None };
        if today.unwrap_or(0) >= MAX_BANS_PER_ADMIN_PER_DAY {
            return Err(NetError::quota("bans of this admin today"));
        }
        if self.grants.bans_of(&ban.subject).count() >= MAX_BANS_PER_SUBJECT || self.grants.bans.len() >= MAX_BANS {
            return Err(NetError::quota("bans"));
        }
        Ok(Effect::Ban(key, grant, Some(issuer.clone())))
    }

    /// A name (docs/08 §3): strict body, lifetime, signers, owner (and target) in good standing with the level of
    /// `names.min_level`, no 18+ in a `forbidden` network, reserved words in the name or a tag only from level 3,
    /// first come (renewal by the same owner), newer than every statement of the name before (review 9: also those no
    /// longer in effect), changes at most once a day except shortly before the expiry, no confusable of a name in
    /// effect, quota of the owner's level, the owner's name entries of the day, room in the table.
    fn check_name(&self, statement: &Statement, signers: &[Id], at: i64) -> NetResult<Effect> {
        let body = Name::from_body(statement.body())?;
        let (iat, exp) = statement.times();
        if exp.saturating_sub(iat) > MAX_NAME_LIFETIME_MS {
            return Err(NetError::forbidden("name: lifetime over one year"));
        }
        if signers != body.signers().as_slice() {
            return Err(NetError::forbidden("name: signed by its owner (an app name by the app key and its owner)"));
        }
        self.check_subject(&body.owner, iat, at, false)?;
        if body.target != body.owner {
            self.check_subject(&body.target, iat, at, false)?;
        }
        if body.kind == NameKind::App && self.is_retired(&body.target, at) {
            return Err(NetError::forbidden("name: the app was deleted by its owner"));
        }
        let rules = &self.name_rules;
        let level = self.level(&body.owner, at).ok_or(NetError::NotMember)?;
        if level < rules.min_level {
            return Err(NetError::forbidden(format!("name: the owner needs level {}", rules.min_level)));
        }
        if body.category == Category::Adult && self.manifest.adult_policy() == AdultPolicy::Forbidden {
            return Err(NetError::forbidden("name: no 18+ content in this network"));
        }
        let data = NameData::new(body, &self.reserved, at);
        let body = &data.body;
        if level < 3 && data.reserved {
            return Err(NetError::forbidden("name: the name or a tag contains a reserved word (needs level 3)"));
        }
        let hash = statement.hash_bytes();
        let current = self.grants.names.get(&body.name);
        let in_effect = current.filter(|current| at < current.exp);
        let known = match in_effect.map(|current| &current.data) {
            Some(Data::Name(known)) if known.body.owner == body.owner => Some(known),
            Some(_) => return Err(NetError::forbidden("name: taken by another owner")),
            None => None,
        };
        if current.is_some_and(|current| (iat, hash) <= (current.iat, current.hash)) {
            return Err(NetError::forbidden("not newer than the statement in effect"));
        }
        if self.grants.below_floor(&body.name, iat, &hash) {
            return Err(NetError::forbidden("name: not newer than an earlier statement of this name"));
        }
        if let (Some(current), Some(known)) = (in_effect, known) {
            let recent = at.saturating_sub(known.accepted) < NAME_CHANGE_INTERVAL_MS;
            if recent && current.exp.saturating_sub(at) > NAME_RENEWAL_WINDOW_MS {
                return Err(NetError::forbidden(
                    "name: changed less than a day ago (renew at any time only in the last 30 days before it expires)",
                ));
            }
        }
        if let Some(other) = self.grants.name_skeletons.get(&data.skeleton) {
            if other != &body.name && self.grants.names.get(other).is_some_and(|grant| at < grant.exp) {
                return Err(NetError::forbidden(format!("name: confusable with the name {other}")));
            }
        }
        let owned = self.grants.names_by_owner.get(&body.owner).map_or(0, |names| {
            names
                .iter()
                .filter(|name| **name != body.name && self.grants.names.get(*name).is_some_and(|grant| at < grant.exp))
                .count()
        });
        if owned as u64 >= rules.quota_for(level) {
            return Err(NetError::quota("names of this owner (quota of its level)"));
        }
        let today =
            if at.div_euclid(DAY_MS) == self.name_day { self.names_today.get(&body.owner).copied() } else { None };
        if today.unwrap_or(0) >= rules.quota_for(level).saturating_add(NAME_ENTRIES_EXTRA_PER_DAY) {
            return Err(NetError::quota("name entries of this owner today"));
        }
        if current.is_none() && self.grants.names.len() >= MAX_NAMES {
            return Err(NetError::quota("names"));
        }
        let key = Key::Name(body.name.clone());
        Ok(Effect::Grant(key, self.new_grant(statement, signers, Data::Name(Box::new(data)))))
    }

    /// A label (docs/08 §5): one admin with `seals` (or the net key); a newer label of the same target replaces the
    /// older one. A label of a name is bound to the name's owner at this time (review 9).
    fn check_label(&self, statement: &Statement, signers: &[Id], at: i64) -> NetResult<Effect> {
        let issuer = one_signer(signers)?;
        self.require_right(issuer, Right::Seals, at)?;
        let label = Label::from_body(statement.body())?;
        let owner = match &label.target {
            LabelTarget::Name(name) => match self.grants.names.get(name) {
                Some(grant @ Grant { data: Data::Name(data), .. }) if at < grant.exp => Some(data.body.owner.clone()),
                _ => None,
            },
            LabelTarget::Id(_) => None,
        };
        let key = Key::Label(label.target);
        let grant = self.new_grant(statement, signers, Data::Label { category: label.category, owner });
        self.check_replace(&key, &grant, self.grants.label_count(), MAX_LABELS)?;
        Ok(Effect::Grant(key, grant))
    }

    /// A connection to another network: the net key alone (docs/10 §6.1), not to itself, at most
    /// [`MAX_FEDERATIONS`]; a newer statement for the same network replaces the older.
    fn check_federation(&self, statement: &Statement, signers: &[Id], _at: i64) -> NetResult<Effect> {
        if one_signer(signers)? != &self.net {
            return Err(NetError::forbidden("federation: only the net key connects networks"));
        }
        let body = Federation::from_body(statement.body())?;
        if body.peer == self.net {
            return Err(NetError::format("federation: not with itself"));
        }
        let key = Key::Federation(body.peer.clone());
        let data = Data::Federation(Box::new(FederationData { body, statement: statement.canonical_bytes().to_vec() }));
        let grant = self.new_grant(statement, signers, data);
        self.check_replace(&key, &grant, self.grants.federations.len(), MAX_FEDERATIONS)?;
        Ok(Effect::Grant(key, grant))
    }

    fn check_revoke(&self, statement: &Statement, signers: &[Id], at: i64) -> NetResult<Effect> {
        let issuer = one_signer(signers)?;
        let by_master = issuer == &self.net;
        let rights = if by_master { Rights::all() } else { self.admin_rights_at(issuer, at) };
        let revoke = Revoke::from_body(statement.body())?;
        match revoke.target {
            RevokeTarget::Statement(target) => {
                let key = self
                    .grants
                    .by_hash
                    .get(&target)
                    .ok_or_else(|| NetError::NotFound("statement to revoke (not in effect)".into()))?;
                let original = self.grants.get(key).is_some_and(|grant| grant.issuers.contains(issuer));
                let by_right = match key {
                    Key::Delegation(_) => false,
                    Key::Member(_) | Key::Invite(_) | Key::Keeper(_) => rights.has(Right::Members),
                    Key::Seal(..) | Key::Name(_) | Key::Label(_) => rights.has(Right::Seals),
                    Key::Ban(..) => rights.has(Right::Bans),
                    Key::Federation(_) | Key::Retire(_) => false, // the net key only
                    Key::Backup => rights.has(Right::Rules),
                };
                if matches!(key, Key::Retire(_)) && !by_master {
                    return Err(NetError::forbidden("revoke: a deleted app stays deleted"));
                }
                if !(by_master || original || by_right) {
                    return Err(NetError::forbidden("revoke: no right for this statement"));
                }
                Ok(Effect::RevokeStatement(key.clone()))
            }
            RevokeTarget::Identity { id, cascade } => {
                if id == self.net {
                    return Err(NetError::forbidden("revoke: the net key can not be revoked"));
                }
                if cascade && !by_master {
                    return Err(NetError::forbidden("revoke: cascade only by the net key"));
                }
                if !by_master {
                    if !(rights.has(Right::Members) && rights.has(Right::Seals)) {
                        return Err(NetError::forbidden("revoke: identity needs the rights members and seals"));
                    }
                    if self.grants.delegations.get(&id).is_some_and(|grant| grant.active(at)) {
                        return Err(NetError::forbidden("revoke: admins are revoked by the net key only"));
                    }
                }
                if cascade && !self.compromised.contains(&id) && self.compromised.len() >= MAX_COMPROMISED {
                    return Err(NetError::quota("compromised identities"));
                }
                if !self.cutoffs.contains(&id) && self.cutoffs.len() >= MAX_IDENTITY_REVOCATIONS {
                    return Err(NetError::quota("identity revocations"));
                }
                Ok(Effect::RevokeIdentity { id, cascade, by_master })
            }
        }
    }

    /// Where the owner backup lies (docs/12 §10): the net key or an admin with `rules`, at most a year; a newer one
    /// replaces the one in effect.
    fn check_backup(&self, statement: &Statement, signers: &[Id], at: i64) -> NetResult<Effect> {
        let issuer = one_signer(signers)?;
        self.require_right(issuer, Right::Rules, at)?;
        let body = Backup::from_body(statement.body())?;
        let (iat, exp) = statement.times();
        if exp.saturating_sub(iat) > MAX_BACKUP_LIFETIME_MS {
            return Err(NetError::forbidden("backup: at most a year"));
        }
        let grant = self.new_grant(statement, signers, Data::Backup { app: body.app });
        self.check_replace(&Key::Backup, &grant, 0, 1)?;
        Ok(Effect::Grant(Key::Backup, grant))
    }

    /// A deletion of an app (docs/07 §10): app key and owner sign, the owner is a member, neither is banned, the
    /// lifetime covers every version issued before (one year), the app is not deleted yet.
    fn check_retire(&self, statement: &Statement, signers: &[Id], at: i64) -> NetResult<Effect> {
        let body = Retire::from_body(statement.body())?;
        let (iat, exp) = statement.times();
        if !(MIN_RETIRE_LIFETIME_MS..=MAX_RETIRE_LIFETIME_MS).contains(&exp.saturating_sub(iat)) {
            return Err(NetError::forbidden("retire: lifetime one year (up to a day more)"));
        }
        if signers != body.signers().as_slice() {
            return Err(NetError::forbidden("retire: signed by the app key and its owner"));
        }
        self.check_subject(&body.app, iat, at, false)?;
        self.check_subject(&body.owner, iat, at, false)?;
        if self.level(&body.owner, at).is_none() {
            return Err(NetError::NotMember);
        }
        if self.is_retired(&body.app, at) {
            return Err(NetError::forbidden("retire: the app is deleted already"));
        }
        if !self.grants.retired.contains_key(&body.app) && self.grants.retired.len() >= MAX_RETIRED {
            return Err(NetError::quota("deleted apps"));
        }
        let grant = self.new_grant(statement, signers, Data::Retire { owner: body.owner });
        Ok(Effect::Grant(Key::Retire(body.app), grant))
    }

    /// A node names its keeper (docs/07 §11.1, ADR 0037): node and keeper sign, not in closed networks, at most a year,
    /// the node has a level of its own and neither is banned; one keeper per node (a newer entry replaces), at most
    /// [`MAX_NODES_PER_KEEPER`] nodes per keeper, [`KEEPER_ENTRIES_PER_DAY`] entries per node and day, and at most
    /// `limits.members` entries in effect.
    fn check_keeper(&self, statement: &Statement, signers: &[Id], at: i64) -> NetResult<Effect> {
        let body = Keeper::from_body(statement.body())?;
        let (iat, exp) = statement.times();
        if exp.saturating_sub(iat) > MAX_KEEPER_LIFETIME_MS {
            return Err(NetError::forbidden("keeper: at most a year"));
        }
        if signers != body.signers().as_slice() {
            return Err(NetError::forbidden("keeper: signed by the node and its keeper"));
        }
        if matches!(self.manifest.join.mode, JoinMode::Closed) {
            return Err(NetError::forbidden("keeper: closed network, only admins admit"));
        }
        self.check_subject(&body.node, iat, at, false)?;
        self.check_subject(&body.keeper, iat, at, false)?;
        if self.own_level(&body.node, at).is_none() {
            return Err(NetError::NotMember);
        }
        let today = if at.div_euclid(DAY_MS) == self.keeper_day { self.keepers_today.get(&body.node) } else { None };
        if today.copied().unwrap_or(0) >= KEEPER_ENTRIES_PER_DAY {
            return Err(NetError::quota("keeper entries of this node per day"));
        }
        let others = self
            .grants
            .nodes_by_keeper
            .get(&body.keeper)
            .map_or(0, |nodes| nodes.iter().filter(|node| *node != &body.node).count());
        if others >= MAX_NODES_PER_KEEPER {
            return Err(NetError::quota("nodes of one keeper"));
        }
        let key = Key::Keeper(body.node.clone());
        let data = Data::Keeper { keeper: body.keeper, node_card: Box::new(body.node_card), card: Box::new(body.card) };
        let grant = self.new_grant(statement, signers, data);
        let limit = usize::try_from(self.manifest.limits.members).unwrap_or(usize::MAX);
        self.check_replace(&key, &grant, self.grants.keepers.len(), limit)?;
        Ok(Effect::Grant(key, grant))
    }

    /// The identity may receive a grant: not the net key, not compromised, not banned, not voided by an identity
    /// revocation for statements up to `iat`.
    fn check_subject(&self, id: &Id, iat: i64, at: i64, delegation: bool) -> NetResult<()> {
        if id == &self.net {
            return Err(NetError::format("the net key can not receive grants"));
        }
        if self.compromised.contains(id) {
            return Err(NetError::forbidden("identity revoked (cascade)"));
        }
        if let Some(cutoff) = self.cutoffs.get(id) {
            let until = if delegation { cutoff.delegation } else { cutoff.grants };
            if iat <= until {
                return Err(NetError::forbidden("identity revoked"));
            }
        }
        if self.banned_at(id, at) {
            return Err(NetError::Banned);
        }
        Ok(())
    }

    /// A new grant may be stored: newer than the current one, or room for another one.
    fn check_replace(&self, key: &Key, grant: &Grant, count: usize, limit: usize) -> NetResult<()> {
        match self.grants.get(key) {
            Some(current) if !grant.newer_than(current) => {
                Err(NetError::forbidden("not newer than the statement in effect"))
            }
            Some(_) => Ok(()),
            None if count >= limit => Err(NetError::quota("limit reached")),
            None => Ok(()),
        }
    }

    fn new_grant(&self, statement: &Statement, signers: &[Id], data: Data) -> Grant {
        let (iat, exp) = statement.times();
        Grant { hash: statement.hash_bytes(), iat, exp, issuers: signers.to_vec(), data }
    }

    /// One signer, the net key or an admin with `right`.
    fn require_right(&self, issuer: &Id, right: Right, at: i64) -> NetResult<()> {
        if issuer == &self.net || self.admin_rights_at(issuer, at).has(right) {
            return Ok(());
        }
        Err(NetError::forbidden(format!("needs the right {}", right.as_str())))
    }

    /// Every signer is an admin with `right`, and there are at least `needed` of them (distinct - the statement
    /// format refuses the same signer twice).
    fn require_admins(&self, signers: &[Id], right: Right, needed: usize, at: i64) -> NetResult<()> {
        if signers.iter().any(|signer| !self.admin_rights_at(signer, at).has(right)) {
            return Err(NetError::forbidden(format!("every signer needs the right {}", right.as_str())));
        }
        if signers.len() < needed {
            return Err(NetError::forbidden(format!("needs {needed} admins with the right {}", right.as_str())));
        }
        Ok(())
    }

    fn check_quota(&self, kind: Kind, pool: Pool, at: i64) -> NetResult<()> {
        let count = match pool {
            Pool::Master => return Ok(()),
            Pool::General => self.day_count,
            Pool::Watch => self.watch_day_count,
            Pool::Names => self.names_day_count,
        };
        let used = if at.div_euclid(DAY_MS) == self.day { count } else { 0 };
        let mut limit = self.manifest.limits.log_entries_per_day;
        if matches!(kind, Kind::Revoke | Kind::Ban) {
            limit = limit.saturating_add(limit / 10);
        }
        if used >= limit {
            return Err(NetError::quota(match pool {
                Pool::Watch => "log entries of watchers per day",
                Pool::Names => "name entries per day",
                Pool::Master | Pool::General => "log entries per day",
            }));
        }
        Ok(())
    }

    /// Every signer is in good standing and has a known card at `at`; all signatures are valid.
    fn verify_signers(&self, statement: &Statement, signers: &[Id], at: i64) -> NetResult<()> {
        let mut cards = Vec::with_capacity(signers.len());
        for signer in signers {
            if self.compromised.contains(signer) {
                return Err(NetError::forbidden("signer revoked (cascade)"));
            }
            if signer != &self.net && self.banned_at(signer, at) {
                return Err(NetError::Banned);
            }
            cards.push(self.signer_card(signer, at).ok_or_else(|| NetError::forbidden("signer without rights"))?);
        }
        statement.verify(&cards, signers.len())?;
        Ok(())
    }

    /// Signers of a statement that carries their cards (names): not compromised, not banned, all signatures valid
    /// with exactly these cards.
    fn verify_carried(&self, statement: &Statement, signers: &[Id], at: i64, cards: &[&KeyCard]) -> NetResult<()> {
        for signer in signers {
            if self.compromised.contains(signer) {
                return Err(NetError::forbidden("signer revoked (cascade)"));
            }
            if self.banned_at(signer, at) {
                return Err(NetError::Banned);
            }
        }
        statement.verify(cards, signers.len())?;
        Ok(())
    }

    /// The card of a signer that has some standing at `at`: the net key, an active admin, an actively sealed
    /// identity, the owner of a name in effect or the app key of an app name in effect (its card from the name - so
    /// both signers can revoke it, docs/08 §3), or a start gateway with a card.
    fn signer_card(&self, id: &Id, at: i64) -> Option<&KeyCard> {
        if id == &self.net {
            return Some(&self.manifest.card);
        }
        if let Some(Grant { data: Data::Delegation { card, .. }, .. }) =
            self.grants.delegations.get(id).filter(|grant| grant.active(at))
        {
            return Some(card);
        }
        for (_, grant) in self.grants.seals_of(id).rev() {
            if let Data::Seal { card: Some(card), .. } = &grant.data {
                if grant.active(at) {
                    return Some(card);
                }
            }
        }
        for name in self.grants.names_by_owner.get(id).into_iter().flatten() {
            if let Some(grant @ Grant { data: Data::Name(data), .. }) = self.grants.names.get(name) {
                if grant.active(at) {
                    return Some(&data.body.owner_card);
                }
            }
        }
        // The app key signed its app names too (review 9: it may revoke them).
        for name in self.grants.names_by_target.get(id).into_iter().flatten() {
            if let Some(grant @ Grant { data: Data::Name(data), .. }) = self.grants.names.get(name) {
                if let (true, NameKind::App, Some(card)) = (grant.active(at), data.body.kind, &data.body.card) {
                    return Some(card);
                }
            }
        }
        // Node and keeper of a keeper entry in effect (both may revoke it).
        if let Some(grant @ Grant { data: Data::Keeper { node_card, .. }, .. }) = self.grants.keepers.get(id) {
            if grant.active(at) {
                return Some(node_card);
            }
        }
        for node in self.grants.nodes_by_keeper.get(id).into_iter().flatten() {
            if let Some(grant @ Grant { data: Data::Keeper { card, .. }, .. }) = self.grants.keepers.get(node) {
                if grant.active(at) {
                    return Some(card);
                }
            }
        }
        if self.is_start_gateway(id) {
            return self.manifest.gateways.iter().find(|entry| &entry.id == id).and_then(|entry| entry.card.as_ref());
        }
        None
    }

    // --- changes -----------------------------------------------------------------------------------------------

    fn commit(&mut self, statement: &Statement, at: i64, effect: Effect, pool: Pool) {
        match effect {
            Effect::Manifest(manifest, hash) => {
                let rules = manifest.log_rules();
                if self.rules.back().is_none_or(|change| change.rules != rules) {
                    // Index of the entry being applied (`apply` counted it already).
                    let index = self.size.saturating_sub(1);
                    let master_alone = statement.claimed_signers() == [&self.net];
                    self.rules.push_back(RulesChange { index, rules, master_alone });
                    while self.rules.len() > MAX_RULES_HISTORY {
                        self.rules.pop_front();
                    }
                }
                for entry in &manifest.gateways {
                    // A listed start gateway that is (still) revoked stays out of the exception for good.
                    if self.cutoffs.contains(&entry.id) {
                        self.forget_start(&entry.id);
                    }
                }
                self.manifest = *manifest;
                self.manifest_hash = hash;
                self.set_name_rules();
            }
            Effect::Grant(key, grant) => {
                if let Key::Retire(app) = &key {
                    // The names of a deleted app end with it (free again; their floor keeps old statements out).
                    let names: Vec<String> = self
                        .grants
                        .names_by_target
                        .get(app)
                        .map(|set| set.iter().cloned().collect())
                        .unwrap_or_default();
                    for name in names {
                        self.take(&Key::Name(name));
                    }
                }
                if let Key::Keeper(node) = &key {
                    let day = at.div_euclid(DAY_MS);
                    if day != self.keeper_day {
                        self.keeper_day = day;
                        self.keepers_today.clear();
                    }
                    let count = self.keepers_today.entry(node.clone()).or_insert(0);
                    *count = count.saturating_add(1);
                }
                if let Data::Name(data) = &grant.data {
                    let day = at.div_euclid(DAY_MS);
                    if day != self.name_day {
                        self.name_day = day;
                        self.names_today.clear();
                    }
                    let count = self.names_today.entry(data.body.owner.clone()).or_insert(0);
                    *count = count.saturating_add(1);
                }
                self.put(key, grant);
            }
            Effect::Ban(key, grant, admin) => {
                if let Key::Ban(subject, _) = &key {
                    self.remember_ban_end(subject, grant.exp);
                }
                if let Some(admin) = admin {
                    let day = at.div_euclid(DAY_MS);
                    if day != self.ban_day {
                        self.ban_day = day;
                        self.bans_today.clear();
                    }
                    let count = self.bans_today.entry(admin).or_insert(0);
                    *count = count.saturating_add(1);
                }
                self.put(key, grant);
            }
            Effect::Member(key, grant, invite) => {
                if let Some(Grant { data: Data::Invite { used, .. }, .. }) =
                    invite.and_then(|code| self.grants.invites.get_mut(&code))
                {
                    *used = used.saturating_add(1);
                }
                self.put(key, grant);
            }
            Effect::Seal(key, grant, gateway, watcher) => {
                self.gateway_sealed |= gateway;
                if let Some(watcher) = watcher {
                    let day = at.div_euclid(DAY_MS);
                    if day != self.watch_day {
                        self.watch_day = day;
                        self.watch_today.clear();
                    }
                    let count = self.watch_today.entry(watcher).or_insert(0);
                    *count = count.saturating_add(1);
                }
                self.put(key, grant);
            }
            Effect::RevokeStatement(key) => self.take(&key),
            Effect::RevokeIdentity { id, cascade, by_master } => self.revoke_identity(&id, cascade, by_master, at),
        }
        if pool != Pool::Master {
            let day = at.div_euclid(DAY_MS);
            if day != self.day {
                self.day = day;
                self.day_count = 0;
                self.watch_day_count = 0;
                self.names_day_count = 0;
            }
            let count = match pool {
                Pool::Watch => &mut self.watch_day_count,
                Pool::Names => &mut self.names_day_count,
                Pool::Master | Pool::General => &mut self.day_count,
            };
            *count = count.saturating_add(1);
        }
        self.clock = self.clock.max(at);
        let before = self.clock.saturating_sub(CLOCK_SKEW_MS);
        self.grants.prune(before);
        self.revoked.prune(before);
        self.cutoffs.prune(before);
        self.ban_ends.prune(before);
    }

    /// Remembers the end of a ban of `subject` for the watchers' member rule (the latest one counts). A full history
    /// closes member seals of watchers until the dropped end is forgotten anyway (fail closed).
    fn remember_ban_end(&mut self, subject: &Id, end: i64) {
        let latest = self.ban_ends.get(subject).copied().map_or(end, |known| known.max(end));
        let forget = latest.saturating_add(BAN_MEMORY_MS);
        if !self.ban_ends.contains(subject) && self.ban_ends.len() >= MAX_BAN_HISTORY {
            self.ban_history_closed_until = self.ban_history_closed_until.max(forget);
            return;
        }
        self.ban_ends.insert(subject.clone(), forget, latest);
    }

    /// Stores a grant; a replaced one counts as revoked from now on (a replaced name: every statement of the name has
    /// to be newer than the one in effect anyway, and once it is removed its floor holds - review 9).
    fn put(&mut self, key: Key, grant: Grant) {
        let name = matches!(key, Key::Name(_));
        if let Some(old) = self.grants.insert(key, grant) {
            if !name {
                self.revoked.insert(old.hash, old.exp, ());
            }
        }
    }

    /// Removes a grant; it counts as revoked from now on (a name through its floor).
    fn take(&mut self, key: &Key) {
        if let Some(old) = self.grants.remove(key) {
            if !matches!(key, Key::Name(_)) {
                self.revoked.insert(old.hash, old.exp, ());
            }
        }
    }

    /// Takes the name rules of the current manifest; when its reserved words changed, every name is marked again.
    fn set_name_rules(&mut self) {
        let rules = self.manifest.name_rules();
        if rules.reserved != self.name_rules.reserved {
            self.reserved = reserved_skeletons(&rules.reserved);
            for grant in self.grants.names.values_mut() {
                if let Data::Name(data) = &mut grant.data {
                    data.mark_reserved(&self.reserved);
                }
            }
        }
        self.name_rules = rules;
    }

    /// `id` is never a start gateway again (bounded; when full, the exception ends for everybody - fail closed).
    fn forget_start(&mut self, id: &Id) {
        if self.revoked_starts.len() >= MAX_REVOKED_START_GATEWAYS && !self.revoked_starts.contains(id) {
            self.starts_over = true;
            return;
        }
        self.revoked_starts.insert(id.clone());
    }

    fn revoke_identity(&mut self, id: &Id, cascade: bool, by_master: bool, at: i64) {
        if self.manifest.gateways.iter().any(|entry| &entry.id == id) {
            self.forget_start(id);
        }
        if by_master {
            self.take(&Key::Delegation(id.clone()));
        }
        self.take(&Key::Member(id.clone()));
        for level in 1..=3 {
            self.take(&Key::Seal(id.clone(), level));
        }
        // Its keeper entry as node and the entries naming it as keeper (at most MAX_NODES_PER_KEEPER).
        self.take(&Key::Keeper(id.clone()));
        let kept: Vec<Id> =
            self.grants.nodes_by_keeper.get(id).map(|nodes| nodes.iter().cloned().collect()).unwrap_or_default();
        for node in kept {
            self.take(&Key::Keeper(node));
        }
        // Names it owns or that point to it (docs/08 §3): the names are free again.
        for name in self.grants.names_of_identity(id) {
            self.take(&Key::Name(name));
        }
        let mut cutoff = self.cutoffs.get(id).copied().unwrap_or(Cutoff { grants: i64::MIN, delegation: i64::MIN });
        cutoff.grants = cutoff.grants.max(at);
        if by_master {
            cutoff.delegation = cutoff.delegation.max(at);
        }
        // After this time no statement with iat ≤ cutoff can still be valid, so the cutoff can be forgotten.
        let forget = cutoff.grants.max(cutoff.delegation).saturating_add(MAX_STATEMENT_LIFETIME_MS + CLOCK_SKEW_MS);
        self.cutoffs.insert(id.clone(), forget, cutoff);
        if cascade {
            self.compromised.insert(id.clone());
            for key in self.grants.issued_by(id) {
                self.take(&key);
            }
        }
    }

    // --- queries -----------------------------------------------------------------------------------------------

    fn banned_at(&self, id: &Id, at: i64) -> bool {
        self.grants.bans_of(id).any(|ban| at < ban.exp)
    }

    fn admin_rights_at(&self, id: &Id, at: i64) -> Rights {
        if self.compromised.contains(id) {
            return Rights::NONE;
        }
        match self.grants.delegations.get(id) {
            Some(grant @ Grant { data: Data::Delegation { rights, .. }, .. }) if grant.active(at) => *rights,
            _ => Rights::NONE,
        }
    }

    /// Start gateways of the current manifest count as gateways until the first gateway seal was logged (and only
    /// if they were never revoked).
    fn is_start_gateway(&self, id: &Id) -> bool {
        !self.gateway_sealed
            && !self.starts_over
            && !self.compromised.contains(id)
            && !self.revoked_starts.contains(id)
            && !self.cutoffs.contains(id)
            && self.manifest.gateways.iter().any(|entry| &entry.id == id)
    }

    fn is_gateway_at(&self, id: &Id, at: i64) -> bool {
        if self.compromised.contains(id) {
            return false;
        }
        let sealed = self.grants.seals_of(id).any(|(level, grant)| {
            level >= 2
                && grant.active(at)
                && matches!(grant.data, Data::Seal { services, .. } if services.has(Service::Gateway))
        });
        sealed || self.is_start_gateway(id)
    }

    fn excluded(&self, id: &Id, at: i64) -> bool {
        self.compromised.contains(id) || self.banned_at(id, at)
    }

    /// Trust level at time `at`: the highest active seal (1-3), else 0 for a member, else `None` (also when
    /// banned). A keeper has at least the level of its best node, at most [`MAX_KEEPER_LEVEL`] (docs/07 §11.1).
    /// Login in a network (docs/06 §7) needs a level.
    #[must_use]
    pub fn level(&self, id: &Id, at: i64) -> Option<u8> {
        if self.excluded(id, at) {
            return None;
        }
        self.own_level(id, at).max(self.kept_level(id, at))
    }

    /// The level from its own seals and membership only (not as keeper; bans are not checked here).
    fn own_level(&self, id: &Id, at: i64) -> Option<u8> {
        let sealed = self.grants.seals_of(id).filter(|(_, grant)| grant.active(at)).map(|(level, _)| level).max();
        sealed.or_else(|| self.has_membership(id, at).then_some(0))
    }

    /// The level `keeper` gets from its nodes: the best own level of a node whose keeper entry is active and that is
    /// not banned, at most [`MAX_KEEPER_LEVEL`] - one step only, a node's level never comes from a keeper entry.
    fn kept_level(&self, keeper: &Id, at: i64) -> Option<u8> {
        self.grants
            .nodes_by_keeper
            .get(keeper)?
            .iter()
            .filter(|node| self.grants.keepers.get(*node).is_some_and(|grant| grant.active(at)))
            .filter(|node| !self.excluded(node, at))
            .filter_map(|node| self.own_level(node, at))
            .max()
            .map(|level| level.min(MAX_KEEPER_LEVEL))
    }

    /// Whether `id` has a membership statement in effect (not as keeper).
    fn has_membership(&self, id: &Id, at: i64) -> bool {
        self.grants.members.get(id).is_some_and(|grant| grant.active(at))
    }

    /// The keeper of `node` and when its entry expires, if one holds at `at` (neither banned).
    #[must_use]
    pub fn keeper_of(&self, node: &Id, at: i64) -> Option<(Id, i64)> {
        match self.grants.keepers.get(node) {
            Some(grant @ Grant { data: Data::Keeper { keeper, .. }, .. })
                if grant.active(at) && !self.excluded(node, at) && !self.excluded(keeper, at) =>
            {
                Some((keeper.clone(), grant.exp))
            }
            _ => None,
        }
    }

    /// The nodes `keeper` keeps at `at` (sorted, at most [`MAX_NODES_PER_KEEPER`]).
    #[must_use]
    pub fn nodes_of_keeper(&self, keeper: &Id, at: i64) -> Vec<Id> {
        self.grants
            .nodes_by_keeper
            .get(keeper)
            .into_iter()
            .flatten()
            .filter(|node| self.keeper_of(node, at).is_some_and(|(kept_by, _)| &kept_by == keeper))
            .cloned()
            .collect()
    }

    /// Whether `id` may log in at `at`: its level, or `BANNED` / `NOT_MEMBER`.
    pub fn check_login(&self, id: &Id, at: i64) -> NetResult<u8> {
        if self.banned_at(id, at) {
            return Err(NetError::Banned);
        }
        self.level(id, at).ok_or(NetError::NotMember)
    }

    /// Whether `id` has an active membership - its own, or as the keeper of a node with a level (docs/07 §11.1) - and
    /// is not banned.
    #[must_use]
    pub fn is_member(&self, id: &Id, at: i64) -> bool {
        !self.excluded(id, at) && (self.has_membership(id, at) || self.kept_level(id, at).is_some())
    }

    /// The app holding the owner backup and when its `backup` statement was issued, if one holds at `at`
    /// (docs/12 §10).
    #[must_use]
    pub fn backup_app(&self, at: i64) -> Option<(Id, i64)> {
        match self.grants.backup.as_ref() {
            Some(grant @ Grant { data: Data::Backup { app }, .. }) if grant.active(at) => {
                Some((app.clone(), grant.iat))
            }
            _ => None,
        }
    }

    /// Whether `app` was deleted by its owner and the deletion holds at `at` (docs/07 §10).
    #[must_use]
    pub fn is_retired(&self, app: &Id, at: i64) -> bool {
        self.grants.retired.get(app).is_some_and(|grant| grant.active(at))
    }

    /// Whether `id` is banned at `at`.
    #[must_use]
    pub fn is_banned(&self, id: &Id, at: i64) -> bool {
        self.banned_at(id, at)
    }

    /// Services of `id` at `at` (union of its active seals; none when banned).
    #[must_use]
    pub fn services(&self, id: &Id, at: i64) -> Services {
        if self.excluded(id, at) {
            return Services::NONE;
        }
        self.grants.seals_of(id).filter(|(_, grant)| grant.active(at)).fold(Services::NONE, |all, (_, grant)| {
            match grant.data {
                Data::Seal { services, .. } => all.union(services),
                _ => all,
            }
        })
    }

    /// Admin rights of `id` at `at` (none when banned). The net key itself has all rights.
    #[must_use]
    pub fn admin_rights(&self, id: &Id, at: i64) -> Rights {
        if id == &self.net {
            return Rights::all();
        }
        if self.excluded(id, at) {
            return Rights::NONE;
        }
        self.admin_rights_at(id, at)
    }

    /// All active admins at `at` with their rights.
    #[must_use]
    pub fn admins(&self, at: i64) -> Vec<(Id, Rights)> {
        self.grants
            .delegations
            .keys()
            .map(|id| (id.clone(), self.admin_rights(id, at)))
            .filter(|(_, rights)| !rights.is_empty())
            .collect()
    }

    /// All gateways at `at`: identities with an active seal of level ≥ 2 with service `gateway` - with the newest
    /// card among the seals of that identity active at `at` (a re-seal with a new card at any level brings new
    /// addresses and TLS pins, docs/06 §2) - and, until the first gateway seal, the start gateways of the manifest
    /// (card if listed). Banned and revoked identities are left out. Sorted by ID.
    #[must_use]
    pub fn gateways(&self, at: i64) -> Vec<(Id, Option<KeyCard>)> {
        let mut gateways: BTreeMap<Id, Option<KeyCard>> = BTreeMap::new();
        for ((id, level), grant) in &self.grants.seals {
            if let Data::Seal { services, .. } = &grant.data {
                if *level >= 2 && services.has(Service::Gateway) && grant.active(at) && !self.excluded(id, at) {
                    gateways.insert(id.clone(), self.seal_card(id, Some(at)).cloned());
                }
            }
        }
        for entry in &self.manifest.gateways {
            if self.is_start_gateway(&entry.id) && !self.banned_at(&entry.id, at) {
                gateways.entry(entry.id.clone()).or_insert_with(|| entry.card.clone());
            }
        }
        gateways.into_iter().collect()
    }

    /// All identities with an active seal of at least `min_level` with `service` at `at`, with their newest card -
    /// banned and revoked ones left out, sorted by ID.
    #[must_use]
    pub fn service_nodes(&self, service: Service, min_level: u8, at: i64) -> Vec<(Id, Option<KeyCard>)> {
        let mut found: BTreeMap<Id, Option<KeyCard>> = BTreeMap::new();
        for ((id, level), grant) in &self.grants.seals {
            if let Data::Seal { services, .. } = &grant.data {
                if *level >= min_level && services.has(service) && grant.active(at) && !self.excluded(id, at) {
                    found.insert(id.clone(), self.seal_card(id, Some(at)).cloned());
                }
            }
        }
        found.into_iter().collect()
    }

    /// The website entrances at `at` (docs/11 §13): every identity with an active seal of level 3 (any services) -
    /// banned and revoked ones left out, with their newest card, sorted by ID.
    #[must_use]
    pub fn website_entrances(&self, at: i64) -> Vec<(Id, Option<KeyCard>)> {
        let mut found: BTreeMap<Id, Option<KeyCard>> = BTreeMap::new();
        for ((id, level), grant) in &self.grants.seals {
            if *level >= 3 && matches!(grant.data, Data::Seal { .. }) && grant.active(at) && !self.excluded(id, at) {
                found.insert(id.clone(), self.seal_card(id, Some(at)).cloned());
            }
        }
        found.into_iter().collect()
    }

    /// The network's one login node at `at` (docs/11 §18): an active level-3 seal with the service `login`, the node
    /// not excluded. The log admits only one; should an old log hold two, the older seal counts (then the node ID).
    #[must_use]
    pub fn login_node(&self, at: i64) -> Option<(Id, Option<KeyCard>)> {
        let mut best: Option<(&Id, &Grant)> = None;
        for ((id, level), grant) in &self.grants.seals {
            let Data::Seal { services, .. } = &grant.data else { continue };
            if *level < 3 || !services.has(Service::Login) || !grant.active(at) || self.excluded(id, at) {
                continue;
            }
            if best.is_none_or(|(known, older)| (grant.iat, id) < (older.iat, known)) {
                best = Some((id, grant));
            }
        }
        best.map(|(id, _)| (id.clone(), self.seal_card(id, Some(at)).cloned()))
    }

    /// The nodes that hold Bridge Login accounts (docs/11 §9.3, §18): the login node and every storage node with
    /// level ≥ 2 (copies) - they exchange the entries; only the login node takes logins.
    #[must_use]
    pub fn account_holders(&self, at: i64) -> Vec<(Id, Option<KeyCard>)> {
        let mut holders = self.service_nodes(Service::Storage, 2, at);
        if let Some((login, card)) = self.login_node(at) {
            if !holders.iter().any(|(id, _)| id == &login) {
                holders.push((login, card));
            }
        }
        holders
    }

    /// What this network can do at `at` (docs/11 §9.1, "Was kann mein Netz?").
    #[must_use]
    pub fn abilities(&self, at: i64) -> Vec<Ability> {
        let count = |service: Service, level: u8| self.service_nodes(service, level, at).len();
        vec![
            Ability {
                key: "messages",
                name: "Messages",
                needs: "Receivers (gateway)",
                have: self.gateways(at).len(),
                yellow: 1,
                green: 2,
            },
            Ability {
                key: "web",
                name: "Websites and apps",
                needs: "Web hosts (web)",
                have: count(Service::Web, 1),
                yellow: 1,
                green: 2,
            },
            Ability {
                key: "storage",
                name: "Storage",
                needs: "Storage nodes (storage, level 2)",
                have: count(Service::Storage, 2),
                yellow: 1,
                green: 10,
            },
            Ability {
                key: "compute",
                name: "Compute",
                needs: "Compute nodes (compute, level 2)",
                have: count(Service::Compute, 2),
                yellow: 1,
                green: 2,
            },
            Ability {
                key: "login",
                name: "Bridge Login (accounts)",
                needs: "Login node (level 3) + one copy (storage node)",
                // No login node: nothing works (red), however many copies there are (docs/11 §18).
                have: if self.login_node(at).is_some() { self.account_holders(at).len() } else { 0 },
                yellow: 1,
                green: 2,
            },
            Ability {
                key: "watch",
                name: "Watcher",
                needs: "Watchers (watch, level 2)",
                have: self.watchers(at).len(),
                yellow: 1,
                green: 1,
            },
        ]
    }

    // --- watchers (docs/06 §11) -----------------------------------------------------------------------------------

    /// The rules of the watchers (manifest field `watch`, or the defaults).
    #[must_use]
    pub fn watch_rules(&self) -> WatchRules {
        self.manifest.watch_rules()
    }

    /// Whether `id` is a watcher at `at`: an active seal of level ≥ 2 with the service `watch` and its card, not
    /// banned, not revoked with cascade.
    #[must_use]
    pub fn is_watcher(&self, id: &Id, at: i64) -> bool {
        !self.excluded(id, at)
            && self.grants.seals_of(id).any(|(level, grant)| {
                level >= 2
                    && grant.active(at)
                    && matches!(&grant.data, Data::Seal { services, card: Some(_), .. } if services.has(Service::Watch))
            })
    }

    /// All watchers at `at` with their newest card (sorted by ID).
    #[must_use]
    pub fn watchers(&self, at: i64) -> Vec<(Id, Option<KeyCard>)> {
        let ids: BTreeSet<&Id> = self
            .grants
            .seals
            .iter()
            .filter(|((_, level), grant)| {
                *level >= 2 && matches!(&grant.data, Data::Seal { services, .. } if services.has(Service::Watch))
            })
            .map(|((id, _), _)| id)
            .collect();
        ids.into_iter()
            .filter(|id| self.is_watcher(id, at))
            .map(|id| (id.clone(), self.seal_card(id, Some(at)).cloned()))
            .collect()
    }

    /// Seals `watcher` issued on the day of `at` (its budget is `seals_per_day`).
    #[must_use]
    pub fn watch_used(&self, watcher: &Id, at: i64) -> u64 {
        if at.div_euclid(DAY_MS) != self.watch_day {
            return 0;
        }
        self.watch_today.get(watcher).copied().unwrap_or(0)
    }

    /// Whether a seal signed by `watcher` alone with the times `iat`/`exp` would count at `at` (docs/06 §11.2):
    /// `watcher` is one, level 1, the subject is a member and not the watcher (and may receive grants), member seal
    /// (no card, no services, membership and distance to the last ban at least `member_age`) or node seal (node card
    /// with addresses, services ⊆ [`WATCH_SERVICES`]), lifetime ≤ `seal_s`, the level-1 seal in effect is its own, an
    /// orphaned one or expired, and the budget of the day is not used up. The state checks exactly this on replay;
    /// a watcher asks it before it signs.
    pub fn check_watch_seal(&self, watcher: &Id, seal: &Seal, iat: i64, exp: i64, at: i64) -> NetResult<()> {
        if !self.is_watcher(watcher, at) {
            return Err(NetError::forbidden("watcher: the signer is no watcher"));
        }
        if seal.level != 1 {
            return Err(NetError::forbidden("watcher: only level 1"));
        }
        if &seal.subject == watcher {
            return Err(NetError::forbidden("watcher: not for itself"));
        }
        self.check_subject(&seal.subject, iat, at, false)?;
        // Its own membership: watchers seal members and nodes, never a keeper through its node.
        if !self.has_membership(&seal.subject, at) {
            return Err(NetError::NotMember);
        }
        let rules = self.watch_rules();
        match &seal.card {
            None => {
                if !seal.services.is_empty() {
                    return Err(NetError::forbidden("watcher: a member seal has no services"));
                }
                self.check_member_age(&seal.subject, iat, at, &rules)?;
            }
            Some(card) => {
                if card.role() != bridge_core::Role::Node || card.urls().is_empty() {
                    return Err(NetError::forbidden("watcher: a node seal needs the node's card with addresses"));
                }
                if seal.services.iter().any(|service| !WATCH_SERVICES.contains(&service)) {
                    return Err(NetError::forbidden("watcher: services beyond web are for admins"));
                }
            }
        }
        if exp.saturating_sub(iat) > rules.seal_ms() {
            return Err(NetError::forbidden("watcher: lifetime above watch.seal_s"));
        }
        if let Some(current) = self.grants.seals.get(&(seal.subject.clone(), 1)) {
            let own = current.issuers.as_slice() == [watcher.clone()];
            let orphaned = matches!(current.data, Data::Seal { by_watcher: true, .. })
                && current.issuers.iter().all(|issuer| !self.is_watcher(issuer, at));
            if !(own || orphaned || at >= current.exp) {
                return Err(NetError::forbidden("watcher: the subject has a level-1 seal of somebody else"));
            }
        }
        if self.watch_used(watcher, at) >= rules.seals_per_day {
            return Err(NetError::quota("seals of this watcher today"));
        }
        // Room in the watchers' own table and pool of log entries (review 8) - checked on replay too.
        let replaces_own_table = self.grants.seals.get(&(seal.subject.clone(), 1)).is_some_and(by_watcher);
        if !replaces_own_table && self.grants.watch_seals >= self.watch_seal_limit() {
            return Err(NetError::quota("seals of watchers"));
        }
        self.check_quota(Kind::Seal, Pool::Watch, at)?;
        Ok(())
    }

    /// Member rule (docs/06 §11.2): the membership in effect is at least `member_age` old at the seal's `iat`, the
    /// latest remembered ban ended at least that long before, and the ban history is not closed.
    fn check_member_age(&self, subject: &Id, iat: i64, at: i64, rules: &WatchRules) -> NetResult<()> {
        let age = rules.member_age_ms();
        let since = self.member_since(subject).ok_or(NetError::NotMember)?;
        if since > iat.saturating_sub(age) {
            return Err(NetError::forbidden("watcher: membership younger than watch.member_age_s"));
        }
        if self.ban_ends.get(subject).is_some_and(|end| *end > iat.saturating_sub(age)) {
            return Err(NetError::forbidden("watcher: banned within watch.member_age_s"));
        }
        if at < self.ban_history_closed_until {
            return Err(NetError::forbidden("watcher: ban history full, no member seals for now"));
        }
        Ok(())
    }

    /// When the membership in effect for `id` was accepted (the replay time, i.e. the log clock - not its `iat`, which
    /// its issuer chooses; review 8): its age counts from there.
    #[must_use]
    pub fn member_since(&self, id: &Id) -> Option<i64> {
        match self.grants.members.get(id)?.data {
            Data::Member { accepted } => Some(accepted),
            _ => None,
        }
    }

    /// Most seals signed by watchers in effect at once: the member limit of the manifest (a watcher seals only
    /// members, one level-1 seal each; members that left keep theirs until it expires). Their own table - admins
    /// and the master key never lose room to them (review 8).
    #[must_use]
    pub fn watch_seal_limit(&self) -> usize {
        usize::try_from(self.manifest.limits.members).unwrap_or(usize::MAX)
    }

    /// Seals signed by watchers in effect (counted against [`NetState::watch_seal_limit`]).
    #[must_use]
    pub fn watch_seal_count(&self) -> usize {
        self.grants.watch_seals
    }

    /// Up to `max` member IDs after `after` (by ID; from the start without it) - the watchers walk them in turns.
    #[must_use]
    pub fn members_after(&self, after: Option<&Id>, max: usize) -> Vec<Id> {
        let range = match after {
            Some(after) => {
                self.grants.members.range::<Id, _>((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
            }
            None => self.grants.members.range::<Id, _>(..),
        };
        range.take(max).map(|(id, _)| id.clone()).collect()
    }

    /// The seal of `id` at `level` in effect (also when not active yet or expired but not forgotten).
    #[must_use]
    pub fn seal_info(&self, id: &Id, level: u8) -> Option<SealInfo> {
        self.grants.seals.get(&(id.clone(), level)).and_then(|grant| SealInfo::of(level, grant))
    }

    /// The seals at `level` signed by `issuer` alone, with their subjects (by subject ID).
    #[must_use]
    pub fn seals_issued_by(&self, issuer: &Id, level: u8) -> Vec<(Id, SealInfo)> {
        self.grants
            .seals
            .iter()
            .filter(|((_, known), grant)| *known == level && grant.issuers.as_slice() == [issuer.clone()])
            .filter_map(|((id, _), grant)| SealInfo::of(level, grant).map(|info| (id.clone(), info)))
            .collect()
    }

    /// Remaining uses of an invite code at `at` (`None` if unknown, revoked or expired).
    #[must_use]
    pub fn invite_left(&self, code_hash: &Hash, at: i64) -> Option<u32> {
        let invite = self.grants.invites.get(code_hash).filter(|grant| grant.active(at))?;
        match invite.data {
            Data::Invite { uses, used } => Some(uses.saturating_sub(used)),
            _ => None,
        }
    }

    /// A key card for `id` known from the log: the net key (manifest), an admin (delegation), a sealed identity (the
    /// newest card among its current seals - newest = largest `min(card iat, seal iat)`, ties by the seal's `iat`,
    /// then its hash - so a re-seal with a new card at any level replaces an old address or TLS pin, and a re-seal
    /// with an old card never brings one back), a start gateway (manifest). Cards are self-certifying; use them for
    /// heads, cosignatures, relays, and the LAN pin.
    #[must_use]
    pub fn card_of(&self, id: &Id) -> Option<&KeyCard> {
        if id == &self.net {
            return Some(&self.manifest.card);
        }
        if let Some(Grant { data: Data::Delegation { card, .. }, .. }) = self.grants.delegations.get(id) {
            return Some(card);
        }
        if let Some(card) = self.seal_card(id, None) {
            return Some(card);
        }
        self.manifest.gateways.iter().find(|entry| &entry.id == id).and_then(|entry| entry.card.as_ref())
    }

    /// The newest card among the current seals of `id` (only seals active at `at`, if given): newest by
    /// `min(card iat, seal iat)`, ties by the seal's `iat`, then its hash (docs/06 §2 "Welche Karte gilt"). A card is
    /// signed by the node itself, so only the node can make a newer one; an admin who re-seals with an old card from
    /// the log (at any level) can never bring back old addresses or an old TLS pin. The seal's `iat` caps the card's
    /// (a seal check refuses cards more than 5 minutes younger than their seal): a card dated into the future can not
    /// stay the newest for good (review 6, finding 6).
    fn seal_card(&self, id: &Id, at: Option<i64>) -> Option<&KeyCard> {
        self.grants
            .seals_of(id)
            .filter(|(_, grant)| at.is_none_or(|at| grant.active(at)))
            .filter_map(|(_, grant)| match &grant.data {
                Data::Seal { card: Some(card), .. } => {
                    Some(((card.iat().min(grant.iat), grant.iat, grant.hash), card.as_ref()))
                }
                _ => None,
            })
            .max_by(|(a, _), (b, _)| a.cmp(b))
            .map(|(_, card)| card)
    }

    /// The addresses of `id` that an admin or the master key vouched for: those in the cards of its current seals that
    /// were not signed by a watcher alone, and its start-gateway entry in the manifest (address and card). A card only
    /// a watcher sealed carries addresses the node chose itself (its registration, docs/06 §11.5) - nodes call those
    /// only after checking where they point (review 8, docs/06 §2 "Adress-Schutz").
    #[must_use]
    pub fn vetted_urls(&self, id: &Id) -> BTreeSet<String> {
        let mut urls: BTreeSet<String> = BTreeSet::new();
        for (_, grant) in self.grants.seals_of(id) {
            if let Data::Seal { card: Some(card), by_watcher: false, .. } = &grant.data {
                urls.extend(card.urls().iter().cloned());
            }
        }
        for entry in self.manifest.gateways.iter().filter(|entry| &entry.id == id) {
            urls.insert(entry.url.clone());
            urls.extend(entry.card.iter().flat_map(|card| card.urls().iter().cloned()));
        }
        urls
    }

    /// The seals of `id` active at `at`: (level, services), ascending by level (none when banned).
    #[must_use]
    pub fn seals(&self, id: &Id, at: i64) -> Vec<(u8, Services)> {
        if self.excluded(id, at) {
            return Vec::new();
        }
        self.grants
            .seals_of(id)
            .filter(|(_, grant)| grant.active(at))
            .filter_map(|(level, grant)| match grant.data {
                Data::Seal { services, .. } => Some((level, services)),
                _ => None,
            })
            .collect()
    }

    /// Whether a statement hash is revoked or replaced (and not yet expired).
    #[must_use]
    pub fn is_revoked(&self, hash: &Hash) -> bool {
        self.revoked.contains(hash)
    }

    /// The current manifest.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Hash of the statement of the current manifest.
    #[must_use]
    pub fn manifest_hash(&self) -> &Hash {
        &self.manifest_hash
    }

    /// Log operators of the current manifest.
    #[must_use]
    pub fn log_operators(&self) -> &[Id] {
        &self.manifest.logs
    }

    /// The log rules that hold for a head of size `n` (docs/06 §5): those of the manifest in force after the first
    /// `n − 1` entries. So a head that ends exactly with a manifest change (`n = j + 1`) is checked against the
    /// rules from before entry j (for j = 0: the genesis), every larger head against the rules of entry j.
    /// Known for `1 ≤ n ≤ size + 1`; `None` for other sizes and for heads older than the remembered history
    /// (fail closed).
    #[must_use]
    pub fn rules_for_head(&self, n: u64) -> Option<LogRules> {
        if n == 0 || n > self.size.saturating_add(1) {
            return None;
        }
        let position = self.rules.iter().rposition(|change| change.index < n)?;
        let change = self.rules.get(position)?;
        if n == change.index.saturating_add(1) && change.index > 0 {
            return self.rules.get(position.checked_sub(1)?).map(|before| before.rules.clone());
        }
        Some(change.rules.clone())
    }

    /// Log index of the latest manifest that changed the log rules (0: none since the genesis).
    #[must_use]
    pub fn last_rules_change(&self) -> u64 {
        self.rules.back().map_or(0, |change| change.index)
    }

    /// Whether a head of size `n` is the transition head of a log-rules change by a manifest signed by the net key
    /// alone (entry `n − 1`, not the genesis, within the remembered history): then the net key's cosignature counts
    /// instead of the witness quorum (rescue, docs/06 §5, ADR 0012). Never for any other head.
    #[must_use]
    pub fn rescue_head(&self, n: u64) -> bool {
        n >= 2
            && n <= self.size
            && self
                .rules
                .iter()
                .any(|change| change.index.saturating_add(1) == n && change.master_alone && change.index > 0)
    }

    /// Whether a head of size `n` is the transition head of a change of the log rules (entry `n − 1` is a manifest
    /// that changed them, not the genesis, within the remembered history). Nodes keep such heads for good and serve
    /// them to followers that catch up (docs/06 §5 "Übergänge beim Aufholen").
    #[must_use]
    pub fn is_transition_head(&self, n: u64) -> bool {
        n >= 2
            && n <= self.size
            && self.rules.iter().any(|change| change.index > 0 && change.index.saturating_add(1) == n)
    }

    /// Like [`NetState::apply`], and notes in `transitions` a change of the log rules made by this entry: what it
    /// takes to check its transition head later (the rules before it, whether the net key signed it alone, the cards
    /// of those log operators and witnesses - from this state or from `extra`, e.g. the entries ahead).
    pub fn apply_tracked<C: Cards + ?Sized>(
        &mut self,
        entry: &[u8],
        extra: &C,
        transitions: &mut Transitions,
    ) -> Applied {
        let index = self.size;
        let applied = self.apply(entry);
        if applied == Applied::Accepted && index > 0 && self.last_rules_change() == index {
            let before = self.rules.len().checked_sub(2).and_then(|position| self.rules.get(position));
            if let (Some(before), Some(change)) = (before, self.rules.back()) {
                let mut cards = BTreeMap::new();
                for id in before.rules.logs.iter().chain(&before.rules.witnesses) {
                    if let Some(card) = self.card_of(id).or_else(|| extra.card(id)) {
                        cards.insert(id.clone(), card.clone());
                    }
                }
                transitions.push(Transition {
                    index,
                    rules: before.rules.clone(),
                    master_alone: change.master_alone,
                    cards,
                    master: self.manifest.card.clone(),
                });
            }
        }
        applied
    }

    /// Checks a witnessed head of size `n ≤ size + 1` (docs/06 §5): signed by a log operator of the rules for its
    /// size, valid at `now_ms`, cosigned by `witness_threshold` of their witnesses - or, for the transition head of a
    /// change by a manifest signed by the net key alone ([`NetState::rescue_head`]), signed by the first log operator
    /// of those rules and cosigned by the net key ([`WitnessedHead::check_rescue`]). Cards come from `cards`.
    pub fn check_witnessed<C: Cards + ?Sized>(&self, value: &WitnessedHead, cards: &C, now_ms: i64) -> NetResult<Head> {
        let size = value.size()?;
        let rules =
            self.rules_for_head(size).ok_or_else(|| NetError::forbidden("head: no known log rules for its size"))?;
        match value.check(&self.net, &rules, cards, now_ms) {
            Ok(head) => Ok(head),
            Err(error) if self.rescue_head(size) => {
                value.check_rescue(&self.net, &rules, &self.manifest.card, cards, now_ms).map_err(|_| error)
            }
            Err(error) => Err(error),
        }
    }

    /// The log rules for a head that covers the entries in `ahead` beyond this state (fetched, not replayed yet;
    /// docs/06 §5 "Folgende Knoten", step 4). It agrees with replay for every manifest replay accepts:
    /// - only manifests before the head's last entry with exactly the next possible version count (current + 1;
    ///   every one that checks out widens the window by one) - old or far-off versions can never be accepted;
    /// - their signers must be able to count on replay: the net key with co-signers that have a card (from this
    ///   state or the entries ahead - cards are self-certifying), or admins with the right `rules` only (known here,
    ///   or delegated by the net key among the entries ahead), at least as many as the smallest `approvals.rules`
    ///   of the current manifest and of the manifests counted so far (the one in force on replay is one of them);
    /// - replay could still take them at their time: `exp` after their `iat` and after the own log clock;
    /// - each such manifest (and each delegation needed for it) is verified; at most [`MAX_AHEAD_CHECKS`] checks.
    ///
    /// If none of the manifests that check out changes the rules: [`RulesAhead::Known`] with the current ones.
    /// If one does, only replaying a copy tells ([`RulesAhead::Replay`]). If the bounds are exceeded (too many
    /// manifests, checks or cards to decide): [`RulesAhead::Refuse`] - the head is not taken, nothing is replayed.
    #[must_use]
    pub fn rules_ahead(&self, ahead: &Ahead) -> RulesAhead {
        let current = self.manifest.log_rules();
        if ahead.version != self.manifest.version || ahead.net != self.net || ahead.too_many {
            return RulesAhead::Refuse;
        }
        let mut checks = AheadChecks { ahead, left: MAX_AHEAD_CHECKS, admins: BTreeMap::new() };
        let first = self.manifest.version.saturating_add(1);
        let mut next = first;
        let mut changes = false;
        let mut approvals = self.manifest.approvals.rules;
        for statement in &ahead.manifests {
            let Ok(manifest) = Manifest::from_body(statement.body()) else { continue };
            if manifest.version < first || manifest.version > next || manifest.card.id() != &self.net {
                continue;
            }
            match self.manifest_may_count(statement, approvals, &mut checks) {
                None => return RulesAhead::Refuse,
                Some(false) => {}
                Some(true) => {
                    if manifest.version == next {
                        next = next.saturating_add(1);
                    }
                    changes |= manifest.log_rules() != current;
                    approvals = approvals.min(manifest.approvals.rules);
                }
            }
        }
        if changes { RulesAhead::Replay } else { RulesAhead::Known(current) }
    }

    /// Whether replay could still take `statement` at its time: it expires after its `iat` and after the own log
    /// clock (the replay time is at least both).
    fn may_be_in_time(&self, statement: &Statement) -> bool {
        let (iat, exp) = statement.times();
        exp > iat.max(self.clock)
    }

    /// Whether a manifest among the entries ahead can count on replay as far as its signers and its time go (see
    /// [`NetState::rules_ahead`]; `approvals`: the fewest admins with `rules` that may be enough); `None`:
    /// undecidable within the bounds.
    fn manifest_may_count(
        &self,
        statement: &Statement,
        approvals: usize,
        checks: &mut AheadChecks<'_>,
    ) -> Option<bool> {
        let signers = statement.claimed_signers();
        let by_master = signers.contains(&&self.net);
        if !self.may_be_in_time(statement) || (!by_master && signers.len() < approvals) {
            return Some(false);
        }
        let mut cards: Vec<&KeyCard> = Vec::with_capacity(signers.len());
        for signer in &signers {
            if self.compromised.contains(*signer) {
                return Some(false);
            }
            let card = if by_master {
                match self.card_of(signer).or_else(|| checks.ahead.cards.get(*signer)) {
                    Some(card) => card,
                    // No card anywhere: replay can not verify it either - unless cards were dropped (bounds).
                    None if checks.ahead.cards_full => return None,
                    None => return Some(false),
                }
            } else {
                match self.rules_admin_card(signer) {
                    Some(card) => card,
                    None => match checks.delegated_admin(signer, &self.manifest.card)? {
                        Some(card) => card,
                        None => return Some(false),
                    },
                }
            };
            cards.push(card);
        }
        checks.spend()?;
        Some(statement.verify(&cards, cards.len()).is_ok())
    }

    /// The card of an admin with the right `rules` in this state (any current delegation; the time is not known).
    fn rules_admin_card(&self, id: &Id) -> Option<&KeyCard> {
        if self.compromised.contains(id) {
            return None;
        }
        match self.grants.delegations.get(id) {
            Some(Grant { data: Data::Delegation { rights, card }, .. }) if rights.has(Right::Rules) => Some(card),
            _ => None,
        }
    }

    /// Whether a manifest is signed validly and acceptably by the net key (co-signers with a card from the log) or
    /// only by admins with the right `rules` known here - as many as `approvals.rules` asks for if it is the next
    /// version (`next`; further ahead a manifest in between may have lowered it, so one is enough). A signer that is
    /// not known here as admin with `rules` (a stranger, a sealed node, an admin with other rights) gives `Unknown`:
    /// a delegation among the entries ahead may give it the right.
    fn manifest_signed_here(&self, statement: &Statement, next: bool) -> Signed {
        let signers = statement.claimed_signers();
        let by_master = signers.contains(&&self.net);
        let mut cards: Vec<&KeyCard> = Vec::with_capacity(signers.len());
        for signer in &signers {
            if self.compromised.contains(*signer) {
                return Signed::Invalid;
            }
            let card = if by_master { self.card_of(signer) } else { self.rules_admin_card(signer) };
            match card {
                Some(card) => cards.push(card),
                None => return Signed::Unknown,
            }
        }
        let needed = if next { self.manifest.approvals.rules } else { 1 };
        if !by_master && signers.len() < needed {
            return Signed::Invalid; // all known here, too few: replay can never take it
        }
        if statement.verify(&cards, cards.len()).is_ok() { Signed::Valid } else { Signed::Invalid }
    }

    /// Before fetching the entries of a witnessed head beyond this state that does not pass the pre-check under the
    /// current log rules ([`WitnessedHead::precheck`]; docs/06 §5 "Folgende Knoten", step 2): `latest`, the
    /// source's current manifest at log index `index`, must show that a manifest change lies ahead - a manifest of
    /// this network with a higher version, at `index ≥ size`, that replay could still take at its time, validly and
    /// acceptably signed by the net key or by admins with `rules` known here ([`NetState::manifest_signed_here`];
    /// with signers not known here as such, the head must instead be validly signed by a log operator of the current
    /// rules). Whenever the head's operator has a known card, the head's signature and time are verified. If the
    /// manifest comes before the head's last entry, its log rules hold for the head: signed by one of its log
    /// operators, enough cosignatures may count ([`WitnessedHead::precheck_cosigns`]). If the head ends with the next
    /// manifest, the current rules hold for it (or, for a manifest of the net key alone, the rescue form). `Ok`:
    /// fetch; `Err`: the head can not be one this node lacks, fetch nothing.
    pub fn may_fetch(&self, witnessed: &WitnessedHead, latest: &Statement, index: u64, now_ms: i64) -> NetResult<()> {
        let n = witnessed.size()?;
        if n <= self.size {
            return Err(NetError::format("head: not beyond the own log"));
        }
        if latest.net() != &self.net || Kind::parse(latest.kind()) != Some(Kind::Manifest) {
            return Err(NetError::format("source manifest: not a manifest of this network"));
        }
        let manifest = Manifest::from_body(latest.body())?;
        if manifest.version <= self.manifest.version || manifest.card.id() != &self.net || index < self.size {
            return Err(NetError::forbidden("source manifest: no manifest change ahead"));
        }
        if !self.may_be_in_time(latest) || latest.times().0 > now_ms.saturating_add(CLOCK_SKEW_MS) {
            return Err(NetError::forbidden("source manifest: replay could not take it at its time"));
        }
        if witnessed.cosigns.len() > crate::log::MAX_COSIGNS {
            return Err(NetError::TooLarge("cosigns".into()));
        }
        let operator = match witnessed.head.claimed_signers().as_slice() {
            [operator] => (*operator).clone(),
            _ => return Err(NetError::format("head: exactly one signer")),
        };
        let extra: Vec<KeyCard> = manifest.gateways.iter().filter_map(|gateway| gateway.card.clone()).collect();
        let cards = (self, extra);
        // The head itself, whenever its signer's card is known (Z3): a forged head never gets past this point.
        let head = match cards.card(&operator) {
            Some(card) => {
                let head = verify_head(&witnessed.head, &self.net, card)?;
                witnessed.head.check_time(now_ms)?;
                Some(head)
            }
            None => None,
        };
        let next = manifest.version == self.manifest.version.saturating_add(1);
        match self.manifest_signed_here(latest, next) {
            Signed::Valid => {}
            Signed::Invalid => return Err(NetError::forbidden("source manifest: not validly signed by keys that may")),
            Signed::Unknown => {
                // Signers not known here as admins with `rules`: only a head of a current log operator justifies it.
                if !self.manifest.logs.contains(&operator) || head.is_none() {
                    return Err(NetError::forbidden("source manifest: signers unknown here"));
                }
            }
        }
        if index.saturating_add(1) < n {
            let rules = manifest.log_rules();
            if !rules.logs.contains(&operator) {
                return Err(NetError::forbidden("head: not signed by a log operator of the newest manifest"));
            }
            witnessed.precheck_cosigns(&self.net, head.as_ref(), &rules, &cards, now_ms)?;
        } else if index.saturating_add(1) == n && next {
            // The head ends with the next manifest: the rules from before it - the current ones - hold for it.
            let current = self.manifest.log_rules();
            if !current.logs.contains(&operator) {
                return Err(NetError::forbidden("head: not signed by a log operator of the current rules"));
            }
            // The rescue form only counts for a head of the first operator (review 6, finding 1).
            let rescue = latest.claimed_signers() == [&self.net]
                && witnessed.signed_by_first(&current)
                && witnessed.precheck_rescue(&self.net, head.as_ref(), &self.manifest.card, now_ms);
            if !rescue {
                witnessed.precheck_cosigns(&self.net, head.as_ref(), &current, &cards, now_ms)?;
            }
        }
        Ok(())
    }

    /// Witnesses of the current manifest.
    #[must_use]
    pub fn witnesses(&self) -> &[Id] {
        &self.manifest.witnesses
    }

    /// Network ID.
    #[must_use]
    pub fn net(&self) -> &Id {
        &self.net
    }

    /// Number of entries replayed so far (accepted and skipped) - the index of the next entry.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The log clock: the largest time of an accepted entry.
    #[must_use]
    pub fn clock(&self) -> i64 {
        self.clock
    }

    /// Number of current member records (including ones expired less than 5 minutes ago).
    #[must_use]
    pub fn member_count(&self) -> usize {
        self.grants.members.len()
    }

    // --- names and labels (docs/08) ------------------------------------------------------------------------------

    /// The name rules of the current manifest.
    #[must_use]
    pub fn name_rules(&self) -> NameRules {
        self.manifest.name_rules()
    }

    /// Names in effect (also expired ones not forgotten yet).
    #[must_use]
    pub fn name_count(&self) -> usize {
        self.grants.names.len()
    }

    /// The name statement in effect for `name` (whether it resolves or not; see [`NetState::resolve_name`]).
    #[must_use]
    pub fn name_info(&self, name: &str) -> Option<NameInfo> {
        self.grants.names.get(name).and_then(NameInfo::of)
    }

    /// Up to `max` name statements in effect after `after` (by name; from the start without it) - also those that
    /// do not resolve now.
    #[must_use]
    pub fn names_after(&self, after: Option<&str>, max: usize) -> Vec<NameInfo> {
        let range = match after {
            Some(after) => {
                self.grants.names.range::<str, _>((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
            }
            None => self.grants.names.range::<str, _>(..),
        };
        range.take(max).filter_map(|(_, grant)| NameInfo::of(grant)).collect()
    }

    /// The name statement in effect with this statement hash (e.g. the target of a `revoke`).
    #[must_use]
    pub fn name_by_hash(&self, hash: &Hash) -> Option<NameInfo> {
        match self.grants.by_hash.get(hash)? {
            Key::Name(name) => self.name_info(name),
            _ => None,
        }
    }

    /// Identities with an active seal (level ≥ 1) that carries `service` at `at`, not banned (by ID; at most `max`).
    #[must_use]
    pub fn sealed_with(&self, service: Service, at: i64, max: usize) -> Vec<Id> {
        let mut ids: Vec<Id> = Vec::new();
        for ((id, _), grant) in &self.grants.seals {
            if ids.len() >= max {
                break;
            }
            if ids.last() == Some(id) || !grant.active(at) || self.excluded(id, at) {
                continue;
            }
            if matches!(grant.data, Data::Seal { services, .. } if services.has(service)) {
                ids.push(id.clone());
            }
        }
        ids
    }

    /// The category a label in effect at `at` gives `target` (as it stands - for a name, see [`NetState::resolve_name`]
    /// for whether it still applies to the name's current owner).
    #[must_use]
    pub fn label(&self, target: &LabelTarget, at: i64) -> Option<Category> {
        match self.grants.get(&Key::Label(target.clone())) {
            Some(grant @ Grant { data: Data::Label { category, .. }, .. }) if grant.active(at) => Some(*category),
            _ => None,
        }
    }

    /// The label of an ID in effect at `at`.
    fn id_label(&self, id: &Id, at: i64) -> Option<Category> {
        match self.grants.id_labels.get(id) {
            Some(grant @ Grant { data: Data::Label { category, .. }, .. }) if grant.active(at) => Some(*category),
            _ => None,
        }
    }

    /// The label of a name in effect at `at` that applies to its current `owner` (review 9): one accepted while the
    /// name had another owner does not.
    fn name_label(&self, name: &str, owner: &Id, at: i64) -> Option<Category> {
        match self.grants.name_labels.get(name) {
            Some(grant @ Grant { data: Data::Label { category, owner: bound }, .. })
                if grant.active(at) && bound.as_ref().is_none_or(|bound| bound == owner) =>
            {
                Some(*category)
            }
            _ => None,
        }
    }

    /// Whether an app may not be served at `at` because it is labeled 18+ in a network that forbids it (docs/08 §5).
    #[must_use]
    pub fn app_labeled_adult(&self, app: &Id, at: i64) -> bool {
        self.manifest.adult_policy() == AdultPolicy::Forbidden && self.id_label(app, at) == Some(Category::Adult)
    }

    /// Whether `id` is the target of an app name in effect (resolving or not) - an app ID this network knows.
    #[must_use]
    pub fn is_app_target(&self, id: &Id) -> bool {
        self.grants.names_by_target.get(id).into_iter().flatten().any(|name| {
            matches!(self.grants.names.get(name), Some(Grant { data: Data::Name(data), .. }) if data.body.kind == NameKind::App)
        })
    }

    /// Resolves `name` (or `name.short` with this network's short name) at `at` - only what holds now (docs/08 §7):
    /// the name active, owner and target not banned or compromised, the owner with level ≥ `names.min_level` (level
    /// 3 for a reserved word in the name or a tag), not 18+ in a network that forbids it. `NotFound` otherwise (or
    /// another reason - the caller answers all of them alike).
    pub fn resolve_name(&self, name: &str, at: i64) -> NetResult<ResolvedName> {
        let (name, short) = split_address(name);
        if short.is_some_and(|short| self.manifest.short.as_deref() != Some(short)) {
            return Err(NetError::NotFound("name of another network".into()));
        }
        let grant = self.grants.names.get(name).ok_or_else(|| NetError::NotFound("name".into()))?;
        self.name_standing(grant, at)
    }

    fn name_standing(&self, grant: &Grant, at: i64) -> NetResult<ResolvedName> {
        let Data::Name(data) = &grant.data else { return Err(NetError::NotFound("name".into())) };
        let standing = self.standing(grant, data, at)?;
        Ok(resolved(grant, data, standing))
    }

    /// What holds for a name at `at` (see [`NetState::resolve_name`]) - cheap: lookups only, nothing cloned or
    /// computed per name (the reserved flags are kept with the name). The category: 18+ if the owner, a label of the
    /// name (that applies to its owner) or a label of the target says so - the most restrictive wins (review 9).
    fn standing(&self, grant: &Grant, data: &NameData, at: i64) -> NetResult<Standing> {
        if !grant.active(at) {
            return Err(NetError::NotFound("name not in effect".into()));
        }
        let body = &data.body;
        if self.excluded(&body.owner, at) || self.excluded(&body.target, at) {
            return Err(NetError::Banned);
        }
        let owner_level = self.level(&body.owner, at).ok_or(NetError::NotMember)?;
        if owner_level < self.name_rules.min_level {
            return Err(NetError::forbidden("owner below names.min_level"));
        }
        if data.reserved && owner_level < 3 {
            return Err(NetError::forbidden("reserved word"));
        }
        let name_label = self.name_label(&body.name, &body.owner, at);
        let target_label = self.id_label(&body.target, at);
        let adult = [Some(body.category), name_label, target_label].contains(&Some(Category::Adult));
        let category = if adult { Category::Adult } else { Category::General };
        if adult && self.manifest.adult_policy() == AdultPolicy::Forbidden {
            return Err(NetError::forbidden("18+ in a network that forbids it"));
        }
        Ok(Standing { owner_level, category, name_label, target_label, reserved: data.reserved })
    }

    /// Searches the names that resolve at `at` (docs/08 §7), see [`NetState::search`]; returns the results and whether
    /// there were more.
    #[must_use]
    pub fn search_names(&self, query: &str, safe: bool, max: usize, at: i64) -> (Vec<ResolvedName>, bool) {
        let search = self.search(query, safe, max, at);
        (search.results, search.more)
    }

    /// Searches the names that resolve at `at` (docs/08 §7, docs/10 §5): rank 0 the name itself, 1 a prefix or the
    /// same skeleton, 2 a tag, 3 part of the name or a tag prefix, 4 a word of the description that starts with the
    /// query (not for a description with a reserved word of an owner below level 3), 5 the name or a tag with one small
    /// typo (words of 4 or more letters); ties by the owner's level (higher first), then the name. Several words
    /// (at most [`MAX_QUERY_WORDS`]): every word must match, the rank is the worst of them. Umlauts and accents do not
    /// matter ([`fold`]). `safe` leaves out 18+ and owners below level 2. At most `max` (≤ 50) results.
    ///
    /// Bounded work (review 9): one pass of cheap comparisons over the names (no allocation per name), then the
    /// standing of the candidates rank by rank, by name within a rank - at most [`MAX_SEARCH_CHECKS`] of them, and no
    /// lower rank once a better one gave more than `max` results. A cut-off search says `more`.
    #[must_use]
    pub fn search(&self, query: &str, safe: bool, max: usize, at: i64) -> Search {
        self.search_kind(query, safe, max, at, None)
    }

    /// [`NetState::search`] for names of one kind only (`app`, `node`, `member`).
    #[must_use]
    pub fn search_kind(&self, query: &str, safe: bool, max: usize, at: i64, kind: Option<NameKind>) -> Search {
        let mut search = Search { results: Vec::new(), more: false, scanned: 0, checked: 0 };
        let mut query = fold(query.trim());
        if let Some(short) = &self.manifest.short {
            if let Some(stripped) = query.strip_suffix(&format!(".{short}")) {
                query = stripped.to_owned();
            }
        }
        if query.is_empty() || query.chars().count() > MAX_QUERY_CHARS {
            return search;
        }
        let words: Vec<QueryWord> = query.split_whitespace().take(MAX_QUERY_WORDS).map(QueryWord::new).collect();
        let mut ranks: [Vec<(&Grant, &NameData)>; 6] = Default::default();
        for grant in self.grants.names.values() {
            let Data::Name(data) = &grant.data else { continue };
            search.scanned = search.scanned.saturating_add(1);
            if safe && data.body.category == Category::Adult {
                continue; // 18+ by its owner: never in the safe search (the most restrictive category wins)
            }
            if kind.is_some_and(|kind| data.body.kind != kind) {
                continue;
            }
            // Every word must match; the worst rank counts.
            let rank = words.iter().try_fold(0usize, |worst, word| word.rank(data).map(|rank| worst.max(rank)));
            if let Some(rank) = rank {
                if let Some(list) = ranks.get_mut(rank) {
                    list.push((grant, data));
                }
            }
        }
        let max = max.clamp(1, MAX_SEARCH_RESULTS);
        let mut hits: Vec<Hit<'_>> = Vec::new();
        let mut cut = false;
        'ranks: for (rank, list) in ranks.iter().enumerate() {
            if hits.len() > max {
                break; // the lower ranks can not come before these
            }
            for (grant, data) in list {
                if search.checked >= MAX_SEARCH_CHECKS {
                    cut = true;
                    break 'ranks;
                }
                search.checked = search.checked.saturating_add(1);
                let Ok(standing) = self.standing(grant, data, at) else { continue };
                if safe && (standing.category == Category::Adult || standing.owner_level < 2) {
                    continue;
                }
                if rank == 4 && data.description_reserved && standing.owner_level < 3 {
                    continue;
                }
                hits.push(Hit { rank, grant, data, standing });
            }
        }
        hits.sort_by(|a, b| a.order().cmp(&b.order()));
        search.more = cut || hits.len() > max;
        search.results = hits.into_iter().take(max).map(|hit| resolved(hit.grant, hit.data, hit.standing)).collect();
        search
    }

    /// The app names a public network shows on its start page (docs/11 §4): names of kind `app` that resolve at `at`
    /// with the safe search's rules (no 18+, owner level ≥ 2), in name order, at most `max` (≤ 100); at most
    /// [`MAX_SEARCH_CHECKS`] names are checked. None in a network that allows 18+.
    #[must_use]
    pub fn public_app_names(&self, max: usize, at: i64) -> Vec<ResolvedName> {
        let max = max.min(MAX_PUBLIC_NAMES);
        let mut list = Vec::new();
        if self.manifest.adult_policy() != AdultPolicy::Forbidden {
            return list; // a network that allows 18+ shows nothing to the Internet (docs/11 §5)
        }
        let mut checked = 0usize;
        for grant in self.grants.names.values() {
            if list.len() >= max || checked >= MAX_SEARCH_CHECKS {
                break;
            }
            let Data::Name(data) = &grant.data else { continue };
            if data.body.kind != NameKind::App || data.body.category == Category::Adult {
                continue;
            }
            checked = checked.saturating_add(1);
            let Ok(standing) = self.standing(grant, data, at) else { continue };
            if standing.category == Category::Adult || standing.owner_level < 2 {
                continue;
            }
            list.push(resolved(grant, data, standing));
        }
        list
    }

    /// Whether a visitor from the Internet may see the apps of `owner` at `at` (docs/11 §4): the network forbids 18+
    /// and the owner is a member with level ≥ 2 (the safe search's rule).
    #[must_use]
    pub fn public_owner(&self, owner: &Id, at: i64) -> bool {
        self.manifest.adult_policy() == AdultPolicy::Forbidden && self.level(owner, at).is_some_and(|level| level >= 2)
    }

    /// The connection to network `peer` in effect at `at` (docs/10 §6): the other network's gateways this network
    /// listed, and the statement.
    #[must_use]
    pub fn federation(&self, peer: &Id, at: i64) -> Option<FederationInfo> {
        match self.grants.federations.get(peer) {
            Some(grant @ Grant { data: Data::Federation(data), .. }) if grant.active(at) => {
                Some(FederationInfo { gateways: data.body.gateways.clone(), statement: data.statement.clone() })
            }
            _ => None,
        }
    }

    /// The networks this network is connected to at `at`.
    #[must_use]
    pub fn federations(&self, at: i64) -> Vec<Id> {
        self.grants.federations.iter().filter(|(_, grant)| grant.active(at)).map(|(peer, _)| peer.clone()).collect()
    }

    /// The names of `owner` that resolve at `at` (by name).
    #[must_use]
    pub fn names_of(&self, owner: &Id, at: i64) -> Vec<ResolvedName> {
        self.names_by(&self.grants.names_by_owner, owner, at)
    }

    /// The names pointing to `target` that resolve at `at` (by name) - e.g. the host hints of an app.
    #[must_use]
    pub fn names_for(&self, target: &Id, at: i64) -> Vec<ResolvedName> {
        self.names_by(&self.grants.names_by_target, target, at)
    }

    fn names_by(&self, index: &BTreeMap<Id, BTreeSet<String>>, id: &Id, at: i64) -> Vec<ResolvedName> {
        index
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|name| self.grants.names.get(name))
            .filter_map(|grant| self.name_standing(grant, at).ok())
            .collect()
    }
}

/// A candidate of a search that holds now.
struct Hit<'a> {
    rank: usize,
    grant: &'a Grant,
    data: &'a NameData,
    standing: Standing,
}

impl Hit<'_> {
    /// Rank, then the owner's level (higher first), then the name.
    fn order(&self) -> (usize, std::cmp::Reverse<u8>, &str) {
        (self.rank, std::cmp::Reverse(self.standing.owner_level), self.data.body.name.as_str())
    }
}

/// What holds for a name now (see [`NetState::resolve_name`]), without its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Standing {
    owner_level: u8,
    category: Category,
    name_label: Option<Category>,
    target_label: Option<Category>,
    reserved: bool,
}

/// A resolved name from its grant and standing (the body is cloned here - only for names that are answered).
fn resolved(grant: &Grant, data: &NameData, standing: Standing) -> ResolvedName {
    ResolvedName {
        info: NameInfo {
            name: data.body.clone(),
            hash: grant.hash,
            iat: grant.iat,
            exp: grant.exp,
            skeleton: data.skeleton.clone(),
        },
        owner_level: standing.owner_level,
        category: standing.category,
        name_label: standing.name_label,
        target_label: standing.target_label,
        reserved: standing.reserved,
    }
}

/// What a name search found, and how much it looked at ([`NetState::search`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Search {
    /// The best results (at most `max`).
    pub results: Vec<ResolvedName>,
    /// There were more, or the search stopped at [`MAX_SEARCH_CHECKS`].
    pub more: bool,
    /// Names compared with the query.
    pub scanned: usize,
    /// Names whose standing was checked (at most [`MAX_SEARCH_CHECKS`]).
    pub checked: usize,
}

/// How well a name matches a (lower-case) query, see [`NetState::search`]. `needle`: ` <query>` for the words of the
/// description (`None`: the query can not start a word). No allocation.
/// Most words of a search query.
pub const MAX_QUERY_WORDS: usize = 4;
/// Shortest word that may match with a typo.
const MIN_TYPO_CHARS: usize = 4;

/// One word of a search query, prepared once per search (no allocation per name).
struct QueryWord {
    word: String,
    skeleton: String,
    /// ` word`: a word of a description starts with it (only for words of letters and digits).
    needle: Option<String>,
    /// Matches with one typo: words of at least 4 letters (no digits - `shop24` is not a typo of `shop25`).
    typos: bool,
}

impl QueryWord {
    fn new(word: &str) -> Self {
        Self {
            word: word.to_owned(),
            skeleton: skeleton(word),
            needle: word.chars().all(char::is_alphanumeric).then(|| format!(" {word}")),
            typos: word.len() >= MIN_TYPO_CHARS && word.bytes().all(|b| b.is_ascii_lowercase()),
        }
    }

    fn rank(&self, data: &NameData) -> Option<usize> {
        let (body, query) = (&data.body, self.word.as_str());
        if body.name == query {
            return Some(0);
        }
        if body.name.starts_with(query) || data.skeleton == self.skeleton {
            return Some(1);
        }
        if body.tags.iter().any(|tag| tag == query) {
            return Some(2);
        }
        if body.name.contains(query) || body.tags.iter().any(|tag| tag.starts_with(query)) {
            return Some(3);
        }
        if self.needle.as_deref().is_some_and(|needle| data.words.contains(needle)) {
            return Some(4);
        }
        if self.typos && (one_typo(&body.name, query) || body.tags.iter().any(|tag| one_typo(tag, query))) {
            return Some(5);
        }
        None
    }
}

/// Whether `a` and `b` differ by exactly one small typo: one character replaced, added or missing, or two
/// neighbours swapped. Linear time, no table (names and tags are ASCII; other text never matches).
fn one_typo(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let common = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a_rest, b_rest) = (&a[common..], &b[common..]);
    match a.len().cmp(&b.len()) {
        std::cmp::Ordering::Equal => {
            // Replaced, or swapped with the next one.
            a_rest[1..] == b_rest[1..]
                || (a_rest.len() >= 2 && a_rest[0] == b_rest[1] && a_rest[1] == b_rest[0] && a_rest[2..] == b_rest[2..])
        }
        std::cmp::Ordering::Less => a_rest == &b_rest[1..],
        std::cmp::Ordering::Greater => &a_rest[1..] == b_rest,
    }
}

/// A name statement in effect (docs/08 §3).
#[derive(Debug, Clone, PartialEq)]
pub struct NameInfo {
    /// The body.
    pub name: Name,
    /// Hash of the statement (for `revoke`).
    pub hash: Hash,
    /// Issued at.
    pub iat: i64,
    /// Expires.
    pub exp: i64,
    /// Its confusable skeleton.
    pub skeleton: String,
}

impl NameInfo {
    fn of(grant: &Grant) -> Option<Self> {
        match &grant.data {
            Data::Name(data) => Some(Self {
                name: data.body.clone(),
                hash: grant.hash,
                iat: grant.iat,
                exp: grant.exp,
                skeleton: data.skeleton.clone(),
            }),
            _ => None,
        }
    }
}
/// One feature of "Was kann mein Netz?" (docs/11 §9.1): how many nodes it has and needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ability {
    /// Key (`messages`, `web`, `storage`, `compute`, `login`, `watch`).
    pub key: &'static str,
    /// Name for people (English; a program shows its own text for `key`, ADR 0034).
    pub name: &'static str,
    /// What it needs (English, like `name`).
    pub needs: &'static str,
    /// How many it has.
    pub have: usize,
    /// From how many it works (yellow).
    pub yellow: usize,
    /// From how many it is strong (green).
    pub green: usize,
}

impl Ability {
    /// `green`, `yellow` or `red`.
    #[must_use]
    pub fn status(&self) -> &'static str {
        if self.have >= self.green {
            "green"
        } else if self.have >= self.yellow {
            "yellow"
        } else {
            "red"
        }
    }
}

/// A name that resolves, with what a user should know about it (docs/08 §7 "safety").
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedName {
    /// The name statement.
    pub info: NameInfo,
    /// The owner's level now.
    pub owner_level: u8,
    /// The category that counts: label of the name, else label of the target, else the self-declared one.
    pub category: Category,
    /// A label of the name itself.
    pub name_label: Option<Category>,
    /// A label of the target.
    pub target_label: Option<Category>,
    /// The name contains a reserved word (its owner has level 3).
    pub reserved: bool,
}

impl Cards for NetState {
    fn card(&self, id: &Id) -> Option<&KeyCard> {
        self.card_of(id)
    }
}

/// How [`NetState::rules_ahead`] decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulesAhead {
    /// These rules hold for the head.
    Known(LogRules),
    /// A validly signed manifest among the entries may change the rules: replay the entries on a copy of the state
    /// and ask the copy ([`NetState::check_witnessed`]).
    Replay,
    /// Undecidable within the bounds (too many manifests, signature checks or cards): do not take the head.
    Refuse,
}

/// What entries fetched beyond the replayed log tell about the rules for heads, parsed without the state's lock:
/// the manifests before the last entry whose version may follow the state's (`version` + 1 … + 65), the
/// delegations with the right `rules` claimed by the net key alone (verified only when a manifest needs them), and
/// the key cards the entries carry (seals, delegations, start gateways - cards are self-certifying, so any source
/// is fine for checking signatures). Everything is bounded; beyond the bounds [`NetState::rules_ahead`] refuses.
#[derive(Debug, Clone)]
pub struct Ahead {
    net: Id,
    version: u64,
    manifests: Vec<Statement>,
    delegations: Vec<(Id, Statement, KeyCard)>,
    cards: BTreeMap<Id, KeyCard>,
    /// More manifests or delegations than kept.
    too_many: bool,
    /// Cards were dropped (a missing card means nothing then).
    cards_full: bool,
    /// The last entry is a manifest of this network validly signed by the net key alone (rescue, docs/06 §5).
    rescue: bool,
}

impl Ahead {
    /// Looks at the entries `entries` fetched beyond a state of the network `master.id()` whose manifest has
    /// version `version` (garbage is ignored). At most one signature check (the last entry, for the rescue).
    #[must_use]
    pub fn parse(master: &KeyCard, version: u64, entries: &[Vec<u8>]) -> Self {
        let mut ahead = Self {
            net: master.id().clone(),
            version,
            manifests: Vec::new(),
            delegations: Vec::new(),
            cards: BTreeMap::new(),
            too_many: false,
            cards_full: false,
            rescue: false,
        };
        // Versions beyond this window can never be accepted within one head (each step needs a checked manifest).
        let window = version.saturating_add(1)..=version.saturating_add(1).saturating_add(MAX_AHEAD_CHECKS as u64);
        for (offset, entry) in entries.iter().enumerate() {
            let Ok(statement) = parse_entry(entry) else { continue };
            if statement.net() != master.id() {
                continue;
            }
            let last = offset.saturating_add(1) == entries.len();
            match Kind::parse(statement.kind()) {
                Some(Kind::Manifest) => {
                    let Ok(manifest) = Manifest::from_body(statement.body()) else { continue };
                    let next = window.contains(&manifest.version);
                    for card in manifest.gateways.into_iter().filter_map(|gateway| gateway.card) {
                        ahead.add_card(card);
                    }
                    if !next {
                        continue;
                    }
                    if last {
                        ahead.rescue =
                            statement.claimed_signers() == [master.id()] && statement.verify(&[master], 1).is_ok();
                    } else if ahead.manifests.len() >= MAX_AHEAD_MANIFESTS {
                        ahead.too_many = true;
                    } else {
                        ahead.manifests.push(statement);
                    }
                }
                Some(Kind::Delegation) => {
                    let Ok(delegation) = Delegation::from_body(statement.body()) else { continue };
                    if !last && delegation.rights.has(Right::Rules) && statement.claimed_signers() == [master.id()] {
                        if ahead.delegations.len() >= MAX_AHEAD_DELEGATIONS {
                            ahead.too_many = true;
                        } else {
                            ahead.delegations.push((delegation.admin.clone(), statement, delegation.card.clone()));
                        }
                    }
                    ahead.add_card(delegation.card);
                }
                Some(Kind::Seal) => {
                    if let Some(card) = Seal::from_body(statement.body()).ok().and_then(|seal| seal.card) {
                        ahead.add_card(card);
                    }
                }
                _ => {}
            }
        }
        ahead
    }

    fn add_card(&mut self, card: KeyCard) {
        if self.cards.contains_key(card.id()) {
            return;
        }
        if self.cards.len() >= MAX_AHEAD_CARDS {
            self.cards_full = true;
            return;
        }
        self.cards.insert(card.id().clone(), card);
    }

    /// The head that ends with these entries may be the transition head of a rescue (its last entry is a manifest
    /// validly signed by the net key alone, with a version that may follow): if it is not witnessed by the rules,
    /// only replaying a copy tells whether the net key's cosignature counts ([`NetState::check_witnessed`]).
    #[must_use]
    pub fn may_rescue(&self) -> bool {
        self.rescue
    }
}

/// A change of the log rules that a follower passes while catching up (docs/06 §5 "Übergänge beim Aufholen"): before
/// it continues under the new rules, the transition head of exactly this change (size `index + 1`) must be
/// witnessed under the rules from before it - or, for a manifest of the net key alone, carry the rescue form (signed
/// by the first log operator of the old rules, cosigned by the net key). So a fork needs more than the 24 words or
/// the admins with `rules`: an old log operator's key and the old witness quorum, or the words and the key of the
/// first old log operator.
#[derive(Debug, Clone)]
pub struct Transition {
    /// Log index of the manifest that changed the rules.
    index: u64,
    /// The rules from before the change (they hold for its transition head).
    rules: LogRules,
    /// The manifest was signed by the net key alone (the rescue form counts).
    master_alone: bool,
    /// Cards of the log operators and witnesses of `rules`.
    cards: BTreeMap<Id, KeyCard>,
    /// The net key's card.
    master: KeyCard,
}

impl Transition {
    /// Log index of the manifest.
    #[must_use]
    pub fn index(&self) -> u64 {
        self.index
    }

    /// Size of its transition head (`index + 1`).
    #[must_use]
    pub fn size(&self) -> u64 {
        self.index.saturating_add(1)
    }

    /// Checks a fetched transition head: exactly this size, root `root` (that of the entries `[0, size)` this node
    /// fetched), signed by a log operator of the rules from before the change, cosigned by `witness_threshold` of
    /// their witnesses - or, for a change by the net key alone, signed by the first of those operators and cosigned
    /// by the net key (rescue form). No time check (a head from the past).
    pub fn check(&self, net: &Id, value: &WitnessedHead, root: &Hash) -> NetResult<Head> {
        if value.size()? != self.size() {
            return Err(NetError::format("transition head: other size"));
        }
        let head = match value.check_history(net, &self.rules, &self.cards) {
            Ok(head) => head,
            Err(error) if self.master_alone => {
                value.check_rescue_history(net, &self.rules, &self.master, &self.cards).map_err(|_| error)?
            }
            Err(error) => return Err(error),
        };
        if head.root() != root {
            return Err(NetError::forbidden("transition head: other entries than the ones fetched"));
        }
        Ok(head)
    }
}

/// The changes of the log rules passed by one replay (oldest first, at most [`MAX_RULES_HISTORY`] - beyond that
/// the oldest are dropped and [`Transitions::overflow`] says so).
#[derive(Debug, Clone, Default)]
pub struct Transitions {
    list: VecDeque<Transition>,
    overflow: bool,
}

impl Transitions {
    fn push(&mut self, transition: Transition) {
        if self.list.len() >= MAX_RULES_HISTORY {
            self.list.pop_front();
            self.overflow = true;
        }
        self.list.push_back(transition);
    }

    /// No change of the log rules was passed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// More changes than kept: the oldest ones can not be checked (a follower refuses; docs/06 §10).
    #[must_use]
    pub fn overflow(&self) -> bool {
        self.overflow
    }

    /// The changes, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &Transition> {
        self.list.iter()
    }

    /// Whether every change passed on the way to `last` (the verified head of size n that ends the entries, checked
    /// against the rules for its size) is endorsed (docs/06 §5 "Übergänge beim Aufholen") by the transition heads in
    /// `found` (roots from `tree`) - see [`Transitions::endorsement`] for the rules; this is the same walk with all
    /// heads at hand. Returns the transition heads to keep (verified, from `found`); `Err` if a change is not
    /// endorsed.
    pub fn verify(
        &self,
        net: &Id,
        tree: &Tree,
        last: &Head,
        found: &BTreeMap<u64, WitnessedHead>,
    ) -> NetResult<Vec<(u64, WitnessedHead)>> {
        let mut walk = self.endorsement(net, last)?;
        while let Some(transition) = walk.next() {
            let root = tree.root_at(transition.size())?;
            if !found.get(&transition.size()).is_some_and(|value| walk.offer(value, &root)) {
                walk.without_head()?;
            }
        }
        walk.finish()
    }

    /// Starts the walk over the changes passed on the way to `last` (the verified head of size n that ends the
    /// entries, checked against the rules for its size), newest first (docs/06 §5 "Übergänge beim Aufholen"). Each
    /// change is endorsed
    /// - at n − 1: by `last` itself (it is that change's transition head) - decided here;
    /// - otherwise by its own transition head ([`Endorsement::offer`], [`Transition::check`]);
    /// - or, if its transition head never came about (the operator took the next entry while waiting - only a
    ///   rescue manifest of the net key, docs/06 §5; [`Endorsement::without_head`]): when the very next entry is a
    ///   change by the net key alone that is endorsed itself, by a head signed by the **first** log operator of the
    ///   rules from before *this* change. So the old operator still vouches for the log that contains the change,
    ///   and the net key for the rescue (review 6, finding 1: any operator of those rules was enough before).
    ///
    /// One change at a time, so a follower fetches a transition head only when it is needed and stops at the first
    /// change that can not be endorsed (review 6, finding 4). `Err` if `last` can not end these changes.
    pub fn endorsement(&self, net: &Id, last: &Head) -> NetResult<Endorsement<'_>> {
        let mut walk =
            Endorsement { net: net.clone(), list: &self.list, pending: self.list.len(), later: None, keep: Vec::new() };
        if let Some(newest) = self.list.back() {
            if newest.size() > last.size() {
                return Err(NetError::format("transition beyond the head"));
            }
            if newest.size() == last.size() {
                if !newest.rules.logs.contains(last.operator()) {
                    return Err(NetError::forbidden("head: not signed by a log operator of the rules before it"));
                }
                walk.later = Some((newest.index, last.operator().clone(), newest.master_alone));
                walk.pending = walk.pending.saturating_sub(1);
            }
        }
        Ok(walk)
    }
}

/// The walk over the changes of the log rules a follower passes, newest first ([`Transitions::endorsement`]).
#[derive(Debug)]
pub struct Endorsement<'a> {
    net: Id,
    list: &'a VecDeque<Transition>,
    /// The changes `list[..pending]` are not decided yet.
    pending: usize,
    /// The endorsement of the change after the next one: (its index, the operator who signed, net key alone).
    later: Option<(u64, Id, bool)>,
    /// Verified transition heads to keep, newest first.
    keep: Vec<(u64, WitnessedHead)>,
}

impl<'a> Endorsement<'a> {
    /// The newest change not decided yet - its transition head is needed (`None`: every change is endorsed).
    #[must_use]
    pub fn next(&self) -> Option<&'a Transition> {
        let list: &'a VecDeque<Transition> = self.list;
        self.pending.checked_sub(1).and_then(|position| list.get(position))
    }

    /// Offers a transition head for [`Endorsement::next`] (`root`: that of the entries `[0, size)` this node holds).
    /// `true`: it endorses the change ([`Transition::check`]) - kept, and the walk moves on; `false`: it does not
    /// (nothing changes, another one may be offered).
    pub fn offer(&mut self, value: &WitnessedHead, root: &Hash) -> bool {
        let Some(transition) = self.next() else { return false };
        let Ok(head) = transition.check(&self.net, value, root) else { return false };
        self.keep.push((transition.size(), value.clone()));
        self.later = Some((transition.index, head.operator().clone(), transition.master_alone));
        self.pending = self.pending.saturating_sub(1);
        true
    }

    /// No transition head of its own for [`Endorsement::next`]: it is endorsed only if it hung before a rescue (the
    /// very next entry is an endorsed change by the net key alone whose head the first operator of the rules from
    /// before this change signed). `Err`: not endorsed - the follower stops here.
    pub fn without_head(&mut self) -> NetResult<()> {
        let Some(transition) = self.next() else { return Ok(()) };
        match &self.later {
            Some((index, operator, true))
                if *index == transition.size() && transition.rules.logs.first() == Some(operator) =>
            {
                self.later = Some((transition.index, operator.clone(), transition.master_alone));
                self.pending = self.pending.saturating_sub(1);
                Ok(())
            }
            _ => Err(NetError::forbidden(format!(
                "no transition head of size {} witnessed under the rules before log entry {}",
                transition.size(),
                transition.index
            ))),
        }
    }

    /// The verified transition heads to keep, oldest first - only when every change is endorsed.
    pub fn finish(self) -> NetResult<Vec<(u64, WitnessedHead)>> {
        if let Some(transition) = self.next() {
            return Err(NetError::forbidden(format!("change at log entry {} not endorsed yet", transition.index)));
        }
        let mut keep = self.keep;
        keep.reverse();
        Ok(keep)
    }
}

/// How a manifest is signed, as far as a state can tell ([`NetState::may_fetch`]).
enum Signed {
    /// By the net key or by admins with `rules` known here, all signatures valid.
    Valid,
    /// Invalid signatures, or signers that can never sign a manifest.
    Invalid,
    /// A signer is not known here at all (an admin delegated later?).
    Unknown,
}

/// The signature checks [`NetState::rules_ahead`] may still make, and the admins delegated ahead checked so far.
struct AheadChecks<'a> {
    ahead: &'a Ahead,
    left: usize,
    admins: BTreeMap<Id, Option<&'a KeyCard>>,
}

impl<'a> AheadChecks<'a> {
    /// One signature check; `None` when the budget is used up.
    fn spend(&mut self) -> Option<()> {
        self.left = self.left.checked_sub(1)?;
        Some(())
    }

    /// The card of `admin` if a delegation with `rules` by the net key among the entries ahead checks out
    /// (`Some(None)`: none does; `None`: budget used up, or delegations were dropped).
    fn delegated_admin(&mut self, admin: &Id, master: &KeyCard) -> Option<Option<&'a KeyCard>> {
        if let Some(known) = self.admins.get(admin) {
            return Some(*known);
        }
        let ahead = self.ahead;
        let mut found = None;
        for (id, statement, card) in &ahead.delegations {
            if id != admin {
                continue;
            }
            self.spend()?;
            if statement.verify(&[master], 1).is_ok() {
                found = Some(card);
                break;
            }
        }
        if found.is_none() && ahead.too_many {
            return None;
        }
        self.admins.insert(admin.clone(), found);
        Some(found)
    }
}

impl Cards for Ahead {
    fn card(&self, id: &Id) -> Option<&KeyCard> {
        self.cards.get(id)
    }
}

/// Exactly one signer (all kinds except manifest and seal).
/// Whether `url` can be a login node's address: a public `https` address its host can be the passkeys' relying party
/// for (docs/11 §9.2, §18) - or `http://localhost` for tests, like the node's own check.
fn login_address(url: &str) -> bool {
    bridge_core::webauthn::relying_party(url).is_some()
}

fn one_signer(signers: &[Id]) -> NetResult<&Id> {
    match signers {
        [one] => Ok(one),
        _ => Err(NetError::format("entry: exactly one signer expected")),
    }
}

#[cfg(test)]
mod tests {
    use bridge_core::{Identity, Role};

    use super::*;
    use crate::statements::Member;

    const T0: i64 = 1_794_200_000_000;

    /// Review 8, finding 1: watchers once filled the one seal table (10,000) and then no admin or master seal fit any
    /// more. Their seals have their own table now: with 10,000 watcher seals in effect, the master still seals.
    #[test]
    fn watcher_seals_never_take_the_admins_room() -> NetResult<()> {
        let master = Identity::from_secret_bytes(&[1; 32], &[2; 32]);
        let net = master.id().clone();
        let node = Identity::from_secret_bytes(&[3; 32], &[4; 32]);
        let manifest = Manifest::template(
            JoinMode::Open,
            "Netz",
            master.key_card(Role::Net, None, T0)?,
            node.id(),
            "https://n.x",
        )?;
        let genesis = manifest.sign(&net, T0, T0 + 400 * DAY_MS, &master)?;
        let mut state = NetState::genesis(&net, genesis.canonical_bytes())?;
        let watcher = Id::of_sign_key(&[9; 32]);
        for index in 0..MAX_SEALS {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(index as u64).to_be_bytes());
            let data = Data::Seal { services: Services::NONE, card: None, by_watcher: true };
            let grant = Grant { hash: key, iat: T0, exp: T0 + 30 * DAY_MS, issuers: vec![watcher.clone()], data };
            state.grants.insert(Key::Seal(Id::of_sign_key(&key), 1), grant);
        }
        assert_eq!(state.watch_seal_count(), MAX_SEALS);
        let seal = Seal {
            subject: node.id().clone(),
            level: 3,
            services: Services::of(&[Service::Gateway]),
            card: Some(node.key_card_with(Role::Node, None, &["https://n.x".into()], None, T0)?),
        };
        let statement = seal.sign(&net, T0 + 60_000, T0 + 30 * DAY_MS, &master)?;
        assert_eq!(state.apply(statement.canonical_bytes()), Applied::Accepted);
        assert_eq!(state.watch_seal_count(), MAX_SEALS, "the counter follows the table");
        state.grants.remove(&Key::Seal(Id::of_sign_key(&[0; 32]), 1));
        assert_eq!(state.watch_seal_count(), MAX_SEALS - 1);
        Ok(())
    }

    /// A full ban history closes member seals of watchers (fail closed) until the dropped end is forgotten anyway.
    #[test]
    fn full_ban_history_closes_member_seals() -> NetResult<()> {
        let master = Identity::from_secret_bytes(&[1; 32], &[2; 32]);
        let net = master.id().clone();
        let node = Identity::from_secret_bytes(&[3; 32], &[4; 32]);
        let manifest = Manifest::template(
            JoinMode::Open,
            "Netz",
            master.key_card(Role::Net, None, T0)?,
            node.id(),
            "https://n.x",
        )?;
        let genesis = manifest.sign(&net, T0, T0 + 400 * DAY_MS, &master)?;
        let mut state = NetState::genesis(&net, genesis.canonical_bytes())?;
        let member = Identity::from_secret_bytes(&[5; 32], &[6; 32]);
        let admitted =
            Member { member: member.id().clone(), invite: None }.sign(&net, T0, T0 + 300 * DAY_MS, &master)?;
        assert_eq!(state.apply(admitted.canonical_bytes()), Applied::Accepted);
        let rules = WatchRules::default();
        let at = T0 + 8 * DAY_MS;
        state.check_member_age(member.id(), at, at, &rules)?;
        for index in 0..MAX_BAN_HISTORY {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(index as u64).to_be_bytes());
            state.remember_ban_end(&Id::of_sign_key(&key), T0);
        }
        assert_eq!(state.ban_ends.len(), MAX_BAN_HISTORY);
        state.check_member_age(member.id(), at, at, &rules)?;
        // One more identity does not fit: closed until its end is forgotten anyway.
        state.remember_ban_end(&Id::of_sign_key(&[0xff; 32]), T0 + DAY_MS);
        assert_eq!(state.ban_ends.len(), MAX_BAN_HISTORY, "bounded");
        assert!(matches!(state.check_member_age(member.id(), at, at, &rules), Err(NetError::Forbidden(_))));
        let reopened = T0 + DAY_MS + BAN_MEMORY_MS;
        assert!(state.check_member_age(member.id(), reopened, reopened, &rules).is_ok());
        // A known identity keeps its slot and only moves its end forward.
        let known = Id::of_sign_key(&[0; 32]);
        state.remember_ban_end(&known, T0 - DAY_MS);
        assert_eq!(state.ban_ends.get(&known), Some(&T0));
        Ok(())
    }

    /// A seal by the master at `iat` (30 days), with the node's card.
    fn seal_by_master(
        master: &Identity,
        node: &Identity,
        level: u8,
        services: &[Service],
        iat: i64,
    ) -> NetResult<Vec<u8>> {
        let host = format!("https://{}.x", &node.id().as_str()[..8]);
        let seal = Seal {
            subject: node.id().clone(),
            level,
            services: Services::of(services),
            card: Some(node.key_card_with(Role::Node, None, &[host], None, iat)?),
        };
        Ok(seal.sign(master.id(), iat, iat + 30 * DAY_MS, master)?.canonical_bytes().to_vec())
    }

    fn login_of(state: &NetState, at: i64) -> Option<Id> {
        state.login_node(at).map(|(id, _)| id)
    }

    fn login_ability(state: &NetState, at: i64) -> &'static str {
        state.abilities(at).into_iter().find(|a| a.key == "login").map_or("?", |a| a.status())
    }

    /// docs/11 §18: one login node - only at level 3, never a second one; the same node may be sealed again; without
    /// it (removed, expired, banned) another one may come. Storage nodes from level 2 hold copies.
    #[test]
    fn one_login_node_per_network() -> NetResult<()> {
        let (master, mut state) = genesis()?;
        let a = Identity::from_secret_bytes(&[11; 32], &[12; 32]);
        let b = Identity::from_secret_bytes(&[13; 32], &[14; 32]);
        let c = Identity::from_secret_bytes(&[15; 32], &[16; 32]);
        let at = |minutes: i64| T0 + minutes * 60_000;
        assert_eq!(login_of(&state, at(1)), None);
        assert_eq!(login_ability(&state, at(1)), "red");
        // Attack: login below level 3 is no login node.
        let low = seal_by_master(&master, &a, 2, &[Service::Storage, Service::Login], at(1))?;
        assert!(matches!(state.apply(&low), Applied::Skipped(_)));
        // Attack: a login node without a public https address could take no login (Paddy, 15.11.: a LAN-only node).
        let lan = Seal {
            subject: a.id().clone(),
            level: 3,
            services: Services::of(&[Service::Login]),
            card: Some(a.key_card_with(Role::Node, None, &["http://192.168.178.20:7401".into()], None, at(1))?),
        };
        let lan = lan.sign(master.id(), at(1), at(1) + 30 * DAY_MS, &master)?.canonical_bytes().to_vec();
        assert!(matches!(state.apply(&lan), Applied::Skipped(_)));
        assert_eq!(login_of(&state, at(2)), None);
        // A storage node alone: a copy, but no login (red).
        let copy = seal_by_master(&master, &c, 2, &[Service::Storage], at(2))?;
        assert_eq!(state.apply(&copy), Applied::Accepted);
        assert_eq!(login_ability(&state, at(3)), "red", "copies without a login node: login is off");
        // A at level 3 with login: the login node; with the copy green, alone yellow.
        let first = seal_by_master(&master, &a, 3, &[Service::Gateway, Service::Login], at(3))?;
        assert_eq!(state.apply(&first), Applied::Accepted);
        assert_eq!(login_of(&state, at(4)), Some(a.id().clone()));
        let mut holders: Vec<Id> = state.account_holders(at(4)).into_iter().map(|(id, _)| id).collect();
        holders.sort();
        let mut expected = vec![a.id().clone(), c.id().clone()];
        expected.sort();
        assert_eq!(holders, expected, "the login node and the storage node hold accounts");
        assert_eq!(login_ability(&state, at(4)), "green");
        assert!(state.login_node(at(4)).is_some_and(|(_, card)| card.is_some()), "with its card (the address)");
        // Attack: a second login node is skipped - also for an admin who goes around the surface.
        let second = seal_by_master(&master, &b, 3, &[Service::Login], at(5))?;
        assert!(matches!(state.apply(&second), Applied::Skipped(_)));
        assert_eq!(login_of(&state, at(6)), Some(a.id().clone()));
        assert!(state.validate_candidate(&parse_entry(&second)?, at(6)).is_err(), "the log operator refuses it too");
        // The same node sealed again stays the login node.
        let again = seal_by_master(&master, &a, 3, &[Service::Gateway, Service::Web, Service::Login], at(7))?;
        assert_eq!(state.apply(&again), Applied::Accepted);
        assert_eq!(login_of(&state, at(8)), Some(a.id().clone()));
        // Without login (sealed again without it): none - now B may be it.
        let without = seal_by_master(&master, &a, 3, &[Service::Gateway, Service::Storage], at(9))?;
        assert_eq!(state.apply(&without), Applied::Accepted);
        assert_eq!(login_of(&state, at(10)), None);
        let b_login = seal_by_master(&master, &b, 3, &[Service::Login], at(11))?;
        assert_eq!(state.apply(&b_login), Applied::Accepted);
        assert_eq!(login_of(&state, at(12)), Some(b.id().clone()));
        // Expired: no login node any more.
        assert_eq!(login_of(&state, at(11) + 30 * DAY_MS + 1), None);
        // Banned: none either (and the ability is red again).
        let ban = Ban { subject: b.id().clone(), reason: "Test".into() }.sign(
            master.id(),
            at(13),
            at(13) + DAY_MS,
            &master,
        )?;
        assert_eq!(state.apply(ban.canonical_bytes()), Applied::Accepted);
        assert_eq!(login_of(&state, at(14)), None);
        assert_eq!(login_ability(&state, at(14)), "red");
        Ok(())
    }

    /// docs/11 §23: the website entrances - level 3 with any services, with their cards; level 2, expired and banned
    /// seals are none.
    #[test]
    fn website_entrances_are_the_level_3_nodes() -> NetResult<()> {
        let (master, mut state) = genesis()?;
        let a = Identity::from_secret_bytes(&[21; 32], &[22; 32]);
        let b = Identity::from_secret_bytes(&[23; 32], &[24; 32]);
        let c = Identity::from_secret_bytes(&[25; 32], &[26; 32]);
        let at = |minutes: i64| T0 + minutes * 60_000;
        let ids = |state: &NetState, at: i64| -> Vec<Id> {
            state.website_entrances(at).into_iter().map(|(id, _)| id).collect()
        };
        assert!(ids(&state, at(1)).is_empty());
        assert_eq!(state.apply(&seal_by_master(&master, &a, 3, &[], at(1))?), Applied::Accepted);
        assert_eq!(state.apply(&seal_by_master(&master, &b, 2, &[Service::Web], at(1))?), Applied::Accepted);
        assert_eq!(state.apply(&seal_by_master(&master, &c, 3, &[Service::Web], at(1))?), Applied::Accepted);
        let mut expected = vec![a.id().clone(), c.id().clone()];
        expected.sort();
        assert_eq!(ids(&state, at(2)), expected, "level 3 only, with or without services");
        assert!(state.website_entrances(at(2)).iter().all(|(_, card)| card.is_some()), "with their cards");
        let ban =
            Ban { subject: c.id().clone(), reason: "Test".into() }.sign(master.id(), at(3), at(3) + DAY_MS, &master)?;
        assert_eq!(state.apply(ban.canonical_bytes()), Applied::Accepted);
        assert_eq!(ids(&state, at(4)), vec![a.id().clone()], "banned: none");
        assert!(ids(&state, at(1) + 30 * DAY_MS + 1).is_empty(), "expired: none");
        Ok(())
    }

    /// An old log with two login nodes (from before the rule): the older seal counts, deterministically.
    #[test]
    fn two_login_nodes_from_an_old_log_the_older_counts() -> NetResult<()> {
        let (_, mut state) = genesis()?;
        let a = Id::of_sign_key(&[21; 32]);
        let b = Id::of_sign_key(&[22; 32]);
        for (id, iat, hash) in [(&b, T0 + 2, [2u8; 32]), (&a, T0 + 1, [1u8; 32])] {
            let data = Data::Seal { services: Services::of(&[Service::Login]), card: None, by_watcher: false };
            let grant = Grant { hash, iat, exp: T0 + DAY_MS, issuers: Vec::new(), data };
            state.grants.insert(Key::Seal(id.clone(), 3), grant);
        }
        assert_eq!(state.login_node(T0 + 60_000).map(|(id, _)| id), Some(a));
        Ok(())
    }

    /// A network state after its genesis (open, defaults), with the master identity.
    fn genesis() -> NetResult<(Identity, NetState)> {
        let master = Identity::from_secret_bytes(&[1; 32], &[2; 32]);
        let node = Identity::from_secret_bytes(&[3; 32], &[4; 32]);
        let manifest = Manifest::template(
            JoinMode::Open,
            "Netz",
            master.key_card(Role::Net, None, T0)?,
            node.id(),
            "https://n.x",
        )?;
        let genesis = manifest.sign(master.id(), T0, T0 + 400 * DAY_MS, &master)?;
        let state = NetState::genesis(master.id(), genesis.canonical_bytes())?;
        Ok((master, state))
    }

    /// Review 9, finding 1: a search once checked the standing of every hit and cloned the name rules and the name for
    /// it (380 ms at 100,000 names, on a worker thread under the core lock). Now: one cheap pass over the names, at
    /// most `MAX_SEARCH_CHECKS` standing checks - whatever the query (counted, so the bound holds in every build).
    #[test]
    fn typos_are_one_edit() {
        for (a, b) in
            [("laden", "lade"), ("laden", "ladne"), ("laden", "laxen"), ("laden", "lladen"), ("laden", "aden")]
        {
            assert!(one_typo(a, b) && one_typo(b, a), "{a} {b}");
        }
        for (a, b) in [("laden", "laden"), ("laden", "lad"), ("laden", "ledan"), ("laden", "nedal"), ("ab", "abcd")] {
            assert!(!one_typo(a, b), "{a} {b}");
        }
    }

    #[test]
    fn search_words_umlauts_typos_and_kinds() -> NetResult<()> {
        let (_, mut state) = genesis()?;
        let card = Identity::from_secret_bytes(&[7; 32], &[8; 32]).key_card(Role::Client, None, T0)?;
        let exp = T0 + 300 * DAY_MS;
        let owner = Id::of_sign_key(&[1; 32]);
        let member = Grant { hash: [0xaa; 32], iat: T0, exp, issuers: vec![], data: Data::Member { accepted: T0 } };
        state.grants.insert(Key::Member(owner.clone()), member);
        let data = Data::Seal { services: Services::NONE, card: None, by_watcher: false };
        state
            .grants
            .insert(Key::Seal(owner.clone(), 2), Grant { hash: [0xbb; 32], iat: T0, exp, issuers: vec![], data });
        for (index, (name, kind, description, tags)) in [
            ("pizzeria", NameKind::App, "Beste Pizza im Kiez – Läden für Feinschmecker", vec!["essen"]),
            ("baecker", NameKind::Member, "Brötchen und Kuchen", vec!["brot"]),
            ("werkstatt", NameKind::Node, "Fahrräder reparieren", vec!["fahrrad"]),
        ]
        .into_iter()
        .enumerate()
        {
            let body = Name {
                name: name.into(),
                kind,
                target: owner.clone(),
                owner: owner.clone(),
                owner_card: card.clone(),
                card: None,
                description: description.into(),
                tags: tags.into_iter().map(str::to_owned).collect(),
                category: Category::General,
                hosts: Vec::new(),
            };
            let data = Data::Name(Box::new(NameData::new(body, &state.reserved, T0)));
            let grant = Grant { hash: [index as u8; 32], iat: T0, exp, issuers: vec![owner.clone()], data };
            state.grants.insert(Key::Name(name.into()), grant);
        }
        let at = T0 + DAY_MS;
        let names = |query: &str, kind: Option<NameKind>| -> Vec<String> {
            state.search_kind(query, false, 20, at, kind).results.iter().map(|r| r.info.name.name.clone()).collect()
        };
        // Several words: every one must match (name, tag or description).
        assert_eq!(names("pizza kiez", None), vec!["pizzeria"]);
        assert_eq!(names("pizza brot", None), Vec::<String>::new());
        // Umlauts and accents: either way.
        assert_eq!(names("laden", None), vec!["pizzeria"]);
        assert_eq!(names("BRÖTCHEN", None), vec!["baecker"]);
        assert_eq!(names("brotchen", None), vec!["baecker"]);
        assert_eq!(names("fahrräder", None), vec!["werkstatt"]);
        // One typo in a name or tag.
        assert_eq!(names("werkstat", None), vec!["werkstatt"]);
        assert_eq!(names("pizzaria", None), vec!["pizzeria"]);
        assert_eq!(names("fahrad", None), vec!["werkstatt"]);
        assert_eq!(names("piz", None), vec!["pizzeria"], "a prefix still works");
        // By kind.
        assert_eq!(names("e", Some(NameKind::Member)), vec!["baecker"]);
        assert_eq!(names("pizza", Some(NameKind::Node)), Vec::<String>::new());
        // At most four words count.
        assert_eq!(names("pizza kiez beste im zzzz", None), vec!["pizzeria"]);
        Ok(())
    }

    #[test]
    fn search_work_is_bounded_at_100k_names() -> NetResult<()> {
        let (_, mut state) = genesis()?;
        let card = Identity::from_secret_bytes(&[7; 32], &[8; 32]).key_card(Role::Client, None, T0)?;
        let exp = T0 + 300 * DAY_MS;
        let owners: Vec<Id> = (0..100u8).map(|seed| Id::of_sign_key(&[seed; 32])).collect();
        for (index, owner) in owners.iter().enumerate() {
            let mut hash = [0xaa; 32];
            hash[0] = index as u8;
            let member = Grant { hash, iat: T0, exp, issuers: vec![], data: Data::Member { accepted: T0 } };
            state.grants.insert(Key::Member(owner.clone()), member);
            hash[1] = 0xbb;
            let data = Data::Seal { services: Services::NONE, card: None, by_watcher: false };
            state.grants.insert(Key::Seal(owner.clone(), 2), Grant { hash, iat: T0, exp, issuers: vec![], data });
        }
        for index in 0..MAX_NAMES {
            let owner = &owners[index % owners.len()];
            let name = format!("laden-{index:06}");
            let body = Name {
                name: name.clone(),
                kind: NameKind::Member,
                target: owner.clone(),
                owner: owner.clone(),
                owner_card: card.clone(),
                card: None,
                description: "Ein kleiner Laden für alles, was man braucht".into(),
                tags: vec!["laden".into(), "kiez".into()],
                category: Category::General,
                hosts: Vec::new(),
            };
            let mut hash = [0u8; 32];
            hash[..8].copy_from_slice(&(index as u64).to_be_bytes());
            let data = Data::Name(Box::new(NameData::new(body, &state.reserved, T0)));
            state.grants.insert(Key::Name(name), Grant { hash, iat: T0, exp, issuers: vec![owner.clone()], data });
        }
        assert_eq!(state.name_count(), MAX_NAMES);
        let at = T0 + DAY_MS;
        // Every name matches (prefix, part of the name, tag, description): the work stays bounded all the same.
        for query in ["laden", "e", "kiez", "alles", "laden-0"] {
            let started = std::time::Instant::now();
            let search = state.search(query, true, 20, at);
            let took = started.elapsed();
            assert_eq!(search.scanned, MAX_NAMES, "{query}: one pass");
            assert!(search.checked <= MAX_SEARCH_CHECKS, "{query}: {} standing checks", search.checked);
            assert_eq!((search.results.len(), search.more), (20, true), "{query}");
            // Loose (debug builds, a busy machine): the old search needed seconds here in a debug build.
            assert!(took < std::time::Duration::from_secs(2), "{query}: {took:?}");
        }
        // Few hits: only those are checked; nothing found: nothing checked.
        let search = state.search("laden-000042", false, 20, at);
        assert_eq!((search.checked, search.results.len(), search.more), (1, 1, false));
        assert_eq!(search.results[0].info.name.name, "laden-000042");
        let search = state.search("zzz", false, 20, at);
        assert_eq!((search.checked, search.results.len()), (0, 0));
        // The best rank first, by name within a rank: the first 20 names with the prefix.
        let search = state.search("laden", false, 20, at);
        let names: Vec<String> = search.results.iter().map(|r| r.info.name.name.clone()).collect();
        assert_eq!(names.first().map(String::as_str), Some("laden-000000"));
        assert_eq!(names.last().map(String::as_str), Some("laden-000019"));
        Ok(())
    }

    /// Review 9, finding 2: every renewal of a name once put the replaced statement into the table of revocations -
    /// one member renewing again and again could fill it (1,000,000) and then nobody could revoke anything. Replaced and
    /// revoked names leave one floor per name instead; old statements still never come back.
    #[test]
    fn name_statements_never_fill_the_revocation_table() -> NetResult<()> {
        let (master, mut state) = genesis()?;
        let net = master.id().clone();
        let owner = Identity::from_secret_bytes(&[5; 32], &[6; 32]);
        let member = Member { member: owner.id().clone(), invite: None }.sign(&net, T0, T0 + 300 * DAY_MS, &master)?;
        assert_eq!(state.apply(member.canonical_bytes()), Applied::Accepted);
        let seal = Seal { subject: owner.id().clone(), level: 1, services: Services::NONE, card: None };
        let seal = seal.sign(&net, T0 + 1, T0 + 300 * DAY_MS, &master)?;
        assert_eq!(state.apply(seal.canonical_bytes()), Applied::Accepted);
        let body = |description: &str| -> NetResult<Name> {
            Ok(Name {
                name: "eins".into(),
                kind: NameKind::Member,
                target: owner.id().clone(),
                owner: owner.id().clone(),
                owner_card: owner.key_card(Role::Client, None, T0)?,
                card: None,
                description: description.into(),
                tags: Vec::new(),
                category: Category::General,
                hosts: Vec::new(),
            })
        };
        let revoked_before = state.revoked.len();
        let mut statements = Vec::new();
        for day in 0..4 {
            let iat = T0 + 10 * 60_000 + day * DAY_MS;
            let statement = body(&format!("Tag {day}"))?.sign(&net, iat, iat + 200 * DAY_MS, &owner)?;
            assert_eq!(state.apply(statement.canonical_bytes()), Applied::Accepted, "day {day}");
            statements.push(statement);
        }
        assert_eq!(state.revoked.len(), revoked_before, "renewals remember nothing in the revocation table");
        // The owner revokes its name: no entry there either, but a floor - no older statement comes back.
        let hash = state.resolve_name("eins", T0 + 4 * DAY_MS)?.info.hash;
        let revoke = Revoke { target: RevokeTarget::Statement(hash), reason: String::new() };
        let revoke = revoke.sign(&net, T0 + 4 * DAY_MS, T0 + 30 * DAY_MS, &owner)?;
        assert_eq!(state.apply(revoke.canonical_bytes()), Applied::Accepted);
        assert_eq!(state.revoked.len(), revoked_before);
        assert_eq!(state.grants.name_floors.len(), 1, "one floor per name");
        for statement in &statements {
            assert!(matches!(state.apply(statement.canonical_bytes()), Applied::Skipped(NetError::Forbidden(_))));
        }
        assert!(state.resolve_name("eins", T0 + 4 * DAY_MS).is_err());
        // A full floor table closes old statements of every name (fail closed), never newer ones.
        let mut full = state.clone();
        full.grants.name_floors = Expiring::new();
        for index in 0..MAX_NAME_FLOORS {
            full.grants.name_floors.insert(format!("n{index}"), T0 + 400 * DAY_MS, (T0, [0; 32]));
        }
        let gone =
            Grant { hash: [9; 32], iat: T0 + 2 * DAY_MS, exp: T0 + 9 * DAY_MS, issuers: vec![], data: Data::Ban };
        full.grants.note_floor("other", &gone);
        assert_eq!(full.grants.name_floors.len(), MAX_NAME_FLOORS, "bounded");
        assert!(full.grants.below_floor("anything", T0 + 2 * DAY_MS, &[0xff; 32]));
        assert!(!full.grants.below_floor("anything", T0 + 2 * DAY_MS + 1, &[0; 32]));
        Ok(())
    }
}
