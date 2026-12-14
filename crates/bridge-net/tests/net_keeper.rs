//! Keepers (docs/07 §11.1, ADR 0037): a node names the member key behind it; node and keeper sign. The keeper is a
//! member with the level of its best node, at most 2 - one step only, one keeper per node, bounded, not in closed
//! networks; bans and revocations of node or keeper end it.

use crate::common;

use bridge_core::{AppFile, AppManifest, FileType, HashList, Identity, Role, Statement};
use bridge_net::keeper::{KEEPER_ENTRIES_PER_DAY, MAX_KEEPER_LIFETIME_MS, MAX_NODES_PER_KEEPER};
use bridge_net::{
    AppRules, Ban, Body, JoinMode, Keeper, Member, NetError, NetResult, Revoke, RevokeTarget, Right, Seal, Service,
    Services, check_app,
};
use common::{DAY, MIN, Net, T0, identity, node_card};

/// An invite network with the owner sealed.
fn network(mode: JoinMode) -> NetResult<Net> {
    let mut net = Net::new(mode)?;
    net.seal_owner(T0 + MIN)?;
    Ok(net)
}

/// The master admits `node` as member.
fn admit(net: &mut Net, node: &Identity, iat: i64) -> NetResult<()> {
    let member = Member { member: node.id().clone(), invite: None };
    let statement = net.sign(&member, &net.master, iat)?;
    net.accept(&statement)
}

/// The master seals `node` at `level` (with `web` and its card).
fn seal(net: &mut Net, node: &Identity, level: u8, iat: i64) -> NetResult<()> {
    let body = Seal {
        subject: node.id().clone(),
        level,
        services: Services::of(&[Service::Web]),
        card: Some(node_card(node, &format!("https://{}.example", node.id()))?),
    };
    let statement = net.sign(&body, &net.master, iat)?;
    net.accept(&statement)
}

/// A `keeper` statement for `node` kept by `keeper`, signed by both, 30 days.
fn keeper(net: &Net, node: &Identity, keeper: &Identity, iat: i64) -> NetResult<Statement> {
    let body = Keeper::new(node_card(node, "https://node.example")?, keeper, T0)?;
    body.sign_keeper(&net.net, iat, iat + 30 * DAY, node, keeper)
}

fn revoke_statement(statement: &Statement) -> Revoke {
    Revoke { target: RevokeTarget::Statement(statement.hash_bytes()), reason: String::new() }
}

#[test]
fn keeper_is_a_member_with_the_level_of_its_node() -> NetResult<()> {
    let mut net = network(JoinMode::Invite)?;
    let (node, person) = (identity(50), identity(51));
    admit(&mut net, &node, T0 + 2 * MIN)?;
    assert!(!net.state.is_member(person.id(), T0 + 3 * MIN));
    let statement = keeper(&net, &node, &person, T0 + 3 * MIN)?;
    net.accept(&statement)?;
    let now = T0 + 4 * MIN;
    assert!(net.state.is_member(person.id(), now));
    assert_eq!(net.state.level(person.id(), now), Some(0));
    assert_eq!(net.state.check_login(person.id(), now), Ok(0));
    assert_eq!(net.state.keeper_of(node.id(), now), Some((person.id().clone(), T0 + 3 * MIN + 30 * DAY)));
    assert_eq!(net.state.nodes_of_keeper(person.id(), now), vec![node.id().clone()]);
    // Watchers seal members of their own: a keeper has no membership age.
    assert_eq!(net.state.member_since(person.id()), None);
    // The node's seal lifts the keeper, up to level 2.
    seal(&mut net, &node, 1, T0 + 5 * MIN)?;
    assert_eq!(net.state.level(person.id(), T0 + 6 * MIN), Some(1));
    seal(&mut net, &node, 3, T0 + 6 * MIN)?;
    assert_eq!(net.state.level(node.id(), T0 + 7 * MIN), Some(3));
    assert_eq!(net.state.level(person.id(), T0 + 7 * MIN), Some(2), "at most level 2 through a node");
    // Its own seal counts as always (level 3 for people comes from the owner).
    let own = Seal { subject: person.id().clone(), level: 3, services: Services::NONE, card: None };
    let own = net.sign(&own, &net.master, T0 + 7 * MIN)?;
    net.accept(&own)?;
    assert_eq!(net.state.level(person.id(), T0 + 8 * MIN), Some(3));
    // The node's level never comes from a keeper entry; the entry ends with its lifetime.
    assert_eq!(net.state.keeper_of(node.id(), T0 + 31 * DAY), None);
    assert!(net.state.level(node.id(), T0 + 8 * MIN).is_some());
    // Replaying gives the same state.
    assert_eq!(net.replayed()?, net.state);
    Ok(())
}

#[test]
fn keeper_needs_both_signatures_a_node_with_a_level_and_an_open_or_invite_network() -> NetResult<()> {
    let mut net = network(JoinMode::Invite)?;
    let (node, person, stranger) = (identity(50), identity(51), identity(52));
    admit(&mut net, &node, T0 + 2 * MIN)?;
    let body = Keeper::new(node_card(&node, "https://node.example")?, &person, T0)?;
    // One signature only: the node alone, the keeper alone.
    let alone = net.sign(&body, &node, T0 + 3 * MIN)?;
    assert!(matches!(net.skip(&alone)?, NetError::Forbidden(_)));
    let alone = net.sign(&body, &person, T0 + 3 * MIN)?;
    assert!(net.skip(&alone).is_ok());
    // Signed by somebody else as well.
    let third = net.sign_multi(&body, &[&node, &person, &stranger], T0 + 3 * MIN)?;
    assert!(net.skip(&third).is_ok());
    // A stranger names itself as keeper of the node without the node: the node's signature is missing.
    let forged = Keeper::new(node_card(&node, "https://node.example")?, &stranger, T0)?;
    let forged = net.sign_multi(&forged, &[&stranger, &person], T0 + 3 * MIN);
    assert!(forged.is_err() || net.skip(&forged?).is_ok());
    // A node without a level.
    let lonely = keeper(&net, &stranger, &person, T0 + 3 * MIN)?;
    assert_eq!(net.skip(&lonely)?, NetError::NotMember);
    // Longer than a year.
    let long = body.sign_keeper(&net.net, T0 + 3 * MIN, T0 + 3 * MIN + MAX_KEEPER_LIFETIME_MS + 1, &node, &person)?;
    assert!(matches!(net.skip(&long)?, NetError::Forbidden(_)));
    assert!(!net.state.is_member(person.id(), T0 + 4 * MIN));
    // A closed network: only admins admit.
    let mut closed = network(JoinMode::Closed)?;
    admit(&mut closed, &node, T0 + 2 * MIN)?;
    let statement = keeper(&closed, &node, &person, T0 + 3 * MIN)?;
    assert!(matches!(closed.skip(&statement)?, NetError::Forbidden(_)));
    // An open network works like an invite network.
    let mut open = network(JoinMode::Open)?;
    admit(&mut open, &node, T0 + 2 * MIN)?;
    open.accept(&keeper(&open, &node, &person, T0 + 3 * MIN)?)?;
    Ok(())
}

#[test]
fn one_keeper_per_node_bounded_per_keeper_per_day_and_in_all() -> NetResult<()> {
    let mut net = network(JoinMode::Invite)?;
    let (node, first, second) = (identity(50), identity(51), identity(52));
    admit(&mut net, &node, T0 + 2 * MIN)?;
    net.accept(&keeper(&net, &node, &first, T0 + 3 * MIN)?)?;
    // A newer entry replaces: the first keeper is no member any more.
    net.accept(&keeper(&net, &node, &second, T0 + 4 * MIN)?)?;
    let now = T0 + 5 * MIN;
    assert!(!net.state.is_member(first.id(), now));
    assert!(net.state.is_member(second.id(), now));
    // An older one does not come back.
    let older = keeper(&net, &node, &first, T0 + 3 * MIN + 30_000)?;
    assert!(net.skip(&older).is_ok());
    // At most KEEPER_ENTRIES_PER_DAY entries per node and day (two so far, the refused one does not count).
    let mut at = T0 + 6 * MIN;
    for _ in 2..KEEPER_ENTRIES_PER_DAY {
        net.accept(&keeper(&net, &node, &second, at)?)?;
        at += MIN;
    }
    assert!(matches!(net.skip(&keeper(&net, &node, &second, at)?)?, NetError::QuotaExceeded(_)));
    net.accept(&keeper(&net, &node, &second, T0 + DAY + MIN)?)?;
    // At most MAX_NODES_PER_KEEPER nodes per keeper.
    let mut net = network(JoinMode::Invite)?;
    let person = identity(51);
    let mut at = T0 + 2 * MIN;
    for seed in 0..=MAX_NODES_PER_KEEPER {
        let node = identity(100 + u8::try_from(seed).unwrap_or(0));
        admit(&mut net, &node, at)?;
        let statement = keeper(&net, &node, &person, at + 1)?;
        if seed < MAX_NODES_PER_KEEPER {
            net.accept(&statement)?;
        } else {
            assert!(matches!(net.skip(&statement)?, NetError::QuotaExceeded(_)));
        }
        at += MIN;
    }
    assert_eq!(net.state.nodes_of_keeper(person.id(), at).len(), MAX_NODES_PER_KEEPER);
    // At most `limits.members` entries in effect.
    let mut small = Net::with(JoinMode::Invite, |manifest| manifest.limits.members = 1)?;
    small.seal_owner(T0 + MIN)?;
    let (one, two) = (identity(60), identity(61));
    admit(&mut small, &one, T0 + 2 * MIN)?;
    seal(&mut small, &two, 1, T0 + 2 * MIN)?;
    small.accept(&keeper(&small, &one, &identity(62), T0 + 3 * MIN)?)?;
    assert!(matches!(small.skip(&keeper(&small, &two, &identity(63), T0 + 4 * MIN)?)?, NetError::QuotaExceeded(_)));
    Ok(())
}

#[test]
fn bans_and_revocations_end_the_keeper() -> NetResult<()> {
    let mut net = network(JoinMode::Invite)?;
    let (node, person, stranger) = (identity(50), identity(51), identity(52));
    admit(&mut net, &node, T0 + 2 * MIN)?;
    admit(&mut net, &stranger, T0 + 2 * MIN)?;
    let statement = keeper(&net, &node, &person, T0 + 3 * MIN)?;
    net.accept(&statement)?;
    // Another member can not revoke it.
    let foreign = net.sign(&revoke_statement(&statement), &stranger, T0 + 4 * MIN)?;
    assert!(net.skip(&foreign).is_ok());
    // A banned node: the keeper is no member.
    let mut banned = network(JoinMode::Invite)?;
    admit(&mut banned, &node, T0 + 2 * MIN)?;
    banned.accept(&keeper(&banned, &node, &person, T0 + 3 * MIN)?)?;
    let ban = Ban { subject: node.id().clone(), reason: String::new() };
    let ban = banned.sign(&ban, &banned.master, T0 + 4 * MIN)?;
    banned.accept(&ban)?;
    assert!(!banned.state.is_member(person.id(), T0 + 5 * MIN));
    assert_eq!(banned.state.level(person.id(), T0 + 5 * MIN), None);
    // A banned keeper: no level, no new entry.
    let ban = Ban { subject: person.id().clone(), reason: String::new() };
    let ban = net.sign(&ban, &net.master, T0 + 5 * MIN)?;
    let mut keeper_banned = network(JoinMode::Invite)?;
    admit(&mut keeper_banned, &node, T0 + 2 * MIN)?;
    keeper_banned.accept(&keeper(&keeper_banned, &node, &person, T0 + 3 * MIN)?)?;
    let ban = Ban::from_statement(&ban)?;
    let ban = keeper_banned.sign(&ban, &keeper_banned.master, T0 + 5 * MIN)?;
    keeper_banned.accept(&ban)?;
    assert_eq!(keeper_banned.state.level(person.id(), T0 + 6 * MIN), None);
    assert_eq!(keeper_banned.state.keeper_of(node.id(), T0 + 6 * MIN), None);
    assert_eq!(keeper_banned.skip(&keeper(&keeper_banned, &node, &person, T0 + 7 * MIN)?)?, NetError::Banned);
    // The keeper revokes it (its card comes from the entry).
    let revoke = net.sign(&revoke_statement(&statement), &person, T0 + 6 * MIN)?;
    net.accept(&revoke)?;
    assert!(!net.state.is_member(person.id(), T0 + 7 * MIN));
    // The node revokes a new one.
    let again = keeper(&net, &node, &person, T0 + 8 * MIN)?;
    net.accept(&again)?;
    let revoke = net.sign(&revoke_statement(&again), &node, T0 + 9 * MIN)?;
    net.accept(&revoke)?;
    assert!(!net.state.is_member(person.id(), T0 + 10 * MIN));
    // An admin with `members` revokes one.
    let admin = net.delegate(70, &[Right::Members, Right::Seals], T0 + 10 * MIN)?;
    let third = keeper(&net, &node, &person, T0 + DAY)?;
    net.accept(&third)?;
    let revoke = net.sign(&revoke_statement(&third), &admin, T0 + DAY + MIN)?;
    net.accept(&revoke)?;
    assert!(!net.state.is_member(person.id(), T0 + DAY + 2 * MIN));
    // Revoking the keeper as identity ends its entries; older entries can not come back.
    let fourth = keeper(&net, &node, &person, T0 + DAY + 3 * MIN)?;
    net.accept(&fourth)?;
    let identity_revoke =
        Revoke { target: RevokeTarget::Identity { id: person.id().clone(), cascade: false }, reason: String::new() };
    let identity_revoke = net.sign(&identity_revoke, &admin, T0 + DAY + 4 * MIN)?;
    net.accept(&identity_revoke)?;
    assert_eq!(net.state.keeper_of(node.id(), T0 + DAY + 5 * MIN), None);
    assert!(!net.state.is_member(person.id(), T0 + DAY + 5 * MIN));
    assert_eq!(net.replayed()?, net.state);
    Ok(())
}

#[test]
fn no_second_step_and_apps_of_keepers() -> NetResult<()> {
    let mut net = Net::with(JoinMode::Invite, |manifest| {
        manifest.apps = Some(AppRules { min_level: 1, public_level: None });
    })?;
    net.seal_owner(T0 + MIN)?;
    let (node, person, other) = (identity(50), identity(51), identity(52));
    admit(&mut net, &node, T0 + 2 * MIN)?;
    net.accept(&keeper(&net, &node, &person, T0 + 3 * MIN)?)?;
    // The keeper is no node with a level of its own: it can not pass its level on to a keeper of its own.
    let chain = Keeper::new(node_card(&person, "https://person.example")?, &other, T0)?;
    let chain = chain.sign_keeper(&net.net, T0 + 4 * MIN, T0 + 30 * DAY, &person, &other)?;
    assert_eq!(net.skip(&chain)?, NetError::NotMember);
    // An app of the keeper: level 0 is below `apps.min_level` 1 ...
    let app = identity(53);
    let blob = HashList::of(b"<p>hi</p>")?.id();
    let manifest = AppManifest {
        app: app.id().clone(),
        owner: person.id().clone(),
        name: "Meine Seite".into(),
        description: String::new(),
        version: 1,
        entry: "index.html".into(),
        files: vec![AppFile { path: "index.html".into(), blob, size: 9, kind: FileType::Html }],
        hosts: vec![node.id().clone()],
        card: app.key_card(Role::App, None, T0)?,
        owner_card: person.key_card(Role::Client, None, T0)?,
        server: None,
    };
    let statement = manifest.sign(&net.net, T0 + 5 * MIN, T0 + 30 * DAY, &app, &person)?;
    assert!(matches!(check_app(&net.state, &statement, T0 + 6 * MIN), Err(NetError::Forbidden(_))));
    // ... the node's web seal (level 1) lets it publish, with its node as host.
    seal(&mut net, &node, 1, T0 + 6 * MIN)?;
    let checked = check_app(&net.state, &statement, T0 + 7 * MIN)?;
    assert!(checked.is_host(node.id()));
    Ok(())
}
