//! The keeper of a node (docs/07 §11.1, ADR 0037): the body of a `keeper` statement - a log entry signed by a node
//! and the member key of the person behind it. While it holds, the keeper is a member with the level of its best
//! node, at most 2, and may log in at that node to upload its apps. Who may sign and the effects live in the state.

use bridge_core::{Id, Identity, KeyCard, Role, Statement};
use serde_json::{Value, json};

use crate::error::{NetError, NetResult};
use crate::statements::{Body, DAY_MS, Kind, card, fields, id, object};

/// Longest lifetime of a `keeper` statement (the node renews it, docs/07 §11.1).
pub const MAX_KEEPER_LIFETIME_MS: i64 = 365 * DAY_MS;
/// Most nodes one keeper keeps at once.
pub const MAX_NODES_PER_KEEPER: usize = 16;
/// Highest level a keeper gets from its nodes (level 3 for people is a seal of the owner).
pub const MAX_KEEPER_LEVEL: u8 = 2;
/// Most `keeper` entries of one node per day (replay time): renewals and changes together.
pub const KEEPER_ENTRIES_PER_DAY: u64 = 4;

/// The body of a `keeper` statement.
#[derive(Debug, Clone, PartialEq)]
pub struct Keeper {
    /// The node.
    pub node: Id,
    /// Its keeper (a member key).
    pub keeper: Id,
    /// The node's card (role `node`).
    pub node_card: KeyCard,
    /// The keeper's card (role `client`).
    pub card: KeyCard,
}

impl Keeper {
    /// The body for `node`, kept by `keeper`; `node_card` is the node's card (with its addresses).
    pub fn new(node_card: KeyCard, keeper: &Identity, at: i64) -> NetResult<Self> {
        let card = keeper.key_card(Role::Client, None, at)?;
        let body = Self { node: node_card.id().clone(), keeper: keeper.id().clone(), node_card, card };
        // The same checks as on the wire (role, IDs, not itself).
        Self::from_body(&body.to_body()?)
    }

    /// The signers it needs, ascending: node and keeper.
    #[must_use]
    pub fn signers(&self) -> Vec<Id> {
        let mut signers = vec![self.node.clone(), self.keeper.clone()];
        signers.sort();
        signers
    }

    /// The cards that verify its signatures (from the body).
    #[must_use]
    pub fn cards(&self) -> Vec<&KeyCard> {
        vec![&self.node_card, &self.card]
    }

    /// Signs it with the node and the keeper; `iat` .. `exp` (at most [`MAX_KEEPER_LIFETIME_MS`] - the state checks).
    pub fn sign_keeper(
        &self,
        net: &Id,
        iat: i64,
        exp: i64,
        node: &Identity,
        keeper: &Identity,
    ) -> NetResult<Statement> {
        if node.id() != &self.node || keeper.id() != &self.keeper {
            return Err(NetError::format("keeper: sign with the node and its keeper"));
        }
        self.sign_multi(net, iat, exp, &[node, keeper])
    }
}

impl Body for Keeper {
    const KIND: Kind = Kind::Keeper;

    fn from_body(body: &Value) -> NetResult<Self> {
        let object = object(body, "keeper")?;
        fields(object, &["node", "keeper", "node_card", "card"], &[], "keeper")?;
        let node = id(object, "node")?;
        let keeper = id(object, "keeper")?;
        if node == keeper {
            return Err(NetError::format("keeper: a node does not keep itself"));
        }
        let node_card = card(object.get("node_card"), "node_card")?;
        if node_card.id() != &node || node_card.role() != Role::Node {
            return Err(NetError::format("node_card: the node's own card (role node)"));
        }
        let card = card(object.get("card"), "card")?;
        if card.id() != &keeper || card.role() != Role::Client {
            return Err(NetError::format("card: the keeper's own card (role client)"));
        }
        Ok(Self { node, keeper, node_card, card })
    }

    fn to_body(&self) -> NetResult<Value> {
        crate::statements::checked::<Self>(json!({
            "node": self.node.as_str(),
            "keeper": self.keeper.as_str(),
            "node_card": self.node_card.to_value(),
            "card": self.card.to_value(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn strict_body_and_signers() -> NetResult<()> {
        let (node, keeper, net) =
            (Identity::generate(&mut OsRng), Identity::generate(&mut OsRng), Identity::generate(&mut OsRng));
        let node_card = node.key_card(Role::Node, None, 1_000)?;
        let body = Keeper::new(node_card.clone(), &keeper, 1_000)?;
        let statement = body.sign_keeper(net.id(), 1_000, 1_000 + DAY_MS, &node, &keeper)?;
        assert_eq!(Keeper::from_statement(&statement)?, body);
        let mut signers: Vec<Id> = statement.claimed_signers().into_iter().cloned().collect();
        signers.sort();
        assert_eq!(signers, body.signers());
        assert!(body.sign_keeper(net.id(), 1_000, 2_000, &keeper, &node).is_err(), "keys swapped");
        let mut value = body.to_body()?;
        value["extra"] = json!(1);
        assert!(Keeper::from_body(&value).is_err(), "unknown field");
        let mut swapped = body.to_body()?;
        swapped["card"] = node_card.to_value();
        assert!(Keeper::from_body(&swapped).is_err(), "node card as keeper card");
        let mut role = body.to_body()?;
        role["node_card"] = node.key_card(Role::Client, None, 1_000)?.to_value();
        assert!(Keeper::from_body(&role).is_err(), "node card with role client");
        let mut itself = body.to_body()?;
        itself["keeper"] = json!(node.id().as_str());
        assert!(Keeper::from_body(&itself).is_err(), "a node keeps itself");
        assert!(Keeper::new(keeper.key_card(Role::Client, None, 1_000)?, &keeper, 1_000).is_err(), "client as node");
        Ok(())
    }
}
