//! Buzz's own MLS app components.
//!
//! Marmot reserves app component ids `0xf000` and up for applications
//! (`APP_OWNED_APP_COMPONENT_ID_START` in MDK's `cgka-traits`); the protocol
//! registry never allocates them. Their state lives in the MLS GroupContext,
//! so every member holds the same authenticated copy, and MDK accepts a
//! change only from a group admin, on send and on receipt.
//!
//! - [`BUZZ_CHANNEL_COMPONENT_ID`]: the UUID of the Buzz channel that carries
//!   the group, so invitees can find it.
//! - [`BUZZ_MEMBER_ROLES_COMPONENT_ID`]: visible role labels such as
//!   "archiver". This is how a compliance archiver is disclosed: it is an
//!   ordinary member whose role every member can read, set only by admins.
//!
//! Both are optional state: members need not advertise them, so other Marmot
//! clients can join a Buzz group (they just won't show the labels).

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// App-owned component holding the Buzz channel UUID (UTF-8).
pub const BUZZ_CHANNEL_COMPONENT_ID: u16 = 0xf000;
/// App-owned component holding [`MemberRoles`] (JSON).
pub const BUZZ_MEMBER_ROLES_COMPONENT_ID: u16 = 0xf001;
/// Largest encoded roles value; MDK caps all app-owned state at 8 KiB.
const MAX_ROLES_BYTES: usize = 4096;

/// A visible, MLS-authenticated role of a group member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Keeps a compliance archive of the channel's messages.
    Archiver,
    /// An AI agent run by the channel owner.
    Agent,
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Role::Archiver => "archiver",
            Role::Agent => "agent",
        })
    }
}

impl std::str::FromStr for Role {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "archiver" => Ok(Role::Archiver),
            "agent" => Ok(Role::Agent),
            other => bail!("unknown role {other:?} (archiver or agent)"),
        }
    }
}

/// Role labels by account public key (hex).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRoles {
    version: u8,
    roles: BTreeMap<String, Role>,
}

impl MemberRoles {
    /// Give `account` (hex public key) `role`.
    pub fn set(&mut self, account: &str, role: Role) {
        self.version = 1;
        self.roles.insert(account.to_ascii_lowercase(), role);
    }

    /// Drop any role `account` holds.
    pub fn clear(&mut self, account: &str) {
        self.roles.remove(&account.to_ascii_lowercase());
    }

    /// The role of `account`, if any.
    pub fn role_of(&self, account: &str) -> Option<Role> {
        self.roles.get(&account.to_ascii_lowercase()).copied()
    }

    /// Every `(account, role)` pair, ordered by account.
    pub fn entries(&self) -> impl Iterator<Item = (&String, Role)> {
        self.roles.iter().map(|(account, role)| (account, *role))
    }

    /// Accounts holding `role`, ordered.
    pub fn holders(&self, role: Role) -> Vec<String> {
        self.entries()
            .filter(|(_, r)| *r == role)
            .map(|(account, _)| account.clone())
            .collect()
    }

    /// Canonical encoding (sorted keys) for the component.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.clone();
        out.version = 1;
        for account in out.roles.keys() {
            if account.len() != 64 || !account.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("role holder {account:?} is not a hex public key");
            }
        }
        let bytes = serde_json::to_vec(&out)?;
        if bytes.len() > MAX_ROLES_BYTES {
            bail!("too many roles for one group");
        }
        Ok(bytes)
    }

    /// Decode a component value.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ROLES_BYTES {
            bail!("roles component too large");
        }
        let roles: Self = serde_json::from_slice(bytes)?;
        if roles.version != 1 {
            bail!("unsupported roles version {}", roles.version);
        }
        Ok(roles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_round_trip_and_validate() {
        let account = "ab".repeat(32);
        let mut roles = MemberRoles::default();
        roles.set(&account.to_uppercase(), Role::Archiver);
        let decoded = MemberRoles::decode(&roles.encode().unwrap()).unwrap();
        assert_eq!(decoded.role_of(&account), Some(Role::Archiver));
        assert_eq!(decoded.holders(Role::Archiver), vec![account]);

        let mut bad = MemberRoles::default();
        bad.set("not-a-key", Role::Agent);
        assert!(bad.encode().is_err());
        assert!(MemberRoles::decode(br#"{"version":2,"roles":{}}"#).is_err());
    }
}
