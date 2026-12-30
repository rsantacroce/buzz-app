//! Marmot (MLS over Nostr) end-to-end encrypted channels for Buzz.
//!
//! All MLS and Marmot operations go through MDK (`cgka-engine`); this crate
//! only moves MDK's already-encrypted Nostr events between the engine and a
//! Buzz relay, and keeps local state.
//!
//! The client, index, relay connection and roles follow block/buzz's
//! `e2ee/crates/buzz-e2ee`, where the protocol is specified
//! (`E2EE_ARCHITECTURE.md`, `e2ee/DESIGN.md`). [`session`] is this app's
//! addition: one long-running task per signed-in account that the desktop
//! host drives with commands.

pub mod client;
pub mod index;
pub mod relay;
pub mod roles;

pub mod session;

pub use client::{
    ChannelType, MarmotClient, MembershipChange, ReceivedMessage, StorageKeys, WatchEvent,
};
pub use roles::{MemberRoles, Role};
pub use session::{Command, Session, SessionConfig, SessionEvent};
