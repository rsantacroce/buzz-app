//! A Marmot account-device client for Buzz end-to-end encrypted channels.
//!
//! [`MarmotClient`] drives MDK's [`Engine`] directly through the
//! [`CgkaEngine`] trait. MDK does all MLS and Marmot work: KeyPackages,
//! group state, the kind-445 ChaCha20-Poly1305 wrap under the MLS exporter
//! key and its ephemeral signing key, and NIP-59 gift wraps for Welcomes.
//! This client only:
//!
//! - moves MDK's already-encrypted Nostr events to and from a Buzz relay;
//! - keeps the Buzz channel that carries a group in step with the group
//!   (kind 9007 create, 9000/9001 membership), because Buzz serves kind 445
//!   only to channel members;
//! - stores decrypted messages in the local encrypted [`MessageIndex`].
//!
//! The host loop follows MDK's own session (`marmot-session`
//! `collect_effects`): after every ingest or send, drain events, publish
//! auto-commits and auto-proposals, and run convergence passes when due.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner,
};
use cgka_engine::{Engine, EngineBuilder, key_package_metadata};
use cgka_traits::app_components::{
    AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1,
    PRIVATE_USE_APP_COMPONENT_ID_START, default_group_components, encode_nostr_routing_v1,
};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::engine::{
    CgkaEngine, CreateGroupRequest, GroupEvent, KeyPackage, OutboundWelcome, SealedWelcome,
    SendIntent, SendResult,
};
use cgka_traits::engine_state::PendingStateRef;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::ingest::IngestOutcome;
use cgka_traits::peeler::InboxSealer as _;
use cgka_traits::storage::MessageStorage as _;
use cgka_traits::transport::TransportMessage;
use cgka_traits::transport_adapter::TransportEndpoint;
use cgka_traits::types::{GroupId, MemberId, MessageId};
use cgka_traits::{EntropySource as _, OsEntropy, SystemWallClock};
use nostr::prelude::*;
use serde_json::json;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};
use transport_nostr_adapter::NostrKeyPackagePublication;
use transport_nostr_peeler::{NostrInboxSealer, NostrMlsPeeler, NostrTransportEvent};

use crate::index::{KnownGroup, MessageIndex, StoredMessage};
use crate::relay::{RelayConnection, SubscriptionItem};
use crate::roles::{BUZZ_CHANNEL_COMPONENT_ID, BUZZ_MEMBER_ROLES_COMPONENT_ID, MemberRoles, Role};
use tokio::sync::mpsc;

/// Kind of a Marmot KeyPackage event (`marmot/transports/nostr.md`).
pub const KIND_KEY_PACKAGE: u16 = 30443;
/// Kind of a NIP-17/NIP-59 inbox relay list.
pub const KIND_INBOX_RELAYS: u16 = 10050;
/// Kind of a Marmot group message.
pub const KIND_GROUP_MESSAGE: u16 = 445;
/// Kind of a NIP-59 gift wrap.
pub const KIND_GIFT_WRAP: u16 = 1059;
/// Buzz kinds that keep the carrying channel in step with the group.
const KIND_PUT_USER: u16 = 9000;
const KIND_REMOVE_USER: u16 = 9001;
const KIND_CREATE_GROUP: u16 = 9007;

/// NIP-59 gift wraps carry a `created_at` up to two days in the past
/// (`transport-nostr-peeler/src/nip59.rs`), so inbox reads look back that far
/// beyond the last sync.
const GIFT_WRAP_LOOKBACK_SECS: u64 = 2 * 24 * 60 * 60 + 60;
/// Slack on group-message reads, against clock skew between clients.
const GROUP_LOOKBACK_SECS: u64 = 120;
/// Most events read per filter in one sync.
const SYNC_LIMIT: usize = 500;
/// Bound on effect-pump rounds per call, so a misbehaving group cannot spin.
const MAX_PUMP_ROUNDS: usize = 64;
/// Longest a pump call waits for a convergence pass to come due.
const MAX_CONVERGENCE_WAIT: Duration = Duration::from_secs(5);

/// Signs MDK's account-identity proofs with the account's Nostr key. MDK
/// builds the proof event; this only signs it (same body as MDK's own
/// `marmot-app` local signer, which is crate-private).
struct NostrProofSigner {
    keys: Keys,
}

impl AccountIdentityProofSigner for NostrProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("proof request names another account".into());
        }
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

/// A membership change in a group, as authenticated by MLS.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct MembershipChange {
    /// MLS group id, hex.
    pub group_id: String,
    /// The epoch the group reached with this change.
    pub epoch: u64,
    /// `member_added`, `member_removed`, `member_left`, `admin_added`,
    /// `admin_removed` or `group_disbanded`.
    pub change: String,
    /// The account concerned, hex.
    pub member: Option<String>,
    /// The account that made the change, hex, when known.
    pub actor: Option<String>,
}

/// What a session reports as it processes events.
#[derive(Clone, Debug)]
pub enum WatchEvent {
    /// A newly decrypted message.
    Message(ReceivedMessage),
    /// A membership change.
    Membership(MembershipChange),
}

/// A decrypted message delivered to the application.
pub type ReceivedMessage = StoredMessage;

/// The Buzz channel type an encrypted group's channel is created as.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelType {
    /// A channel with a name, which members can be added to.
    #[default]
    Stream,
    /// A direct message: its people are fixed when it is created.
    Dm,
}

impl ChannelType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Dm => "dm",
        }
    }
}

/// The keys that encrypt a device's local databases (SQLCipher raw keys).
#[derive(Clone)]
pub struct StorageKeys {
    /// Key of MDK's `mls.db`.
    pub mls: [u8; 32],
    /// Key of the decrypted-message index, `index.db`.
    pub index: [u8; 32],
}

impl StorageKeys {
    /// Keys kept in owner-only files next to the databases, created on
    /// first use. For hosts without a platform keychain, and tests.
    pub fn in_files(state_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(state_dir)
            .with_context(|| format!("create {}", state_dir.display()))?;
        Ok(Self {
            mls: load_or_create_secret(&state_dir.join("mls.key"))?,
            index: load_or_create_secret(&state_dir.join("index.key"))?,
        })
    }
}

/// How often a device publishes a fresh KeyPackage. MDK's KeyPackages are
/// reusable ("last resort") and expire after 30 days.
const KEY_PACKAGE_REFRESH_SECS: u64 = 7 * 24 * 60 * 60;

/// One account device in Buzz end-to-end encrypted channels.
pub struct MarmotClient {
    keys: Keys,
    engine: Engine<SqliteAccountStorage>,
    storage: SqliteAccountStorage,
    sealer: NostrInboxSealer,
    relay: RelayConnection,
    relay_url: String,
    index: MessageIndex,
    state_dir: PathBuf,
    /// Groups owed a convergence pass.
    convergence: HashSet<GroupId>,
    /// Messages decrypted since the caller last took them.
    inbox: Vec<ReceivedMessage>,
    /// Membership changes seen since the caller last took them.
    changes: Vec<MembershipChange>,
}

impl MarmotClient {
    /// Open this device's state in `state_dir` (created if missing) and
    /// connect to the Buzz relay at `relay_url` as `keys`. `storage_keys`
    /// encrypt the two local databases; the caller decides where they live.
    pub async fn open(
        state_dir: &Path,
        keys: Keys,
        relay_url: &str,
        storage_keys: &StorageKeys,
    ) -> Result<Self> {
        std::fs::create_dir_all(state_dir)
            .with_context(|| format!("create {}", state_dir.display()))?;
        let storage = SqliteAccountStorage::open_encrypted(
            state_dir.join("mls.db"),
            &SqlCipherKey::raw(storage_keys.mls),
        )
        .map_err(|err| anyhow!("open MLS storage: {err}"))?;
        let index = MessageIndex::open(&state_dir.join("index.db"), &storage_keys.index)?;

        let mut components = default_group_components();
        components.insert(NOSTR_ROUTING_COMPONENT_ID);
        components.insert(BUZZ_CHANNEL_COMPONENT_ID);
        components.insert(BUZZ_MEMBER_ROLES_COMPONENT_ID);
        let mut engine = EngineBuilder::new(storage.clone())
            .identity(keys.public_key().to_bytes().to_vec())
            .account_identity_proof_signer(Arc::new(NostrProofSigner { keys: keys.clone() }))
            .supported_app_components(components)
            .peeler(Box::new(NostrMlsPeeler::new(
                Arc::new(OsEntropy),
                Arc::new(SystemWallClock),
            )))
            .build()
            .map_err(|err| anyhow!("build MLS engine: {err}"))?;
        engine
            .retire_non_current_key_packages()
            .map_err(|err| anyhow!("retire old KeyPackages: {err}"))?;
        engine
            .hydrate_all_stored_groups()
            .map_err(|err| anyhow!("load groups: {err}"))?;

        let sealer = NostrInboxSealer::new(Arc::new(keys.clone()), Arc::new(SystemWallClock));
        let relay = RelayConnection::connect(relay_url, &keys).await?;
        let mut client = Self {
            keys,
            engine,
            storage,
            sealer,
            relay,
            relay_url: relay_url.to_string(),
            index,
            state_dir: state_dir.to_path_buf(),
            convergence: HashSet::new(),
            inbox: Vec::new(),
            changes: Vec::new(),
        };
        // Events persisted but not yet acknowledged before a restart come
        // back from `build()`; project them now.
        client.pump().await?;
        Ok(client)
    }

    /// This account's public key.
    pub fn public_key(&self) -> PublicKey {
        self.keys.public_key()
    }

    /// The local message index (history and search).
    pub fn index(&self) -> &MessageIndex {
        &self.index
    }

    /// Groups this device belongs to.
    pub fn groups(&self) -> Result<Vec<KnownGroup>> {
        self.index.groups()
    }

    /// Take the membership changes (MLS-authenticated) seen since the last
    /// call: adds, removals, leaves, admin changes, disbanding.
    pub fn take_membership_changes(&mut self) -> Vec<MembershipChange> {
        std::mem::take(&mut self.changes)
    }

    /// Take the messages decrypted since the last call.
    pub fn take_received(&mut self) -> Vec<ReceivedMessage> {
        std::mem::take(&mut self.inbox)
    }

    /// Publish this account's inbox relay list (kind 10050) and a fresh
    /// KeyPackage (kind 30443) so others can invite it. Returns the
    /// KeyPackage event id.
    pub async fn publish_key_package(&mut self) -> Result<EventId> {
        let inbox = EventBuilder::new(Kind::Custom(KIND_INBOX_RELAYS), "")
            .tag(Tag::custom("relay", [self.relay_url.clone()]))
            .finalize(&self.keys)?;
        self.relay
            .publish(&inbox)
            .await
            .context("publish inbox relay list")?;

        let key_package = self
            .engine
            .fresh_key_package()
            .map_err(|err| anyhow!("make KeyPackage: {err}"))?;
        let metadata =
            key_package_metadata(&key_package).map_err(|err| anyhow!("KeyPackage: {err}"))?;
        let publication = NostrKeyPackagePublication {
            client_name: Some("buzz-e2ee".into()),
            account_id: self.member_id(),
            key_package: key_package.clone(),
            key_package_slot_id: self.key_package_slot()?,
            key_package_ref: metadata.key_package_ref_hex.clone(),
            mls_ciphersuite: format!("0x{:04x}", metadata.ciphersuite),
            mls_extensions: hex_ids(&metadata.mls_extensions),
            mls_proposals: hex_ids(&metadata.mls_proposals),
            app_components: hex_ids(
                &metadata
                    .app_components
                    .iter()
                    .copied()
                    .filter(|id| *id >= PRIVATE_USE_APP_COMPONENT_ID_START)
                    .collect::<Vec<_>>(),
            ),
            publish_endpoints: vec![TransportEndpoint(self.relay_url.clone())],
        };
        let unsigned = publication
            .to_event_at(Timestamp::now().as_secs())
            .map_err(|err| anyhow!("KeyPackage event: {err}"))?;
        let event = sign_transport_event(&unsigned, KIND_KEY_PACKAGE, &self.keys)?;
        if let Err(err) = self.relay.publish(&event).await {
            let _ = self.engine.delete_key_package(&key_package);
            return Err(err.context("publish KeyPackage"));
        }
        Ok(event.id)
    }

    /// Publish a KeyPackage unless this device published one recently, so
    /// the account stays invitable without a publish on every start.
    pub async fn ensure_key_package(&mut self) -> Result<()> {
        let now = Timestamp::now().as_secs();
        let last = self
            .index
            .get_value("key_package_published")?
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        if now.saturating_sub(last) < KEY_PACKAGE_REFRESH_SECS {
            return Ok(());
        }
        self.publish_key_package().await?;
        self.index
            .set_value("key_package_published", &now.to_string())
    }

    /// Whether `account` has published a KeyPackage, so it can be invited.
    pub async fn has_key_package(&self, account: &PublicKey) -> Result<bool> {
        let events = self
            .relay
            .query(vec![json!({
                "kinds": [KIND_KEY_PACKAGE],
                "authors": [account.to_hex()],
                "limit": 1,
            })])
            .await?;
        Ok(events.iter().any(|event| event.pubkey == *account))
    }

    /// Fetch and validate the newest KeyPackage `account` published.
    pub async fn fetch_key_package(&self, account: &PublicKey) -> Result<KeyPackage> {
        let events = self
            .relay
            .query(vec![json!({
                "kinds": [KIND_KEY_PACKAGE],
                "authors": [account.to_hex()],
                "limit": 20,
            })])
            .await?;
        let newest = events
            .into_iter()
            .filter(|event| event.pubkey == *account)
            .max_by_key(|event| event.created_at)
            .ok_or_else(|| anyhow!("{} has published no KeyPackage", account.to_hex()))?;
        parse_key_package(&newest)
    }

    /// Create an end-to-end encrypted Buzz channel named `name` with
    /// `members` (besides this account) and optional `roles` for some of
    /// them. Returns `(channel_id, group_id_hex)`.
    ///
    /// Order matters: the MLS group is made locally first, then the Buzz
    /// channel that will carry it (so the relay knows the routing id and the
    /// members), then the Welcomes.
    pub async fn create_channel(
        &mut self,
        name: &str,
        description: &str,
        members: &[PublicKey],
        roles: &MemberRoles,
        channel_type: ChannelType,
    ) -> Result<(String, String)> {
        let mut key_packages = Vec::with_capacity(members.len());
        for member in members {
            key_packages.push(self.fetch_key_package(member).await?);
        }
        let channel_id = uuid::Uuid::new_v4().to_string();
        let mut nostr_group_id = [0u8; 32];
        OsEntropy.fill_bytes(&mut nostr_group_id);
        let routing = NostrRoutingV1::new(nostr_group_id, vec![self.relay_url.clone()])
            .map_err(|err| anyhow!("routing: {err}"))?;
        let request = CreateGroupRequest {
            name: name.to_string(),
            description: String::new(),
            members: key_packages,
            required_features: Vec::new(),
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: encode_nostr_routing_v1(&routing).map_err(|err| anyhow!("{err}"))?,
            }],
            initial_admins: Vec::new(),
        };
        // Buzz's own components are optional state: members need not
        // advertise them, so other Marmot clients can still join.
        let optional = vec![
            AppComponentData {
                component_id: BUZZ_CHANNEL_COMPONENT_ID,
                data: channel_id.as_bytes().to_vec(),
            },
            AppComponentData {
                component_id: BUZZ_MEMBER_ROLES_COMPONENT_ID,
                data: roles.encode()?,
            },
        ];
        let (group_id, result) = self
            .engine
            .create_group_with_optional_app_components(request, optional)
            .map_err(|err| anyhow!("create MLS group: {err}"))?;
        let group_hex = hex::encode(group_id.as_slice());
        let nostr_hex = hex::encode(nostr_group_id);
        self.index.put_group(&KnownGroup {
            group_id: group_hex.clone(),
            nostr_group_id: nostr_hex.clone(),
            channel_id: Some(channel_id.clone()),
        })?;

        let mut create = EventBuilder::new(Kind::Custom(KIND_CREATE_GROUP), "").tags([
            Tag::custom("h", [channel_id.clone()]),
            Tag::custom("name", [name.to_string()]),
            Tag::custom("visibility", ["private"]),
            Tag::custom("channel_type", [channel_type.as_str()]),
            Tag::custom("marmot_group", [nostr_hex]),
        ]);
        if !description.is_empty() {
            create = create.tag(Tag::custom("about", [description.to_string()]));
        }
        for member in members {
            create = create.tag(Tag::custom("p", [member.to_hex()]));
        }
        self.relay
            .publish(&create.finalize(&self.keys)?)
            .await
            .context("create the Buzz channel")?;

        let SendResult::FoundingGroupCreated { welcomes } = result else {
            bail!("unexpected group creation result");
        };
        self.deliver_welcomes(&welcomes).await?;
        self.pump().await?;
        Ok((channel_id, group_hex))
    }

    /// Invite `members` to the channel carrying `group_hex`, optionally
    /// giving some of them a role (visible to every member).
    pub async fn invite(
        &mut self,
        group_hex: &str,
        members: &[PublicKey],
        roles: Option<&MemberRoles>,
    ) -> Result<()> {
        let group = self.group(group_hex)?;
        let group_id = group_id_from_hex(group_hex)?;
        let channel_id = group
            .channel_id
            .ok_or_else(|| anyhow!("this group's Buzz channel is unknown"))?;
        let mut key_packages = Vec::with_capacity(members.len());
        for member in members {
            key_packages.push(self.fetch_key_package(member).await?);
        }
        // Roles first, so the new members' Welcome already carries them.
        if let Some(roles) = roles {
            self.update_component(&group_id, BUZZ_MEMBER_ROLES_COMPONENT_ID, roles.encode()?)
                .await?;
        }
        // Channel membership before the commit, so the relay serves the
        // group's messages to the new members as soon as they join.
        for member in members {
            self.publish_membership(KIND_PUT_USER, &channel_id, member)
                .await?;
        }
        let result = self
            .engine
            .send(SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages,
                initial_admins: Vec::new(),
            })
            .map_err(|err| anyhow!("invite: {err}"))?;
        self.handle_send_result(result).await?;
        self.pump().await
    }

    /// Remove `members` from the MLS group only. The caller removes them
    /// from the Buzz channel afterwards, so nobody keeps keys after losing
    /// the channel.
    pub async fn remove_from_group(
        &mut self,
        group_hex: &str,
        members: &[PublicKey],
    ) -> Result<()> {
        self.group(group_hex)?;
        let result = self
            .engine
            .send(SendIntent::RemoveMembers {
                group_id: group_id_from_hex(group_hex)?,
                members: members.iter().map(member_id).collect(),
            })
            .map_err(|err| anyhow!("remove: {err}"))?;
        self.handle_send_result(result).await?;
        self.pump().await
    }

    /// Remove `members` from the group and then from its Buzz channel.
    pub async fn remove(&mut self, group_hex: &str, members: &[PublicKey]) -> Result<()> {
        let group = self.group(group_hex)?;
        let group_id = group_id_from_hex(group_hex)?;
        let result = self
            .engine
            .send(SendIntent::RemoveMembers {
                group_id,
                members: members.iter().map(member_id).collect(),
            })
            .map_err(|err| anyhow!("remove: {err}"))?;
        self.handle_send_result(result).await?;
        self.pump().await?;
        if let Some(channel_id) = group.channel_id {
            for member in members {
                self.publish_membership(KIND_REMOVE_USER, &channel_id, member)
                    .await?;
            }
        }
        Ok(())
    }

    /// Rotate this device's leaf key material in `group_hex` (forward
    /// secrecy / post-compromise security).
    pub async fn self_update(&mut self, group_hex: &str) -> Result<()> {
        let result = self
            .engine
            .send(SendIntent::SelfUpdate {
                group_id: group_id_from_hex(group_hex)?,
            })
            .map_err(|err| anyhow!("self-update: {err}"))?;
        self.handle_send_result(result).await?;
        self.pump().await
    }

    /// Send a chat message to `group_hex`. Returns the inner message id.
    pub async fn send_message(&mut self, group_hex: &str, text: &str) -> Result<String> {
        self.send_chat(group_hex, Timestamp::now().as_secs(), Vec::new(), text)
            .await
    }

    /// Send a chat message with the caller's inner `tags` and `created_at`,
    /// so the caller can know the inner id (the NIP-01 id of pubkey,
    /// created_at, kind 9, tags, content) before the send completes.
    pub async fn send_chat(
        &mut self,
        group_hex: &str,
        created_at: u64,
        tags: Vec<Vec<String>>,
        text: &str,
    ) -> Result<String> {
        self.send_app_event(
            group_hex,
            created_at,
            MARMOT_APP_EVENT_KIND_CHAT,
            tags,
            text,
        )
        .await
    }

    /// Send a chat message replying to the inner message `reply_to`.
    pub async fn send_reply(
        &mut self,
        group_hex: &str,
        reply_to: &str,
        text: &str,
    ) -> Result<String> {
        let tags = vec![vec![
            "e".into(),
            reply_to.into(),
            String::new(),
            "reply".into(),
        ]];
        self.send_chat(group_hex, Timestamp::now().as_secs(), tags, text)
            .await
    }

    async fn send_app_event(
        &mut self,
        group_hex: &str,
        created_at: u64,
        kind: u64,
        tags: Vec<Vec<String>>,
        text: &str,
    ) -> Result<String> {
        let group_id = group_id_from_hex(group_hex)?;
        let event = MarmotAppEvent::new(
            self.keys.public_key().to_hex(),
            created_at,
            kind,
            tags,
            text,
        );
        let payload = event.encode().map_err(|err| anyhow!("encode: {err}"))?;
        let result = self
            .engine
            .send(SendIntent::AppMessage {
                group_id,
                payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .map_err(|err| anyhow!("send: {err}"))?;
        self.handle_send_result(result).await?;
        // Our own message is not echoed back by the engine; index it here.
        self.index.insert(&StoredMessage {
            id: event.id.clone(),
            group_id: group_hex.to_string(),
            sender: event.pubkey.clone(),
            kind: kind as u32,
            created_at: event.created_at as i64,
            content: event.content.clone(),
            reply_to: reply_target(&event.tags),
            tags: event.tags.clone(),
        })?;
        self.pump().await?;
        Ok(event.id)
    }

    /// The roles recorded in `group_hex` (MLS-authenticated, set by admins).
    pub fn roles(&self, group_hex: &str) -> Result<MemberRoles> {
        let data = self
            .engine
            .app_component(
                &group_id_from_hex(group_hex)?,
                BUZZ_MEMBER_ROLES_COMPONENT_ID,
            )
            .map_err(|err| anyhow!("read roles: {err}"))?;
        data.map_or_else(
            || Ok(MemberRoles::default()),
            |data| MemberRoles::decode(&data),
        )
    }

    /// Current members of `group_hex` with their roles.
    pub fn members(&self, group_hex: &str) -> Result<Vec<(String, Option<Role>)>> {
        let roles = self.roles(group_hex)?;
        let members = self
            .engine
            .members(&group_id_from_hex(group_hex)?)
            .map_err(|err| anyhow!("members: {err}"))?;
        let mut accounts: Vec<String> = members
            .iter()
            .map(|member| hex::encode(member.id.as_slice()))
            .collect();
        accounts.sort();
        accounts.dedup();
        Ok(accounts
            .into_iter()
            .map(|account| {
                let role = roles.role_of(&account);
                (account, role)
            })
            .collect())
    }

    /// Fetch everything new from the relay (Welcomes for this account and
    /// messages of known groups), process it, and return the newly
    /// decrypted messages.
    pub async fn sync(&mut self) -> Result<Vec<ReceivedMessage>> {
        let now = Timestamp::now().as_secs();
        let last = self
            .index
            .get_value("last_sync")?
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let inbox = self
            .relay
            .query(vec![json!({
                "kinds": [KIND_GIFT_WRAP],
                "#p": [self.keys.public_key().to_hex()],
                "since": last.saturating_sub(GIFT_WRAP_LOOKBACK_SECS),
                "limit": SYNC_LIMIT,
            })])
            .await?;
        self.ingest_events(inbox).await?;
        // Groups joined just now are read from the beginning. One query for
        // all groups; if the relay refuses it (this account was taken out of
        // a channel), fall back to one query per group to find which.
        let groups = self.index.groups()?;
        let mut filters = Vec::with_capacity(groups.len());
        for group in &groups {
            filters.push(self.group_filter(group)?);
        }
        if !filters.is_empty() {
            match self.relay.query(filters).await {
                Ok(events) => self.ingest_events(events).await?,
                Err(err) if is_membership_refusal(&err) => {
                    for group in &groups {
                        match self.relay.query(vec![self.group_filter(group)?]).await {
                            Ok(events) => self.ingest_events(events).await?,
                            Err(err) if is_membership_refusal(&err) => {
                                // The channel no longer admits us: we were
                                // removed. Keep local history, stop syncing.
                                self.index.delete_group(&group.group_id)?;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                }
                Err(err) => return Err(err),
            }
            for group in &groups {
                self.index
                    .set_value(&format!("group_since:{}", group.group_id), &now.to_string())?;
            }
        }
        self.index.set_value("last_sync", &now.to_string())?;
        // A Welcome processed above may have added a group: read it too.
        if self.index.groups()?.len() > groups.len() {
            return Box::pin(self.sync()).await;
        }
        Ok(self.take_received())
    }

    /// Process events obtained outside the relay (e.g. copied from another
    /// member or a database dump) and return what decrypted. Signatures are
    /// checked; everything else is up to MDK, exactly as for relay events.
    /// Tests use this to show that holding ciphertext is not enough to read
    /// it without the matching MLS epoch keys.
    pub async fn import_events(&mut self, events: Vec<Event>) -> Result<Vec<ReceivedMessage>> {
        let verified = events
            .into_iter()
            .filter(|event| event.verify().is_ok())
            .collect();
        self.ingest_events(verified).await?;
        self.pump().await?;
        Ok(self.take_received())
    }

    /// Open the live subscription for this account's inbox and every
    /// known group. Call [`Self::sync`] after it, not before, so nothing
    /// published in between is missed; the engine drops the duplicates the
    /// overlap brings. Resubscribe when [`Self::group_count`] changes.
    pub async fn subscribe_live(&mut self) -> Result<(String, mpsc::Receiver<SubscriptionItem>)> {
        let live_since = Timestamp::now()
            .as_secs()
            .saturating_sub(GROUP_LOOKBACK_SECS);
        let groups = self.index.groups()?;
        let mut filters = vec![json!({
            "kinds": [KIND_GIFT_WRAP],
            "#p": [self.keys.public_key().to_hex()],
            "since": live_since.saturating_sub(GIFT_WRAP_LOOKBACK_SECS),
            "limit": 0,
        })];
        if !groups.is_empty() {
            filters.push(json!({
                "kinds": [KIND_GROUP_MESSAGE],
                "#h": groups.iter().map(|g| g.nostr_group_id.clone()).collect::<Vec<_>>(),
                "since": live_since,
                "limit": 0,
            }));
        }
        self.relay.subscribe(filters).await
    }

    /// Close a subscription from [`Self::subscribe_live`].
    pub async fn unsubscribe(&self, sub_id: &str) {
        self.relay.unsubscribe(sub_id).await;
    }

    /// Process one event from the live subscription.
    pub async fn ingest_live(&mut self, event: Event) -> Result<()> {
        self.ingest_events(vec![event]).await
    }

    /// Service what the engine has queued (auto-commits, proposals,
    /// convergence). Cheap when there is nothing to do.
    pub async fn pump_idle(&mut self) -> Result<()> {
        self.pump().await
    }

    /// How many groups this device belongs to.
    pub fn group_count(&self) -> Result<usize> {
        Ok(self.index.groups()?.len())
    }

    /// The group carried by the Buzz channel `channel_id`.
    pub fn group_for_channel(&self, channel_id: &str) -> Result<KnownGroup> {
        self.index
            .groups()?
            .into_iter()
            .find(|g| g.channel_id.as_deref() == Some(channel_id))
            .ok_or_else(|| anyhow!("this device holds no keys for channel {channel_id}"))
    }

    // ── internals ──────────────────────────────────────────────────────────

    fn group_filter(&self, group: &KnownGroup) -> Result<serde_json::Value> {
        let since = self
            .index
            .get_value(&format!("group_since:{}", group.group_id))?
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        Ok(json!({
            "kinds": [KIND_GROUP_MESSAGE],
            "#h": [group.nostr_group_id],
            "since": since.saturating_sub(GROUP_LOOKBACK_SECS),
            "limit": SYNC_LIMIT,
        }))
    }

    fn member_id(&self) -> MemberId {
        member_id(&self.keys.public_key())
    }

    fn group(&self, group_hex: &str) -> Result<KnownGroup> {
        self.index
            .groups()?
            .into_iter()
            .find(|g| g.group_id == group_hex)
            .ok_or_else(|| anyhow!("not a member of group {group_hex}"))
    }

    /// The device's KeyPackage slot id: 32 random bytes, hex, kept for the
    /// device's lifetime (`marmot/transports/nostr.md`, KeyPackage `d` tag).
    fn key_package_slot(&self) -> Result<String> {
        let path = self.state_dir.join("key_package_slot");
        if let Ok(slot) = std::fs::read_to_string(&path) {
            return Ok(slot.trim().to_string());
        }
        let mut bytes = [0u8; 32];
        OsEntropy.fill_bytes(&mut bytes);
        let slot = hex::encode(bytes);
        std::fs::write(&path, &slot)?;
        Ok(slot)
    }

    async fn update_component(
        &mut self,
        group_id: &GroupId,
        component_id: u16,
        data: Vec<u8>,
    ) -> Result<()> {
        let result = self
            .engine
            .send(SendIntent::UpdateAppComponents {
                group_id: group_id.clone(),
                updates: vec![AppComponentData { component_id, data }],
            })
            .map_err(|err| anyhow!("update group component: {err}"))?;
        self.handle_send_result(result).await?;
        self.pump().await
    }

    async fn publish_membership(
        &self,
        kind: u16,
        channel_id: &str,
        member: &PublicKey,
    ) -> Result<()> {
        let event = EventBuilder::new(Kind::Custom(kind), "")
            .tags([
                Tag::custom("h", [channel_id.to_string()]),
                Tag::custom("p", [member.to_hex()]),
            ])
            .finalize(&self.keys)?;
        self.relay
            .publish(&event)
            .await
            .context("update Buzz channel membership")
    }

    async fn ingest_events(&mut self, mut events: Vec<Event>) -> Result<()> {
        events.sort_by_key(|event| event.created_at);
        for event in events {
            // The relay connection already verified the signature.
            let message = match NostrTransportEvent::from_nostr_event(&event)
                .and_then(|e| e.to_transport_message())
            {
                Ok(message) => message,
                Err(_) => continue,
            };
            self.ingest(message).await?;
            self.pump().await?;
        }
        Ok(())
    }

    async fn ingest(&mut self, message: TransportMessage) -> Result<()> {
        let outcome = match self.engine.ingest(message.clone()) {
            Ok(outcome) => outcome,
            // One bad event must not stop the rest; the engine records it.
            Err(err) => {
                tracing::debug!(error = %err, "ingest refused an event");
                return Ok(());
            }
        };
        match outcome {
            IngestOutcome::InboxSealed => {
                let unsealed = self.sealer.unseal(&message).await;
                if let Err(err) = self.engine.ingest_unsealed(message, unsealed) {
                    tracing::debug!(error = %err, "could not open an inbox event");
                }
            }
            IngestOutcome::Buffered { group_id, .. } => {
                self.convergence.insert(group_id);
            }
            _ => {}
        }
        Ok(())
    }

    /// Service everything the engine has queued, the way MDK's session does
    /// after every operation.
    async fn pump(&mut self) -> Result<()> {
        let deadline = tokio::time::Instant::now() + MAX_CONVERGENCE_WAIT;
        for _ in 0..MAX_PUMP_ROUNDS {
            let mut progressed = false;
            let events = self.engine.drain_events();
            progressed |= !events.is_empty();
            self.handle_events(events)?;
            for auto in self.engine.drain_auto_publish() {
                progressed = true;
                self.publish_commit(auto.msg, auto.pending, auto.welcomes)
                    .await?;
            }
            for proposal in self.engine.drain_auto_proposals() {
                progressed = true;
                self.publish_group_message(&proposal).await?;
            }
            self.convergence
                .extend(self.engine.drain_pending_convergence_groups());

            let mut wait: Option<u64> = None;
            for group_id in self.convergence.clone() {
                match self
                    .engine
                    .prepare_convergence_cutoff_delay_ms(&group_id)
                    .map_err(|err| anyhow!("convergence: {err}"))?
                {
                    Some(0) => {
                        progressed = true;
                        let results = self
                            .engine
                            .advance_convergence(&group_id)
                            .map_err(|err| anyhow!("convergence: {err}"))?;
                        for result in results {
                            Box::pin(self.handle_send_result(result)).await?;
                        }
                    }
                    Some(ms) => wait = Some(wait.map_or(ms, |w| w.min(ms))),
                    None => {
                        self.convergence.remove(&group_id);
                    }
                }
            }
            if progressed {
                continue;
            }
            match wait {
                Some(ms) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(ms.min(1_000))).await;
                }
                _ => return Ok(()),
            }
        }
        Ok(())
    }

    fn handle_events(&mut self, events: Vec<GroupEvent>) -> Result<()> {
        let mut acknowledged = Vec::new();
        for event in events {
            match event {
                GroupEvent::MessageReceived {
                    group_id,
                    message_id,
                    sender,
                    payload,
                    ..
                } => {
                    if let Ok(app) = MarmotAppEvent::decode(&payload) {
                        let message = StoredMessage {
                            id: app.id.clone(),
                            group_id: hex::encode(group_id.as_slice()),
                            // MLS-authenticated sender; MDK checked the inner
                            // pubkey matches it.
                            sender: hex::encode(sender.as_slice()),
                            kind: app.kind as u32,
                            created_at: app.created_at as i64,
                            reply_to: reply_target(&app.tags),
                            tags: app.tags,
                            content: app.content,
                        };
                        if self.index.insert(&message)? {
                            self.inbox.push(message);
                        }
                    }
                    acknowledged.push(message_id);
                }
                GroupEvent::GroupJoined {
                    group_id,
                    via_welcome,
                    ..
                } => {
                    self.record_group(&group_id)?;
                    acknowledged.push(via_welcome);
                }
                // This device was removed or left: stop following the
                // group. Its decrypted history stays in the index.
                GroupEvent::LocalGroupCopyTerminated { group_id, .. } => {
                    self.index.delete_group(&hex::encode(group_id.as_slice()))?;
                }
                GroupEvent::EpochChanged { group_id, .. } => {
                    // Routing may rotate with a commit; follow it. A commit
                    // that removed this device leaves no context to read:
                    // stop following the group and keep its history.
                    let group_hex = hex::encode(group_id.as_slice());
                    if self.group(&group_hex).is_ok() && self.record_group(&group_id).is_err() {
                        self.index.delete_group(&group_hex)?;
                    }
                }
                GroupEvent::GroupStateChanged {
                    group_id,
                    epoch,
                    actor,
                    change,
                    ..
                } => {
                    use cgka_traits::engine::GroupStateChange;
                    let group_hex = hex::encode(group_id.as_slice());
                    let (what, member) = match &change {
                        GroupStateChange::MemberAdded { member } => ("member_added", Some(member)),
                        GroupStateChange::MemberRemoved { member } => {
                            ("member_removed", Some(member))
                        }
                        GroupStateChange::MemberLeft { member } => ("member_left", Some(member)),
                        GroupStateChange::AdminAdded { member } => ("admin_added", Some(member)),
                        GroupStateChange::AdminRemoved { member } => {
                            ("admin_removed", Some(member))
                        }
                        GroupStateChange::GroupDisbanded => ("group_disbanded", None),
                        _ => ("other", None),
                    };
                    if what != "other" {
                        self.changes.push(MembershipChange {
                            group_id: group_hex.clone(),
                            epoch: epoch.0,
                            change: what.to_string(),
                            member: member.map(|m| hex::encode(m.as_slice())),
                            actor: actor.map(|a| hex::encode(a.as_slice())),
                        });
                    }
                    if let GroupStateChange::MemberRemoved { member }
                    | GroupStateChange::MemberLeft { member } = change
                        && member == self.member_id()
                    {
                        self.index.delete_group(&group_hex)?;
                    }
                }
                _ => {}
            }
        }
        if !acknowledged.is_empty() {
            self.storage
                .delete_pending_application_events(&acknowledged)
                .map_err(|err| anyhow!("acknowledge events: {err}"))?;
        }
        Ok(())
    }

    fn record_group(&self, group_id: &GroupId) -> Result<()> {
        let nostr_group_id = self
            .engine
            .group_context(group_id)
            .map_err(|err| anyhow!("group context: {err}"))?
            .transport_group_id()
            .ok_or_else(|| anyhow!("group has no routing id"))?;
        let channel_id = self
            .engine
            .app_component(group_id, BUZZ_CHANNEL_COMPONENT_ID)
            .map_err(|err| anyhow!("read channel: {err}"))?
            .and_then(|data| String::from_utf8(data).ok());
        self.index.put_group(&KnownGroup {
            group_id: hex::encode(group_id.as_slice()),
            nostr_group_id: hex::encode(nostr_group_id),
            channel_id,
        })
    }

    async fn handle_send_result(&mut self, result: SendResult) -> Result<()> {
        match result {
            SendResult::ApplicationMessage { msg, .. } => {
                self.publish_group_message(&msg).await?;
                // A message that waited in the queue is confirmed by its id.
                if let Some((_, intent_id)) =
                    self.engine.regenerated_queued_intent_for_message(&msg.id)
                {
                    self.engine
                        .confirm_queued_outbound_intent(&intent_id)
                        .map_err(|err| anyhow!("confirm queued message: {err}"))?;
                }
            }
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => self.publish_commit(msg, pending, welcomes).await?,
            SendResult::Proposal { msg } => self.publish_group_message(&msg).await?,
            SendResult::FoundingGroupCreated { welcomes } => {
                self.deliver_welcomes(&welcomes).await?;
            }
            SendResult::Queued { group_id, .. } => {
                self.convergence.insert(group_id);
            }
            SendResult::NoChange { .. }
            | SendResult::DisbandRequested { .. }
            | SendResult::LeaveRequested { .. }
            | SendResult::GroupCreated { .. } => {}
        }
        Ok(())
    }

    /// Publish a commit, confirm it, then deliver its Welcomes: the order
    /// the spec requires (`marmot/transports/nostr.md`: a Welcome goes out
    /// only after its Commit is accepted). The Welcomes are sealed and bound
    /// first, as MDK expects: confirming the commit is what makes them owed.
    async fn publish_commit(
        &mut self,
        msg: TransportMessage,
        pending: PendingStateRef,
        welcomes: Vec<OutboundWelcome>,
    ) -> Result<()> {
        let sealed = match self.seal_and_bind(&welcomes).await {
            Ok(sealed) => sealed,
            Err(err) => {
                self.engine
                    .publish_failed(pending)
                    .map_err(|e| anyhow!("roll back commit: {e}"))?;
                return Err(err);
            }
        };
        if let Err(err) = self.publish_group_message(&msg).await {
            self.engine
                .publish_failed(pending)
                .map_err(|e| anyhow!("roll back commit: {e}"))?;
            return Err(err);
        }
        self.engine
            .confirm_published(pending)
            .map_err(|err| anyhow!("confirm commit: {err}"))?;
        self.publish_welcomes(&sealed).await
    }

    /// Seal and deliver Welcomes that are owed now (a founding create's).
    async fn deliver_welcomes(&mut self, welcomes: &[OutboundWelcome]) -> Result<()> {
        let sealed = self.seal_and_bind(welcomes).await?;
        self.publish_welcomes(&sealed).await
    }

    /// Gift-wrap each Welcome (MDK's NIP-59 sealer) and record the sealed
    /// copy against the engine's row for it.
    async fn seal_and_bind(
        &mut self,
        welcomes: &[OutboundWelcome],
    ) -> Result<Vec<TransportMessage>> {
        let mut sealed = Vec::with_capacity(welcomes.len());
        for welcome in welcomes {
            let message = self
                .sealer
                .seal_welcome(welcome)
                .await
                .map_err(|err| anyhow!("seal Welcome: {err}"))?;
            sealed.push(SealedWelcome {
                local_id: welcome.local_id.clone(),
                message,
                rewrap_material: None,
            });
        }
        if !sealed.is_empty() {
            self.engine
                .bind_sealed_welcomes(&sealed, None)
                .map_err(|err| anyhow!("record Welcomes: {err}"))?;
        }
        Ok(sealed.into_iter().map(|s| s.message).collect())
    }

    async fn publish_welcomes(&mut self, sealed: &[TransportMessage]) -> Result<()> {
        for message in sealed {
            self.publish_group_message(message).await?;
            self.engine
                .mark_sent_welcome_delivered(&message.id)
                .map_err(|err| anyhow!("record Welcome delivery: {err}"))?;
        }
        Ok(())
    }

    /// Publish an engine-made transport message (kind 445 or 1059) as is.
    async fn publish_group_message(&self, msg: &TransportMessage) -> Result<()> {
        let event = NostrTransportEvent::from_transport_message(msg)
            .and_then(|e| e.to_verified_nostr_event())
            .map_err(|err| anyhow!("transport event: {err}"))?;
        self.relay.publish(&event).await
    }
}

/// The message a chat event replies to: its `e` tag marked `reply`, else
/// its last `e` tag (NIP-10).
fn reply_target(tags: &[Vec<String>]) -> Option<String> {
    let e_tags: Vec<&Vec<String>> = tags
        .iter()
        .filter(|tag| tag.first().map(String::as_str) == Some("e") && tag.len() >= 2)
        .collect();
    e_tags
        .iter()
        .find(|tag| tag.get(3).map(String::as_str) == Some("reply"))
        .or(e_tags.last())
        .map(|tag| tag[1].clone())
}

/// Whether the relay refused a read because this account is not a member
/// of the channel (Buzz's `restricted: not a channel member`).
fn is_membership_refusal(err: &anyhow::Error) -> bool {
    err.to_string().contains("not a channel member")
}

/// The MDK member id of a Nostr account: its 32-byte x-only public key.
pub fn member_id(account: &PublicKey) -> MemberId {
    MemberId::new(account.to_bytes().to_vec())
}

fn group_id_from_hex(group_hex: &str) -> Result<GroupId> {
    Ok(GroupId::new(
        hex::decode(group_hex).context("group id is not hex")?,
    ))
}

fn hex_ids(ids: &[u16]) -> Vec<String> {
    ids.iter().map(|id| format!("0x{id:04x}")).collect()
}

/// Sign an MDK-built unsigned transport event with the account key.
fn sign_transport_event(unsigned: &NostrTransportEvent, kind: u16, keys: &Keys) -> Result<Event> {
    let tags = unsigned
        .tags
        .iter()
        .cloned()
        .map(Tag::parse)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(
        EventBuilder::new(Kind::Custom(kind), unsigned.content.clone())
            .tags(tags)
            .custom_created_at(Timestamp::from_secs(unsigned.created_at))
            .finalize(keys)?,
    )
}

/// Parse and validate a fetched kind-30443 KeyPackage event
/// (`nostr-directory` `published_records.rs` does the same checks).
fn parse_key_package(event: &Event) -> Result<KeyPackage> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(event.content.as_bytes())
        .context("KeyPackage content is not base64")?;
    let key_package =
        KeyPackage::with_source_event_id(bytes, MessageId::new(event.id.to_bytes().to_vec()))
            .with_protocol_profile(ProtocolProfile::Current);
    let metadata =
        key_package_metadata(&key_package).map_err(|err| anyhow!("bad KeyPackage: {err}"))?;
    if metadata.credential_identity_hex != event.pubkey.to_hex() {
        bail!("KeyPackage credential does not match its author");
    }
    let tag_ref = event
        .tags
        .iter()
        .map(|tag| tag.as_slice())
        .find(|tag| tag.first().map(String::as_str) == Some("i"))
        .and_then(|tag| tag.get(1).cloned());
    if tag_ref.as_deref() != Some(metadata.key_package_ref_hex.as_str()) {
        bail!("KeyPackage `i` tag does not match its reference");
    }
    Ok(key_package)
}

/// Read a 32-byte local secret from `path`, creating it with fresh OS
/// entropy (and owner-only permissions) on first use.
///
/// Used by [`StorageKeys::in_files`].
fn load_or_create_secret(path: &Path) -> Result<[u8; 32]> {
    if let Ok(existing) = std::fs::read(path) {
        return existing
            .try_into()
            .map_err(|_| anyhow!("{} is not a 32-byte key", path.display()));
    }
    let mut secret = [0u8; 32];
    OsEntropy.fill_bytes(&mut secret);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    use std::io::Write as _;
    options
        .open(path)
        .and_then(|mut file| file.write_all(&secret))
        .with_context(|| format!("write {}", path.display()))?;
    Ok(secret)
}
