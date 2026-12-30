//! One long-running end-to-end encryption session per signed-in account.
//!
//! [`Session::start`] spawns a thread that owns a [`MarmotClient`], keeps
//! it connected and subscribed, and reports what it decrypts. The host talks
//! to it with [`Command`]s. MDK's engine is single-owner, so commands and
//! relay events are handled one at a time on that thread.
//!
//! Nothing here logs message content or keys.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use nostr::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::client::{ChannelType, MarmotClient, MembershipChange, StorageKeys};
use crate::index::StoredMessage;
use crate::relay::SubscriptionItem;
use crate::roles::MemberRoles;

/// Shortest and longest wait before reconnecting after a failure. Every
/// client reconnects at once after a relay restart, so the wait is spread.
const RECONNECT_MIN: Duration = Duration::from_secs(2);
const RECONNECT_MAX: Duration = Duration::from_secs(120);
/// How often the engine is serviced while nothing arrives.
const IDLE_PUMP: Duration = Duration::from_secs(1);
/// Most messages one history or search request returns.
const MAX_PAGE: usize = 500;

/// What a session needs to run.
pub struct SessionConfig {
    /// Directory of this account's MLS state and message index.
    pub state_dir: PathBuf,
    /// The account's Nostr secret key.
    pub secret_key: [u8; 32],
    /// Relay WebSocket URL.
    pub relay_url: String,
    /// Keys of the two local databases.
    pub storage_keys: StorageKeys,
}

/// A request to the session. Channels are named by their Buzz channel id.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Command {
    /// The encrypted channels this device holds keys for.
    Channels,
    /// Create an encrypted channel and invite `members` (hex public keys).
    #[serde(rename_all = "camelCase")]
    Create {
        /// Ignored for a direct message, which is named by its size.
        #[serde(default)]
        name: String,
        #[serde(default)]
        description: String,
        #[serde(default)]
        members: Vec<String>,
        /// `dm` creates a direct message of `members`.
        #[serde(default)]
        channel_type: ChannelType,
    },
    /// Which of `accounts` can be invited (have published a KeyPackage).
    Invitable { accounts: Vec<String> },
    /// Invite accounts to a channel.
    #[serde(rename_all = "camelCase")]
    Invite {
        channel_id: String,
        members: Vec<String>,
    },
    /// Remove accounts from a channel's MLS group. The caller removes them
    /// from the Buzz channel next.
    #[serde(rename_all = "camelCase")]
    Remove {
        channel_id: String,
        members: Vec<String>,
    },
    /// Send a chat message. Its id is the NIP-01 id of the account, the
    /// given `created_at`, kind 9, `tags` and `text`.
    #[serde(rename_all = "camelCase")]
    Send {
        channel_id: String,
        text: String,
        #[serde(default)]
        tags: Vec<Vec<String>>,
        created_at: u64,
    },
    /// This device's decrypted history of a channel, oldest first.
    #[serde(rename_all = "camelCase")]
    History {
        channel_id: String,
        #[serde(default)]
        limit: Option<usize>,
    },
    /// MLS members of a channel with their visible roles.
    #[serde(rename_all = "camelCase")]
    Members { channel_id: String },
    /// Search this device's decrypted messages.
    Search {
        query: String,
        #[serde(default)]
        limit: Option<usize>,
    },
}

/// A decrypted message, addressed by its Buzz channel.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelMessage {
    /// Buzz channel id.
    pub channel_id: String,
    /// Inner event id, hex.
    pub id: String,
    /// MLS-authenticated sender, hex public key.
    pub sender: String,
    /// Inner event kind (9 for chat).
    pub kind: u32,
    /// Unix seconds.
    pub created_at: i64,
    /// Plaintext.
    pub content: String,
    /// The inner event's tags.
    pub tags: Vec<Vec<String>>,
}

/// What a session reports to the host.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionEvent {
    /// The session is connected and caught up.
    Ready,
    /// The session lost the relay or could not start; it will retry.
    Offline { reason: String },
    /// The relay does not accept Marmot events; the session stays idle.
    Unsupported,
    /// A newly decrypted message.
    Message { message: ChannelMessage },
    /// An MLS-authenticated membership change.
    #[serde(rename_all = "camelCase")]
    Membership {
        channel_id: Option<String>,
        change: MembershipChange,
    },
    /// The set of encrypted channels changed (joined, created, removed).
    Channels { channels: Vec<String> },
}

type Reply = oneshot::Sender<Result<Value, String>>;

/// Handle to a running session. Dropping it stops the session.
pub struct Session {
    commands: mpsc::UnboundedSender<(Command, Reply)>,
}

impl Session {
    /// Start a session on its own thread. `on_event` is called from that
    /// thread and must not block.
    pub fn start(
        config: SessionConfig,
        on_event: impl Fn(SessionEvent) + Send + 'static,
    ) -> Result<Self> {
        let (commands, rx) = mpsc::unbounded_channel();
        std::thread::Builder::new()
            .name("buzz-e2ee".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(err) => {
                        on_event(SessionEvent::Offline {
                            reason: format!("start runtime: {err}"),
                        });
                        return;
                    }
                };
                runtime.block_on(run(config, rx, on_event));
            })
            .context("start the encryption session")?;
        Ok(Self { commands })
    }

    /// Run `command` and wait for its result.
    pub async fn request(&self, command: Command) -> Result<Value, String> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send((command, tx))
            .map_err(|_| "the encryption session has stopped".to_string())?;
        rx.await
            .map_err(|_| "the encryption session has stopped".to_string())?
    }
}

async fn run(
    config: SessionConfig,
    mut commands: mpsc::UnboundedReceiver<(Command, Reply)>,
    on_event: impl Fn(SessionEvent),
) {
    let mut wait = RECONNECT_MIN;
    loop {
        let started = tokio::time::Instant::now();
        let outcome = connected(&config, &mut commands, &on_event).await;
        let Err(err) = outcome else { return };
        // A relay without Marmot refuses the KeyPackage as an unknown kind.
        // Asking again would only add load, so wait for the host to stop us.
        if format!("{err:#}").contains("unknown event kind") {
            on_event(SessionEvent::Unsupported);
            while let Some((_, reply)) = commands.recv().await {
                let _ = reply.send(Err(
                    "this relay does not support encrypted channels".to_string()
                ));
            }
            return;
        }
        on_event(SessionEvent::Offline {
            reason: format!("{err:#}"),
        });
        // A connection that held for a while earns a fresh backoff.
        if started.elapsed() > RECONNECT_MAX {
            wait = RECONNECT_MIN;
        }
        let pause = wait + jitter(wait);
        wait = (wait * 2).min(RECONNECT_MAX);
        let sleep = tokio::time::sleep(pause);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => break,
                command = commands.recv() => match command {
                    Some((_, reply)) => {
                        let _ = reply.send(Err(format!("encryption is offline: {err:#}")));
                    }
                    None => return,
                },
            }
        }
    }
}

/// Up to half of `base`, from OS entropy.
fn jitter(base: Duration) -> Duration {
    use cgka_traits::{EntropySource as _, OsEntropy};
    let mut bytes = [0u8; 2];
    OsEntropy.fill_bytes(&mut bytes);
    base.mul_f64(f64::from(u16::from_le_bytes(bytes)) / f64::from(u16::MAX) / 2.0)
}

/// Run until the host drops the session (`Ok`) or something fails (`Err`).
async fn connected(
    config: &SessionConfig,
    commands: &mut mpsc::UnboundedReceiver<(Command, Reply)>,
    on_event: &impl Fn(SessionEvent),
) -> Result<()> {
    let keys = Keys::new(SecretKey::from_slice(&config.secret_key)?);
    let mut client = MarmotClient::open(
        &config.state_dir,
        keys,
        &config.relay_url,
        &config.storage_keys,
    )
    .await?;
    client.ensure_key_package().await?;
    let mut known = channel_ids(&client)?;
    on_event(SessionEvent::Channels {
        channels: known.clone(),
    });
    loop {
        // Subscribe, then catch up: the overlap loses nothing.
        let (sub_id, mut live) = client.subscribe_live().await?;
        let caught_up = client.sync().await?;
        report(&mut client, caught_up, &mut known, on_event)?;
        on_event(SessionEvent::Ready);
        let group_count = client.group_count()?;
        loop {
            tokio::select! {
                command = commands.recv() => {
                    let Some((command, reply)) = command else {
                        client.unsubscribe(&sub_id).await;
                        return Ok(());
                    };
                    let result = handle(&mut client, command).await;
                    let _ = reply.send(result.map_err(|err| format!("{err:#}")));
                }
                item = live.recv() => match item {
                    Some(SubscriptionItem::Event(event)) => client.ingest_live(*event).await?,
                    Some(SubscriptionItem::Eose) => client.pump_idle().await?,
                    Some(SubscriptionItem::Closed(reason)) => {
                        bail!("relay closed the subscription: {reason}")
                    }
                    None => bail!("relay connection closed"),
                },
                () = tokio::time::sleep(IDLE_PUMP) => client.pump_idle().await?,
            }
            let received = client.take_received();
            report(&mut client, received, &mut known, on_event)?;
            // Joined or left a group: resubscribe with the new set.
            if client.group_count()? != group_count {
                client.unsubscribe(&sub_id).await;
                break;
            }
        }
    }
}

fn channel_ids(client: &MarmotClient) -> Result<Vec<String>> {
    let mut ids: Vec<String> = client
        .groups()?
        .into_iter()
        .filter_map(|group| group.channel_id)
        .collect();
    ids.sort();
    Ok(ids)
}

fn channel_of(client: &MarmotClient, group_id: &str) -> Result<Option<String>> {
    Ok(client
        .groups()?
        .into_iter()
        .find(|group| group.group_id == group_id)
        .and_then(|group| group.channel_id))
}

/// Hand new messages and membership changes to the host.
fn report(
    client: &mut MarmotClient,
    messages: Vec<StoredMessage>,
    known: &mut Vec<String>,
    on_event: &impl Fn(SessionEvent),
) -> Result<()> {
    let now = channel_ids(client)?;
    if now != *known {
        *known = now.clone();
        on_event(SessionEvent::Channels { channels: now });
    }
    for change in client.take_membership_changes() {
        on_event(SessionEvent::Membership {
            channel_id: channel_of(client, &change.group_id)?,
            change,
        });
    }
    for message in messages {
        if let Some(channel_id) = channel_of(client, &message.group_id)? {
            on_event(SessionEvent::Message {
                message: channel_message(channel_id, message),
            });
        }
    }
    Ok(())
}

fn channel_message(channel_id: String, message: StoredMessage) -> ChannelMessage {
    ChannelMessage {
        channel_id,
        id: message.id,
        sender: message.sender,
        kind: message.kind,
        created_at: message.created_at,
        content: message.content,
        tags: message.tags,
    }
}

fn parse_accounts(accounts: &[String]) -> Result<Vec<PublicKey>> {
    accounts
        .iter()
        .map(|account| PublicKey::from_hex(account).map_err(|_| anyhow!("bad public key")))
        .collect()
}

async fn handle(client: &mut MarmotClient, command: Command) -> Result<Value> {
    match command {
        Command::Channels => Ok(json!(channel_ids(client)?)),
        Command::Create {
            name,
            description,
            members,
            channel_type,
        } => {
            let members = parse_accounts(&members)?;
            if channel_type == ChannelType::Dm && members.is_empty() {
                bail!("a direct message needs someone to message");
            }
            // The names the relay gives the DMs it opens itself.
            let name = match (channel_type, members.len()) {
                (ChannelType::Dm, 1) => "DM".to_string(),
                (ChannelType::Dm, count) => format!("Group DM ({})", count + 1),
                (ChannelType::Stream, _) => name,
            };
            let (channel_id, _) = client
                .create_channel(
                    &name,
                    &description,
                    &members,
                    &MemberRoles::default(),
                    channel_type,
                )
                .await?;
            Ok(json!({ "channelId": channel_id }))
        }
        Command::Invitable { accounts } => {
            let mut invitable = Vec::new();
            for account in parse_accounts(&accounts)? {
                if client.has_key_package(&account).await? {
                    invitable.push(account.to_hex());
                }
            }
            Ok(json!(invitable))
        }
        Command::Invite {
            channel_id,
            members,
        } => {
            let group = client.group_for_channel(&channel_id)?;
            client
                .invite(&group.group_id, &parse_accounts(&members)?, None)
                .await?;
            Ok(Value::Null)
        }
        Command::Remove {
            channel_id,
            members,
        } => {
            let group = client.group_for_channel(&channel_id)?;
            client
                .remove_from_group(&group.group_id, &parse_accounts(&members)?)
                .await?;
            Ok(Value::Null)
        }
        Command::Send {
            channel_id,
            text,
            tags,
            created_at,
        } => {
            if tags.iter().any(|tag| tag.is_empty()) || tags.len() > 64 {
                bail!("invalid message tags");
            }
            let group = client.group_for_channel(&channel_id)?;
            let id = client
                .send_chat(&group.group_id, created_at, tags, &text)
                .await?;
            Ok(json!({ "id": id }))
        }
        Command::History { channel_id, limit } => {
            let group = client.group_for_channel(&channel_id)?;
            let messages: Vec<ChannelMessage> = client
                .index()
                .history(&group.group_id, limit.unwrap_or(MAX_PAGE).min(MAX_PAGE))?
                .into_iter()
                .map(|message| channel_message(channel_id.clone(), message))
                .collect();
            Ok(serde_json::to_value(messages)?)
        }
        Command::Members { channel_id } => {
            let group = client.group_for_channel(&channel_id)?;
            let members: Vec<Value> = client
                .members(&group.group_id)?
                .into_iter()
                .map(|(pubkey, role)| json!({ "pubkey": pubkey, "role": role }))
                .collect();
            Ok(json!(members))
        }
        Command::Search { query, limit } => {
            let mut hits = Vec::new();
            for message in client
                .index()
                .search(&query, limit.unwrap_or(50).min(MAX_PAGE))?
            {
                if let Some(channel_id) = channel_of(client, &message.group_id)? {
                    hits.push(channel_message(channel_id, message));
                }
            }
            Ok(serde_json::to_value(hits)?)
        }
    }
}
