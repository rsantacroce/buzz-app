//! Two devices against a real relay with Marmot enabled
//! (`BUZZ_MARMOT_ENABLED=true`). Skipped unless `BUZZ_E2EE_TEST_RELAY` names
//! its WebSocket URL, for example `ws://localhost:3300`. Each run starts from
//! empty device state, so reused accounts behave like new devices.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use buzz_e2ee::{Command, Session, SessionConfig, SessionEvent, StorageKeys};
use nostr::prelude::*;
use serde_json::{Value, json};

struct Device {
    session: Session,
    events: Receiver<SessionEvent>,
    pubkey: String,
    secret: [u8; 32],
    dir: PathBuf,
}

fn start(relay: &str, dir: PathBuf, secret: [u8; 32]) -> Device {
    let keys = Keys::new(SecretKey::from_slice(&secret).unwrap());
    let (tx, events) = channel();
    let session = Session::start(
        SessionConfig {
            storage_keys: StorageKeys::in_files(&dir).unwrap(),
            state_dir: dir.clone(),
            secret_key: secret,
            relay_url: relay.to_string(),
        },
        move |event| {
            let _ = tx.send(event);
        },
    )
    .unwrap();
    Device {
        session,
        events,
        pubkey: keys.public_key().to_hex(),
        secret,
        dir,
    }
}

fn device(relay: &str, root: &std::path::Path, name: &str) -> Device {
    let secret = Keys::generate().secret_key().to_secret_bytes();
    start(relay, root.join(name), secret)
}

impl Device {
    /// The first event `matches` accepts, within 30 s.
    fn wait<T>(&self, what: &str, matches: impl Fn(&SessionEvent) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let event = self
                .events
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
            if let SessionEvent::Offline { reason } = &event {
                eprintln!("{what}: offline: {reason}");
            }
            if let Some(found) = matches(&event) {
                return found;
            }
        }
    }

    async fn request(&self, command: Value) -> Value {
        let command: Command = serde_json::from_value(command).unwrap();
        self.session.request(command).await.unwrap()
    }
}

fn now() -> u64 {
    Timestamp::now().as_secs()
}

#[tokio::test]
async fn two_devices_exchange_encrypted_messages() {
    let Ok(relay) = std::env::var("BUZZ_E2EE_TEST_RELAY") else {
        eprintln!("skipped: set BUZZ_E2EE_TEST_RELAY to run");
        return;
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let root = std::env::temp_dir().join(format!("buzz-e2ee-live-{}", uuid::Uuid::new_v4()));
    // A relay that admits members only needs accounts it already knows:
    // `BUZZ_E2EE_TEST_KEYS` holds two hex secret keys, comma separated.
    let (alice, bob) = match std::env::var("BUZZ_E2EE_TEST_KEYS") {
        Ok(keys) => {
            let mut keys = keys.trim().split(',').map(|key| {
                SecretKey::from_hex(key.trim())
                    .expect("BUZZ_E2EE_TEST_KEYS holds hex secret keys")
                    .to_secret_bytes()
            });
            let (a, b) = (keys.next().unwrap(), keys.next().expect("two keys"));
            (
                start(&relay, root.join("alice"), a),
                start(&relay, root.join("bob"), b),
            )
        }
        Err(_) => (device(&relay, &root, "alice"), device(&relay, &root, "bob")),
    };
    let ready = |event: &SessionEvent| matches!(event, SessionEvent::Ready).then_some(());
    alice.wait("alice ready", ready);
    bob.wait("bob ready", ready);

    let created = alice
        .request(json!({ "type": "create", "name": "live-test", "members": [] }))
        .await;
    let channel = created["channelId"].as_str().unwrap().to_string();

    // Someone who never opened an encrypted client cannot be invited.
    let stranger = Keys::generate().public_key().to_hex();
    let invitable = alice
        .request(json!({ "type": "invitable", "accounts": [bob.pubkey, stranger] }))
        .await;
    assert_eq!(invitable, json!([bob.pubkey]));

    alice
        .request(json!({ "type": "invite", "channelId": channel, "members": [bob.pubkey] }))
        .await;
    bob.wait("bob joins", |event| match event {
        SessionEvent::Channels { channels } if channels.contains(&channel) => Some(()),
        _ => None,
    });

    let tags = json!([["p", bob.pubkey]]);
    let sent = alice
        .request(json!({
            "type": "send", "channelId": channel, "text": "hello bob",
            "tags": tags, "createdAt": now(),
        }))
        .await;
    let received = bob.wait("bob's message", |event| match event {
        SessionEvent::Message { message } => Some(message.clone()),
        _ => None,
    });
    assert_eq!(received.id, sent["id"].as_str().unwrap());
    assert_eq!(received.content, "hello bob");
    assert_eq!(received.sender, alice.pubkey);
    assert_eq!(received.channel_id, channel);
    assert_eq!(json!(received.tags), tags);

    bob.request(json!({
        "type": "send", "channelId": channel, "text": "hello alice",
        "tags": [], "createdAt": now(),
    }))
    .await;
    let reply = alice.wait("alice's message", |event| match event {
        SessionEvent::Message { message } => Some(message.clone()),
        _ => None,
    });
    assert_eq!(reply.content, "hello alice");
    assert_eq!(reply.sender, bob.pubkey);

    // History survives a restart, from the device's own index.
    let Device {
        session,
        secret,
        dir,
        ..
    } = alice;
    drop(session);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let alice = start(&relay, dir, secret);
    alice.wait("alice ready again", ready);
    let history = alice
        .request(json!({ "type": "history", "channelId": channel }))
        .await;
    let texts: Vec<&str> = history
        .as_array()
        .unwrap()
        .iter()
        .map(|message| message["content"].as_str().unwrap())
        .collect();
    assert_eq!(texts, ["hello bob", "hello alice"]);

    // A direct message adds its people when it is created.
    let dm = alice
        .request(json!({
            "type": "create", "members": [bob.pubkey], "channelType": "dm",
        }))
        .await["channelId"]
        .as_str()
        .unwrap()
        .to_string();
    bob.wait("bob in the DM", |event| match event {
        SessionEvent::Channels { channels } if channels.contains(&dm) => Some(()),
        _ => None,
    });
    alice
        .request(json!({
            "type": "send", "channelId": dm, "text": "just us",
            "tags": [], "createdAt": now(),
        }))
        .await;
    let private = bob.wait("bob's direct message", |event| match event {
        SessionEvent::Message { message } if message.channel_id == dm => Some(message.clone()),
        _ => None,
    });
    assert_eq!(private.content, "just us");

    // Removal takes bob's keys: he drops the channel and reads nothing more.
    alice
        .request(json!({ "type": "remove", "channelId": channel, "members": [bob.pubkey] }))
        .await;
    bob.wait("bob removed", |event| match event {
        SessionEvent::Channels { channels } if !channels.contains(&channel) => Some(()),
        _ => None,
    });
    // Stop both sessions before the process exits.
    drop((alice, bob));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _ = std::fs::remove_dir_all(&root);
}
