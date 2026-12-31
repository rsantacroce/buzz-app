//! A minimal Nostr relay connection for Buzz: NIP-42 authentication,
//! publishing with `OK` acknowledgement, one-shot queries and live
//! subscriptions.
//!
//! Buzz requires every websocket to authenticate (NIP-42) before it accepts
//! events or serves channel data, so [`RelayConnection::connect`] waits for the
//! relay's challenge and answers it with the account key. Event content is
//! never logged here: the relay only ever sees ciphertext from the Marmot
//! layer, but this module does not know that and stays silent either way.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use futures_util::{SinkExt as _, StreamExt as _};
use nostr::prelude::*;
use serde_json::{Value, json};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

/// How long to wait for the relay's NIP-42 challenge and for `OK` replies.
const REPLY_TIMEOUT: Duration = Duration::from_secs(20);

/// Longest the connection may go without a frame from the relay before it
/// counts as dead. Buzz relays ping every 30 seconds, so silence this long
/// means a connection lost without a close, such as across a computer's
/// sleep: waiting on it would stall every query until its own timeout.
const SILENCE_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 75 });

/// Items a subscription may buffer before the reader gives up on it. A
/// consumer that falls this far behind loses the subscription (it ends, as
/// if closed) rather than growing memory without bound.
const SUBSCRIPTION_BUFFER: usize = 4096;

/// Kind of the NIP-42 client authentication event.
const KIND_CLIENT_AUTH: u16 = 22242;

type WsSink = futures_util::stream::SplitSink<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    Message,
>;

/// What a subscription receives from the relay.
#[derive(Debug)]
pub enum SubscriptionItem {
    /// A stored or live event matching the subscription.
    Event(Box<Event>),
    /// End of stored events; live events follow.
    Eose,
    /// The relay closed the subscription, with its reason.
    Closed(String),
}

#[derive(Default)]
struct Pending {
    oks: HashMap<String, oneshot::Sender<(bool, String)>>,
    subs: HashMap<String, mpsc::Sender<SubscriptionItem>>,
    auth_challenge: Option<oneshot::Sender<String>>,
    /// The connection is gone: nothing more will arrive.
    closed: bool,
}

/// An authenticated websocket connection to one Buzz relay.
pub struct RelayConnection {
    sink: Mutex<WsSink>,
    pending: Arc<std::sync::Mutex<Pending>>,
    next_sub: AtomicU64,
    url: String,
}

impl RelayConnection {
    /// Connect to `url` and authenticate as `keys` with NIP-42.
    pub async fn connect(url: &str, keys: &Keys) -> Result<Self> {
        let (ws, _) = tokio_tungstenite::connect_async(url)
            .await
            .with_context(|| format!("connect to {url}"))?;
        let (sink, mut stream) = ws.split();
        let pending = Arc::new(std::sync::Mutex::new(Pending::default()));
        let (challenge_tx, challenge_rx) = oneshot::channel();
        lock(&pending).auth_challenge = Some(challenge_tx);

        let reader_pending = Arc::clone(&pending);
        tokio::spawn(async move {
            while let Ok(Some(frame)) = tokio::time::timeout(SILENCE_LIMIT, stream.next()).await {
                let text = match frame {
                    Ok(Message::Text(text)) => text.to_string(),
                    Ok(Message::Close(_)) | Err(_) => break,
                    Ok(_) => continue,
                };
                dispatch(&reader_pending, &text);
            }
            // Connection gone: wake everyone still waiting.
            let mut p = lock(&reader_pending);
            p.closed = true;
            p.oks.clear();
            for (_, tx) in p.subs.drain() {
                let _ = tx.try_send(SubscriptionItem::Closed("connection closed".into()));
            }
        });

        let conn = Self {
            sink: Mutex::new(sink),
            pending,
            next_sub: AtomicU64::new(1),
            url: url.to_string(),
        };
        let challenge = tokio::time::timeout(REPLY_TIMEOUT, challenge_rx)
            .await
            .context("relay sent no NIP-42 challenge")?
            .context("relay closed before its NIP-42 challenge")?;
        let auth = EventBuilder::new(Kind::Custom(KIND_CLIENT_AUTH), "")
            .tags([
                Tag::custom("relay", [conn.url.clone()]),
                Tag::custom("challenge", [challenge]),
            ])
            .finalize(keys)?;
        let (ok, reason) = conn.send_and_wait(json!(["AUTH", auth]), auth.id).await?;
        if !ok {
            bail!("NIP-42 authentication refused: {reason}");
        }
        Ok(conn)
    }

    /// Publish `event` and wait for the relay's verdict. Returns an error
    /// carrying the relay's reason when the relay refuses it.
    pub async fn publish(&self, event: &Event) -> Result<()> {
        let (ok, reason) = self
            .send_and_wait(json!(["EVENT", event]), event.id)
            .await?;
        if ok {
            Ok(())
        } else {
            Err(anyhow!("relay refused event: {reason}"))
        }
    }

    /// Run `filters` until end of stored events and return what matched.
    /// A relay `CLOSED` is returned as an error with the relay's reason.
    pub async fn query(&self, filters: Vec<Value>) -> Result<Vec<Event>> {
        let (sub_id, mut rx) = self.subscribe(filters).await?;
        let mut events = Vec::new();
        let outcome = loop {
            match tokio::time::timeout(REPLY_TIMEOUT, rx.recv()).await {
                Ok(Some(SubscriptionItem::Event(event))) => events.push(*event),
                Ok(Some(SubscriptionItem::Eose)) => break Ok(()),
                Ok(Some(SubscriptionItem::Closed(reason))) => {
                    break Err(anyhow!("relay closed query: {reason}"));
                }
                Ok(None) => {
                    break Err(anyhow!("query ended early (connection closed or overflow)"));
                }
                Err(_) => break Err(anyhow!("query timed out")),
            }
        };
        self.unsubscribe(&sub_id).await;
        outcome.map(|()| events)
    }

    /// Open a live subscription. Items arrive on the returned channel until
    /// [`Self::unsubscribe`] or the connection closes.
    pub async fn subscribe(
        &self,
        filters: Vec<Value>,
    ) -> Result<(String, mpsc::Receiver<SubscriptionItem>)> {
        let sub_id = format!("e2ee-{}", self.next_sub.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = mpsc::channel(SUBSCRIPTION_BUFFER);
        {
            let mut p = lock(&self.pending);
            if p.closed {
                bail!("relay connection closed");
            }
            p.subs.insert(sub_id.clone(), tx);
        }
        let mut frame = vec![json!("REQ"), json!(sub_id)];
        frame.extend(filters);
        self.send(Value::Array(frame)).await?;
        Ok((sub_id, rx))
    }

    /// Close a subscription opened with [`Self::subscribe`].
    pub async fn unsubscribe(&self, sub_id: &str) {
        lock(&self.pending).subs.remove(sub_id);
        let _ = self.send(json!(["CLOSE", sub_id])).await;
    }

    async fn send_and_wait(&self, frame: Value, id: EventId) -> Result<(bool, String)> {
        let (tx, rx) = oneshot::channel();
        {
            let mut p = lock(&self.pending);
            if p.closed {
                bail!("relay connection closed");
            }
            p.oks.insert(id.to_hex(), tx);
        }
        self.send(frame).await?;
        tokio::time::timeout(REPLY_TIMEOUT, rx)
            .await
            .context("relay did not answer with OK")?
            .context("connection closed before OK")
    }

    async fn send(&self, frame: Value) -> Result<()> {
        self.sink
            .lock()
            .await
            .send(Message::Text(frame.to_string().into()))
            .await
            .context("websocket send")
    }
}

fn lock(pending: &std::sync::Mutex<Pending>) -> std::sync::MutexGuard<'_, Pending> {
    // A poisoned lock only means another task panicked while holding it; the
    // maps stay structurally valid, so keep serving.
    pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Hand `item` to subscription `sub_id`; a full or abandoned subscription
/// is dropped, which ends it for its consumer.
fn deliver(p: &mut Pending, sub_id: &str, item: SubscriptionItem) {
    if let Some(tx) = p.subs.get(sub_id)
        && tx.try_send(item).is_err()
    {
        p.subs.remove(sub_id);
    }
}

fn dispatch(pending: &std::sync::Mutex<Pending>, text: &str) {
    let Ok(Value::Array(frame)) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let label = frame.first().and_then(Value::as_str).unwrap_or_default();
    let str_at = |i: usize| frame.get(i).and_then(Value::as_str).unwrap_or_default();
    let mut p = lock(pending);
    match label {
        "AUTH" => {
            if let Some(tx) = p.auth_challenge.take() {
                let _ = tx.send(str_at(1).to_string());
            }
        }
        "OK" => {
            if let Some(tx) = p.oks.remove(str_at(1)) {
                let ok = frame.get(2).and_then(Value::as_bool).unwrap_or(false);
                let _ = tx.send((ok, str_at(3).to_string()));
            }
        }
        "EVENT" => {
            let Some(raw) = frame.get(2) else { return };
            // Verify every event: the relay is untrusted.
            if let Ok(event) = serde_json::from_value::<Event>(raw.clone())
                && event.verify().is_ok()
            {
                deliver(&mut p, str_at(1), SubscriptionItem::Event(Box::new(event)));
            }
        }
        "EOSE" => {
            deliver(&mut p, str_at(1), SubscriptionItem::Eose);
        }
        "CLOSED" => {
            if let Some(tx) = p.subs.remove(str_at(1)) {
                let _ = tx.try_send(SubscriptionItem::Closed(str_at(2).to_string()));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A relay that authenticates the client and then goes silent without
    /// closing, as a connection lost across sleep does.
    async fn relay_that_goes_silent() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            ws.send(Message::Text(
                json!(["AUTH", "challenge"]).to_string().into(),
            ))
            .await
            .unwrap();
            while let Some(Ok(Message::Text(text))) = ws.next().await {
                let frame: Value = serde_json::from_str(&text).unwrap();
                if frame[0] == "AUTH" {
                    let id = frame[1]["id"].clone();
                    ws.send(Message::Text(
                        json!(["OK", id, true, ""]).to_string().into(),
                    ))
                    .await
                    .unwrap();
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(ws);
        });
        url
    }

    #[tokio::test]
    async fn a_silent_connection_fails_queries_at_once() {
        let conn = RelayConnection::connect(&relay_that_goes_silent().await, &Keys::generate())
            .await
            .unwrap();
        tokio::time::sleep(SILENCE_LIMIT + Duration::from_millis(500)).await;
        let started = tokio::time::Instant::now();
        assert!(conn.query(vec![json!({"kinds": [1]})]).await.is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
