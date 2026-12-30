//! Local, encrypted message store with full-text search.
//!
//! The relay cannot search an end-to-end encrypted channel (it only holds
//! ciphertext and refuses to return Marmot events from search), so each
//! client keeps its own index of the messages it decrypted. The database is
//! SQLCipher-encrypted with a key that never leaves the device, and search
//! uses SQLite FTS5.

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use rusqlite::{Connection, OptionalExtension as _, params};
use serde::Serialize;

/// One decrypted message as stored locally.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StoredMessage {
    /// Id of the inner (unsigned) Marmot application event, hex.
    pub id: String,
    /// MLS group id, hex.
    pub group_id: String,
    /// Account public key of the sender, hex, as authenticated by MLS.
    pub sender: String,
    /// Inner event kind (9 for chat).
    pub kind: u32,
    /// Unix seconds from the inner event.
    pub created_at: i64,
    /// Plaintext content.
    pub content: String,
    /// Inner id of the message this one replies to, if any.
    pub reply_to: Option<String>,
    /// The inner event's tags (thread markers, mentions).
    pub tags: Vec<Vec<String>>,
}

/// The local message index.
pub struct MessageIndex {
    conn: Connection,
}

impl MessageIndex {
    /// Open (or create) the index at `path`, encrypted with `key` (32 bytes).
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
        // Raw-key form: SQLCipher uses these 32 bytes directly as the
        // database key, skipping its passphrase KDF.
        conn.pragma_update(None, "key", format!("x'{}'", hex::encode(key)))?;
        // Fails here, not later, when the key is wrong.
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
            .context("index key does not open this database")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS messages (
                 rowid INTEGER PRIMARY KEY,
                 id TEXT NOT NULL UNIQUE,
                 group_id TEXT NOT NULL,
                 sender TEXT NOT NULL,
                 kind INTEGER NOT NULL,
                 created_at INTEGER NOT NULL,
                 content TEXT NOT NULL,
                 reply_to TEXT,
                 tags TEXT NOT NULL DEFAULT '[]'
             );
             CREATE INDEX IF NOT EXISTS messages_group_time
                 ON messages (group_id, created_at);
             CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts
                 USING fts5(content, content='messages', content_rowid='rowid');
             CREATE TABLE IF NOT EXISTS groups (
                 group_id TEXT PRIMARY KEY,
                 nostr_group_id TEXT NOT NULL,
                 channel_id TEXT
             );
             CREATE TABLE IF NOT EXISTS kv (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );",
        )?;
        Ok(Self { conn })
    }

    /// Store `message` and index it. Storing the same id twice is a no-op.
    /// Returns whether the message was new.
    pub fn insert(&mut self, message: &StoredMessage) -> Result<bool> {
        let tx = self.conn.transaction()?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO messages
                 (id, group_id, sender, kind, created_at, content, reply_to, tags)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                message.id,
                message.group_id,
                message.sender,
                message.kind,
                message.created_at,
                message.content,
                message.reply_to,
                serde_json::to_string(&message.tags)?
            ],
        )?;
        if inserted == 1 {
            tx.execute(
                "INSERT INTO messages_fts (rowid, content) VALUES (last_insert_rowid(), ?1)",
                params![message.content],
            )?;
        }
        tx.commit()?;
        Ok(inserted == 1)
    }

    /// Messages of `group_id`, oldest first.
    pub fn history(&self, group_id: &str, limit: usize) -> Result<Vec<StoredMessage>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, group_id, sender, kind, created_at, content, reply_to, tags FROM (
                 SELECT * FROM messages WHERE group_id = ?1
                 ORDER BY created_at DESC, rowid DESC LIMIT ?2
             ) ORDER BY created_at, rowid",
        )?;
        let rows = stmt.query_map(params![group_id, limit as i64], row_to_message)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Full-text search over every stored message, best match first.
    /// `query` is a list of words; each must appear.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<StoredMessage>> {
        let fts = fts_query(query)?;
        let mut stmt = self.conn.prepare(
            "SELECT m.id, m.group_id, m.sender, m.kind, m.created_at, m.content, m.reply_to, m.tags
             FROM messages_fts f JOIN messages m ON m.rowid = f.rowid
             WHERE messages_fts MATCH ?1 ORDER BY rank LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![fts, limit as i64], row_to_message)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Look up one message by inner event id.
    pub fn get(&self, id: &str) -> Result<Option<StoredMessage>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, group_id, sender, kind, created_at, content, reply_to, tags FROM messages WHERE id = ?1",
                params![id],
                row_to_message,
            )
            .optional()?)
    }
}

/// A group this client belongs to, as known locally.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KnownGroup {
    /// MLS group id, hex.
    pub group_id: String,
    /// Current Nostr routing id (the kind-445 `h` tag), hex.
    pub nostr_group_id: String,
    /// The Buzz channel UUID, once known.
    pub channel_id: Option<String>,
}

impl MessageIndex {
    /// Record or update a group this client belongs to.
    pub fn put_group(&self, group: &KnownGroup) -> Result<()> {
        self.conn.execute(
            "INSERT INTO groups (group_id, nostr_group_id, channel_id) VALUES (?1, ?2, ?3)
             ON CONFLICT (group_id) DO UPDATE SET nostr_group_id = excluded.nostr_group_id,
                 channel_id = COALESCE(excluded.channel_id, groups.channel_id)",
            params![group.group_id, group.nostr_group_id, group.channel_id],
        )?;
        Ok(())
    }

    /// Forget a group (after this client was removed or left).
    pub fn delete_group(&self, group_id: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM groups WHERE group_id = ?1", params![group_id])?;
        Ok(())
    }

    /// Every group this client belongs to.
    pub fn groups(&self) -> Result<Vec<KnownGroup>> {
        let mut stmt = self
            .conn
            .prepare("SELECT group_id, nostr_group_id, channel_id FROM groups ORDER BY group_id")?;
        let rows = stmt.query_map([], |row| {
            Ok(KnownGroup {
                group_id: row.get(0)?,
                nostr_group_id: row.get(1)?,
                channel_id: row.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Read a small local setting (sync cursors and the like).
    pub fn get_value(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM kv WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Write a small local setting.
    pub fn set_value(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO kv (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }
}

fn row_to_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    Ok(StoredMessage {
        id: row.get(0)?,
        group_id: row.get(1)?,
        sender: row.get(2)?,
        kind: row.get(3)?,
        created_at: row.get(4)?,
        content: row.get(5)?,
        reply_to: row.get(6)?,
        tags: serde_json::from_str(&row.get::<_, String>(7)?).unwrap_or_default(),
    })
}

/// Turn user words into an FTS5 query of quoted terms, so FTS5 operators in
/// the input are matched literally instead of interpreted.
fn fts_query(query: &str) -> Result<String> {
    let terms: Vec<String> = query
        .split_whitespace()
        .map(|w| format!("\"{}\"", w.replace('"', "\"\"")))
        .collect();
    if terms.is_empty() {
        bail!("empty search query");
    }
    Ok(terms.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(id: &str, content: &str, at: i64) -> StoredMessage {
        StoredMessage {
            id: id.into(),
            group_id: "g1".into(),
            sender: "s".into(),
            kind: 9,
            created_at: at,
            content: content.into(),
            reply_to: None,
            tags: Vec::new(),
        }
    }

    #[test]
    fn stores_searches_and_stays_encrypted() {
        let dir = std::env::temp_dir().join(format!("buzz-e2ee-index-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("index.db");
        let key = [7u8; 32];
        {
            let mut index = MessageIndex::open(&path, &key).unwrap();
            assert!(
                index
                    .insert(&message("a", "quarterly budget review", 1))
                    .unwrap()
            );
            assert!(
                !index
                    .insert(&message("a", "quarterly budget review", 1))
                    .unwrap()
            );
            index.insert(&message("b", "lunch at noon", 2)).unwrap();
            let hits = index.search("budget", 10).unwrap();
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].id, "a");
            // FTS operators in user input are literal, not syntax.
            assert!(index.search("budget OR lunch", 10).unwrap().is_empty());
            assert_eq!(index.history("g1", 10).unwrap().len(), 2);
        }
        // The file on disk holds no plaintext.
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"budget"));
        // And a wrong key cannot open it.
        assert!(MessageIndex::open(&path, &[8u8; 32]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
