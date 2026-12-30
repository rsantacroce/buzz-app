# End-to-end encrypted channels

**Status: prototype.** Not security reviewed and not audited. Off by default.

A channel can be created end-to-end encrypted. Its messages are encrypted on
each member's device with MLS (RFC 9420), carried over Nostr by the Marmot
protocol, and the relay stores ciphertext it cannot read. The protocol, the
relay rules and the threat model are specified with the relay, in the buzz
repository's `E2EE_ARCHITECTURE.md` and `e2ee/DESIGN.md`. This page covers the
app.

## Try it

1. Use a relay with `BUZZ_MARMOT_ENABLED=true`. On any other relay the app
   notices the refusal once and leaves encryption idle.
2. Build the desktop app with the `e2ee` Cargo feature:

   ```sh
   just desktop --features e2ee
   ```

3. In **New channel**, turn on **Encrypted**. Add people from the channel's
   member list. Someone can be added once they have opened a build with
   encryption in that community, which publishes their KeyPackage.
4. For a DM, turn on **Encrypted** in **New message**. It checks each
   recipient and names anyone who can't get encrypted messages yet: agents,
   and people without a KeyPackage. The host creates the MLS group and a
   private `dm` channel (named `DM` or `Group DM (n)`, as the relay names the
   DMs it opens) that claims it, with its people as members.

The browser app has no MLS engine. A relay that marks encrypted channels
(a bare `e2ee` tag in kind:39000) lets it, and any device without the keys,
show a notice in place of the conversation instead of an empty one. Channels
created before the relay marked them carry the tag after their next change.

## How it fits together

| Piece | Where | What it does |
|---|---|---|
| Marmot client | `crates/e2ee` | All MLS and Marmot work, through [MDK](https://github.com/marmot-protocol/mdk). `session.rs` runs one long-lived session per account: commands in, decrypted messages out. No cryptography is written here. |
| Host commands | `src-tauri/src/e2ee.rs` | `e2ee_available`, `e2ee_start`, `e2ee_request`, `e2ee_stop`. Starts the session with the account's key, which never reaches the page. |
| Feature logic | `src/features/relay/encrypted-channels.ts` | Which channels this device holds keys for, their decrypted messages, and sends. |
| Timeline | `src/features/relay/store.ts` | Merges decrypted messages into the channel's window. |
| Sending | `src/features/relay/messages.ts` | In an encrypted channel, `send` and `reply` go to the host; every other write is refused before anything is saved. |
| Members | `src/features/channel-members` | Adding goes through the host, which adds to the channel and the MLS group together. Removing takes the person's keys away first. |

The session opens its own authenticated relay socket. Group messages and
gift-wrapped Welcomes are signed by one-time keys, which the app's ordinary
write path refuses by design.

## Where plaintext and keys live

- Decrypted messages: in memory in the page, and in the host's SQLCipher
  index under `<app data>/e2ee/<relay>/<account>/`. Never in the outbox
  journal, the saved channel heads, or the relay.
- MLS state: `mls.db` in the same directory, also SQLCipher.
- The two database keys: the OS credential store, service
  `xyz.block.buzz.desktop.e2ee`.
- Signing out with **erase** deletes the directory. A device that loses it
  loses its keys and history; there is no backup or escrow.

## Not built yet

- Attachments, reactions, edits, deletes, pins, scheduled sends.
- Threads: a reply is encrypted with its thread tags, but shown in the
  channel, because thread views read the relay.
- Unread counts and notifications for encrypted messages. A sidebar preview
  appears only after the channel has been opened in this session.
- Search of the local index (the host command exists; no UI).
- Leaving a channel does not leave the MLS group; an admin's removal does.
- Agents: an agent must run its own Marmot client to be a member.
- Multiple devices per account share nothing, and there is no way yet to add
  a second device of yours: only the device that created or joined a channel
  reads it, and only a member device can add or remove people.
- Communities that require federated sign-in on the socket.

## The `e2ee` feature and the build

With the feature on, the app links MDK and builds its one SQLite as SQLCipher
with a vendored OpenSSL, for every database the app opens. The root
`Cargo.toml` mirrors MDK's `[patch.crates-io]` entries either way, since a git
dependency does not inherit them.

## Tests

- `cargo test -p buzz-e2ee` runs the index and roles tests. With
  `BUZZ_E2EE_TEST_RELAY=ws://localhost:3300` it also runs two devices
  against a real relay: create, invite, messages both ways, history after a
  restart, removal.
- `src/features/relay/encrypted-channels.test.ts` checks that an encrypted
  channel's messages go to the host and never to the outbox.
