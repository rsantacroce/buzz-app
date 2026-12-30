import { getEventHash } from "nostr-tools";
import type { EventData } from "./events.ts";
import type { OutgoingEvent } from "./outbox.ts";
import { freezeArray } from "../../shared/freeze-array.ts";

/** A decrypted message as the host reports it. `sender` is the account MLS
 * authenticated, not a signature the relay could check. */
type HostMessage = Readonly<{
  channelId: string;
  id: string;
  sender: string;
  kind: number;
  createdAt: number;
  content: string;
  tags: readonly (readonly string[])[];
}>;
export type EncryptedHostEvent =
  | { type: "ready" }
  | { type: "offline"; reason: string }
  | { type: "unsupported" }
  | { type: "message"; message: HostMessage }
  | { type: "membership"; channelId: string | null }
  | { type: "channels"; channels: readonly string[] };
export type EncryptedCommand =
  | { type: "channels" }
  | {
      type: "create";
      name: string;
      description?: string;
      members: readonly string[];
      channelType?: "dm";
    }
  | { type: "invitable"; accounts: readonly string[] }
  | { type: "invite"; channelId: string; members: readonly string[] }
  | { type: "remove"; channelId: string; members: readonly string[] }
  | {
      type: "send";
      channelId: string;
      text: string;
      tags: readonly (readonly string[])[];
      createdAt: number;
    }
  | { type: "history"; channelId: string; limit?: number }
  | { type: "members"; channelId: string };
/** Host boundary for end-to-end encrypted channels (Marmot/MLS). The host
 * holds the keys and the group state; only the signed-in account's own
 * decrypted messages cross it. Present on hosts that can run MLS. */
export interface EncryptedChannelsHost {
  /** Start the account's session; events arrive until `stop`. */
  start(onEvent: (event: EncryptedHostEvent) => void): Promise<void>;
  request(command: EncryptedCommand): Promise<unknown>;
  stop(): void;
}
/** Why a device without an encrypted channel's keys can't add or remove
 * people: only a member device can give out or take back its keys. */
export const KEYLESS_MEMBER_CHANGE =
  "This device doesn’t have this channel’s keys, so it can’t add or remove people. Use the device you created or joined it on.";
/** `unsupported`: the relay does not accept encrypted channels. */
export type EncryptedStatus = "starting" | "ready" | "offline" | "unsupported";
export type EncryptedMember = Readonly<{
  pubkey: string;
  role: "agent" | "archiver" | null;
}>;
const NO_EVENTS: readonly EventData[] = Object.freeze([]);
const NO_OPERATIONS: readonly OutgoingEvent[] = Object.freeze([]);
/** Inner tags never name the channel: the MLS group does. */
const innerTags = (tags: readonly (readonly string[])[]) =>
  tags.filter(([name]) => name !== "h").map((tag) => [...tag]);
/** Tags a row is shown with. Thread markers are dropped: thread views read
 * the relay, which holds no encrypted reply, so replies show in the channel. */
const shownTags = (channelId: string, tags: readonly (readonly string[])[]) => [
  ["h", channelId],
  ...innerTags(tags).filter(([name]) => name !== "e"),
];
const toEvent = (message: HostMessage): EventData =>
  Object.freeze({
    id: message.id,
    pubkey: message.sender,
    created_at: message.createdAt,
    kind: message.kind,
    content: message.content,
    tags: shownTags(message.channelId, message.tags),
  });
const reason = (error: unknown) =>
  typeof error === "string"
    ? error
    : error instanceof Error
      ? error.message
      : "The message could not be encrypted.";

/** The signed-in account's encrypted channels on this device: which
 * channels it holds keys for, their decrypted messages, and sends. Decrypted
 * text lives in memory here and in the host's encrypted index, never in the
 * outbox journal or the saved channel heads. */
export function createEncryptedChannels(
  host: EncryptedChannelsHost,
  viewer: string,
) {
  let status: EncryptedStatus = "starting";
  let offlineReason: string | undefined;
  let ids: ReadonlySet<string> = new Set();
  let disposed = false;
  const events = new Map<string, Map<string, EventData>>();
  const pending = new Map<string, Map<string, OutgoingEvent>>();
  const eventSnapshots = new Map<string, readonly EventData[]>();
  const operationSnapshots = new Map<string, readonly OutgoingEvent[]>();
  /** What each undelivered send encrypts: its tags before `shownTags`. */
  const unsent = new Map<string, string[][]>();
  const loaded = new Set<string>();
  /** Who waits for each send's outcome: delivered, or failed with why. */
  const settled = new Map<string, Set<(error?: string) => void>>();
  const settle = (id: string, error?: string) => {
    for (const done of settled.get(id) ?? []) done(error);
    settled.delete(id);
  };
  const listeners = new Set<(channelId?: string) => void>();
  const notify = (channelId?: string) => {
    if (channelId) {
      eventSnapshots.delete(channelId);
      operationSnapshots.delete(channelId);
    }
    for (const listener of [...listeners]) listener(channelId);
  };
  const add = (message: HostMessage) => {
    if (message.kind !== 9) return false;
    const channel = events.get(message.channelId) ?? new Map();
    events.set(message.channelId, channel);
    if (channel.has(message.id)) return false;
    channel.set(message.id, toEvent(message));
    return true;
  };
  const load = async (channelId: string) => {
    if (loaded.has(channelId)) return;
    loaded.add(channelId);
    try {
      const history = (await host.request({
        type: "history",
        channelId,
      })) as readonly HostMessage[];
      if (disposed) return;
      let changed = false;
      for (const message of history) changed = add(message) || changed;
      if (changed) notify(channelId);
    } catch {
      loaded.delete(channelId);
    }
  };
  const receive = (event: EncryptedHostEvent) => {
    if (disposed) return;
    if (event.type === "unsupported") {
      status = "unsupported";
      notify();
    } else if (event.type === "ready" || event.type === "offline") {
      status = event.type;
      offlineReason = event.type === "offline" ? event.reason : undefined;
      // A channel whose history read failed while offline loads now.
      if (event.type === "ready") for (const id of ids) void load(id);
      notify();
    } else if (event.type === "channels") {
      ids = new Set(event.channels);
      for (const id of ids) void load(id);
      notify();
    } else if (event.type === "message") {
      if (add(event.message)) notify(event.message.channelId);
    } else if (event.type === "membership" && event.channelId) {
      notify(event.channelId);
    }
  };
  void host.start(receive).catch((error) => {
    if (disposed) return;
    status = "offline";
    offlineReason = reason(error);
    notify();
  });
  const setPending = (
    channelId: string,
    item: OutgoingEvent | undefined,
    id: string,
  ) => {
    const channel = pending.get(channelId) ?? new Map();
    pending.set(channelId, channel);
    if (item) channel.set(id, item);
    else channel.delete(id);
    notify(channelId);
  };
  const deliver = async (channelId: string, event: EventData) => {
    setPending(channelId, { event, delivery: "sending" }, event.id);
    try {
      await host.request({
        type: "send",
        channelId,
        text: event.content,
        tags: unsent.get(event.id) ?? [],
        createdAt: event.created_at,
      });
      if (disposed) return;
      unsent.delete(event.id);
      const channel = events.get(channelId) ?? new Map();
      events.set(channelId, channel);
      channel.set(event.id, event);
      setPending(channelId, undefined, event.id);
      settle(event.id);
    } catch (error) {
      if (disposed) return;
      setPending(
        channelId,
        { event, delivery: "failed", error: reason(error) },
        event.id,
      );
      settle(event.id, reason(error));
    }
  };
  const findPending = (id: string) => {
    for (const [channelId, channel] of pending) {
      const item = channel.get(id);
      if (item) return { channelId, item };
    }
  };
  return {
    /** Whether this device holds keys for the channel. */
    has: (channelId: string) => ids.has(channelId),
    ids: () => ids,
    status: () => status,
    offlineReason: () => offlineReason,
    /** Decrypted messages of a channel, as kind-9 events tagged with it. */
    events(channelId: string): readonly EventData[] {
      let snapshot = eventSnapshots.get(channelId);
      if (!snapshot) {
        const channel = events.get(channelId);
        snapshot = channel?.size
          ? freezeArray([...channel.values()])
          : NO_EVENTS;
        eventSnapshots.set(channelId, snapshot);
      }
      return snapshot;
    },
    /** This device's sends that are not delivered yet, or failed. */
    operations(channelId: string): readonly OutgoingEvent[] {
      let snapshot = operationSnapshots.get(channelId);
      if (!snapshot) {
        const channel = pending.get(channelId);
        snapshot = channel?.size
          ? freezeArray([...channel.values()])
          : NO_OPERATIONS;
        operationSnapshots.set(channelId, snapshot);
      }
      return snapshot;
    },
    find(id: string): EventData | undefined {
      for (const channel of events.values()) {
        const event = channel.get(id);
        if (event) return event;
      }
      return findPending(id)?.item.event;
    },
    /** `listener` hears the channel that changed, or nothing when the set of
     * channels or the status did. */
    subscribe(listener: (channelId?: string) => void) {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
    /** Encrypt and send a kind-9 message. Returns its id at once; the row
     * shows as sending until the relay accepts the ciphertext. */
    send(
      channelId: string,
      content: string,
      tags: readonly (readonly string[])[],
    ): string {
      if (!ids.has(channelId))
        throw new Error("This device has no keys for this encrypted channel.");
      const inner = innerTags(tags);
      const created_at = Math.floor(Date.now() / 1000);
      const id = getEventHash({
        pubkey: viewer,
        created_at,
        kind: 9,
        tags: inner,
        content,
      });
      const event: EventData = Object.freeze({
        id,
        pubkey: viewer,
        created_at,
        kind: 9,
        content,
        tags: shownTags(channelId, inner),
      });
      unsent.set(id, inner);
      void deliver(channelId, event);
      return id;
    },
    /** Resolves once the send `id` is delivered, and rejects if it fails. A
     * send already delivered resolves at once. */
    delivered(id: string, signal: AbortSignal): Promise<void> {
      const found = findPending(id);
      if (!found) {
        if (this.find(id)) return Promise.resolve();
        return Promise.reject(new Error("That message was not sent."));
      }
      if (found.item.delivery === "failed")
        return Promise.reject(
          new Error(found.item.error ?? "Your message couldn’t be sent."),
        );
      return new Promise((resolve, reject) => {
        const done = (error?: string) => {
          signal.removeEventListener("abort", abort);
          if (error) reject(new Error(error));
          else resolve();
        };
        const abort = () => {
          settled.get(id)?.delete(done);
          reject(signal.reason);
        };
        signal.addEventListener("abort", abort, { once: true });
        const waiting = settled.get(id) ?? new Set();
        waiting.add(done);
        settled.set(id, waiting);
      });
    },
    /** Whether `id` is one of this device's undelivered encrypted sends. */
    owns: (id: string) => !!findPending(id),
    retry(id: string) {
      const found = findPending(id);
      if (found?.item.delivery === "failed")
        void deliver(found.channelId, found.item.event);
    },
    dismiss(id: string) {
      const found = findPending(id);
      if (!found) return;
      unsent.delete(id);
      setPending(found.channelId, undefined, id);
    },
    /** Create an encrypted channel and invite `members`. Each must have
     * opened Buzz with encryption on, so that it has published a KeyPackage. */
    async create(input: {
      name: string;
      description?: string;
      members: readonly string[];
      /** A direct message of `members`, named by the host. */
      channelType?: "dm";
    }): Promise<string> {
      const result = (await host.request({ type: "create", ...input })) as {
        channelId: string;
      };
      return result.channelId;
    },
    /** Which of `accounts` can be invited to an encrypted channel. */
    invitable: (accounts: readonly string[]) =>
      host.request({ type: "invitable", accounts }) as Promise<
        readonly string[]
      >,
    invite: (channelId: string, members: readonly string[]) =>
      host.request({ type: "invite", channelId, members }).then(() => {}),
    remove: (channelId: string, members: readonly string[]) =>
      host.request({ type: "remove", channelId, members }).then(() => {}),
    /** The MLS members: who can decrypt, with their visible roles. */
    members: (channelId: string) =>
      host.request({ type: "members", channelId }) as Promise<
        readonly EncryptedMember[]
      >,
    dispose() {
      disposed = true;
      listeners.clear();
      for (const id of [...settled.keys()]) settle(id, "Encryption stopped.");
      host.stop();
    },
  };
}
export type EncryptedChannels = ReturnType<typeof createEncryptedChannels>;
