import { generateSecretKey, getPublicKey } from "nostr-tools";
import { expect, it, vi } from "vitest";
import {
  createEncryptedChannels,
  type EncryptedCommand,
  type EncryptedHostEvent,
} from "./encrypted-channels";
import { createMessages } from "./messages";
import { createOutbox } from "./outbox";
import { createRelaySession } from "./session";
import { scriptedTransport } from "./testing";

const viewer = getPublicKey(generateSecretKey());
const peer = getPublicKey(generateSecretKey());

function setup() {
  let emit: (event: EncryptedHostEvent) => void = () => {};
  const sent: Extract<EncryptedCommand, { type: "send" }>[] = [];
  let refuse: string | undefined;
  const host = {
    start: async (onEvent: (event: EncryptedHostEvent) => void) => {
      emit = onEvent;
    },
    request: vi.fn(async (command: EncryptedCommand) => {
      if (command.type === "history") return [];
      if (command.type !== "send") return null;
      if (refuse) throw refuse;
      sent.push(command);
      return { id: "ignored" };
    }),
    stop: vi.fn(),
  };
  const encrypted = createEncryptedChannels(host, viewer);
  emit({ type: "channels", channels: ["sealed"] });
  emit({ type: "ready" });
  const writer = { kinds: [9, 7], sign: vi.fn(), publish: vi.fn() };
  const { outbox } = createOutbox(viewer, writer, {
    load: () => [],
    save: () => {},
  });
  const messages = createMessages(
    outbox,
    viewer,
    encrypted.find,
    () => [],
    () => {},
    () => true,
    "https://relay.example",
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    encrypted,
  );
  return {
    encrypted,
    messages,
    outbox,
    writer,
    sent,
    emit: (event: EncryptedHostEvent) => emit(event),
    refuseSends: (reason: string | undefined) => {
      refuse = reason;
    },
  };
}

it("encrypts a message on the host and keeps it out of the outbox", async () => {
  const { encrypted, messages, outbox, writer, sent } = setup();
  await outbox.ready();
  const id = messages.send("sealed", "the plan", [peer]);
  await vi.waitFor(() => expect(sent).toHaveLength(1));
  // The host encrypts the mention with the text; the channel is the group.
  expect(sent[0]).toMatchObject({ channelId: "sealed", text: "the plan" });
  expect(sent[0]?.tags).toContainEqual(["p", peer]);
  expect(sent[0]?.tags.some(([name]) => name === "h")).toBe(false);
  await vi.waitFor(() => expect(encrypted.operations("sealed")).toEqual([]));
  expect(encrypted.events("sealed").map((event) => event.id)).toEqual([id]);
  // Nothing was journaled, signed or published as plaintext.
  expect(outbox.snapshot()).toEqual([]);
  expect(writer.sign).not.toHaveBeenCalled();
  // Anything the host cannot encrypt yet is refused, not sent in the clear.
  expect(() => messages.react(id, "+")).toThrow(/Encrypted channels/);
  expect(outbox.snapshot()).toEqual([]);
});

it("shows what the host decrypted and lets a failed send be retried", async () => {
  const { encrypted, messages, sent, emit, refuseSends } = setup();
  emit({
    type: "message",
    message: {
      channelId: "sealed",
      id: "a".repeat(64),
      sender: peer,
      kind: 9,
      createdAt: 10,
      content: "hi",
      tags: [["e", "b".repeat(64), "", "reply"]],
    },
  });
  // A reply shows in the channel: no thread view can read an encrypted one.
  expect(encrypted.events("sealed")).toEqual([
    expect.objectContaining({
      pubkey: peer,
      kind: 9,
      content: "hi",
      tags: [["h", "sealed"]],
    }),
  ]);
  refuseSends("relay refused event");
  const id = messages.send("sealed", "again");
  await vi.waitFor(() =>
    expect(encrypted.operations("sealed")).toEqual([
      expect.objectContaining({
        delivery: "failed",
        error: "relay refused event",
      }),
    ]),
  );
  refuseSends(undefined);
  encrypted.retry(id);
  await vi.waitFor(() => expect(sent).toHaveLength(1));
  await vi.waitFor(() => expect(encrypted.operations("sealed")).toEqual([]));
});

it("builds a writable session where the host offers encryption", () => {
  const wire = scriptedTransport(viewer, peer);
  const host = {
    start: async () => {},
    request: async () => [],
    stop: vi.fn(),
  };
  const owner = createRelaySession({
    ...wire.transport,
    writer: { kinds: [9], sign: vi.fn(), publish: vi.fn() },
    encryptedChannels: host,
  });
  expect(owner.session.encrypted).toBeDefined();
  expect(owner.session.outbox?.supports(9)).toBe(true);
  owner.dispose();
  expect(host.stop).toHaveBeenCalled();
});
