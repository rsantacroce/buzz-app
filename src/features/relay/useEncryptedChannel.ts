import { useSyncExternalStore } from "react";
import type { ChannelSummary } from "./contracts";
import type { RelaySession } from "./session";

const never = () => () => {};
/** Whether this device holds keys for the channel as an end-to-end encrypted
 * one. False where the host cannot run encrypted channels. */
export function useEncryptedChannel(session: RelaySession, channelId: string) {
  const encrypted = session.encrypted;
  return useSyncExternalStore(
    encrypted?.subscribe ?? never,
    () => encrypted?.has(channelId) ?? false,
  );
}

/** Why this app can't show the end-to-end encrypted `channel`, `"waiting"`
 * while this device is still loading its keys, or nothing when it can show
 * it (or the channel isn't encrypted). */
export function useSealedChannel(
  session: Pick<RelaySession, "encrypted">,
  channelId: string | undefined,
  channel: Pick<ChannelSummary, "encrypted"> | undefined,
) {
  const encrypted = session.encrypted;
  const state = () =>
    !encrypted
      ? "none"
      : channelId && encrypted.has(channelId)
        ? "keys"
        : encrypted.status() === "starting"
          ? "starting"
          : "missing";
  const keys = useSyncExternalStore(
    encrypted?.subscribe ?? never,
    state,
    state,
  );
  if (!channel?.encrypted || keys === "keys") return undefined;
  if (keys === "starting") return "waiting" as const;
  return keys === "none"
    ? "This conversation is end-to-end encrypted. Open it in a Buzz desktop app that has encryption to read it."
    : "This conversation is end-to-end encrypted, and this device doesn’t have its keys. Open it on the device you joined it from.";
}
