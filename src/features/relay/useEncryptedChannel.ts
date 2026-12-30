import { useSyncExternalStore } from "react";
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
