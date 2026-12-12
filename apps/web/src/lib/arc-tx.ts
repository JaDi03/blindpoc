import type { Hex } from "viem";
import { switchChain, waitForTransactionReceipt } from "wagmi/actions";
import { ARC_CHAIN, wagmiConfig } from "./wagmi-config.ts";

/** An error whose message is already written for the person. */
export class ActionError extends Error {}

/** Switches to Arc, signs, and waits for the receipt; only a successful receipt counts as done. */
export async function sendArcTx(write: () => Promise<Hex>, revertText: string): Promise<Hex> {
  return (await sendArcTxReceipt(write, revertText)).transactionHash;
}

/** Same as `sendArcTx`, returning the successful receipt so its logs can be read. */
export async function sendArcTxReceipt(write: () => Promise<Hex>, revertText: string) {
  await switchChain(wagmiConfig, { chainId: ARC_CHAIN.id });
  const hash = await write();
  const receipt = await waitForTransactionReceipt(wagmiConfig, { hash });
  if (receipt.status !== "success") throw new ActionError(revertText);
  return receipt;
}

export function describeTxError(err: unknown): string {
  if (err instanceof ActionError) return err.message;
  const name = err instanceof Error ? err.name : "";
  const message = err instanceof Error ? err.message : "";
  if (name === "UserRejectedRequestError" || /user rejected|denied/i.test(message)) {
    return "You declined the request in your wallet. Nothing was sent.";
  }
  return "The transaction could not be sent. Check your wallet and try again.";
}
