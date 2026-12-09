"use client";

import "@mysten/dapp-kit/dist/index.css";
import { isSealClockSkewError } from "@blindpoc/core/browser";
import {
  ConnectButton,
  SuiClientProvider,
  WalletProvider,
  useCurrentAccount,
  useSignPersonalMessage,
} from "@mysten/dapp-kit";
import { EncryptedObject, NoAccessError, SealClient, SessionKey } from "@mysten/seal";
import { SuiGrpcClient } from "@mysten/sui/grpc";
import { Transaction } from "@mysten/sui/transactions";
import { fromHex } from "@mysten/sui/utils";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";
import type { Hex } from "viem";
import { PUBLIC_NETWORK } from "../../../../../config/public-network.mjs";
import {
  MAX_CIPHERTEXT_BYTES,
  OwnerReadError,
  canAskForKey,
  checkCiphertext,
  checkDeliverable,
  type OwnerReadSettings,
} from "../../../../../lib/owner-read.ts";
import styles from "./OwnerRead.module.css";

const queryClient = new QueryClient();
// dapp-kit tracks wallet state over JSON-RPC, which the same public fullnode URL serves
const NETWORKS = { testnet: { url: PUBLIC_NETWORK.suiGrpcUrl, network: "testnet" as const } };
const SESSION_TTL_MIN = 10;
const CLOCK_SKEW_RETRY_MS = 5_500;
const DOWNLOAD_TIMEOUT_MS = 30_000;

interface OwnerReadProps {
  readonly boxId: string;
  readonly boxClient: string;
  readonly blobId: string;
  readonly deliverable: Hex;
  readonly settings: OwnerReadSettings;
}

export function OwnerRead(props: OwnerReadProps) {
  return (
    <QueryClientProvider client={queryClient}>
      <SuiClientProvider networks={NETWORKS} defaultNetwork="testnet">
        <WalletProvider autoConnect>
          <Reader {...props} />
        </WalletProvider>
      </SuiClientProvider>
    </QueryClientProvider>
  );
}

async function downloadCiphertext(blobId: string): Promise<Uint8Array> {
  let res: Response;
  try {
    res = await fetch(`${PUBLIC_NETWORK.walrusAggregatorUrl}/v1/blobs/${encodeURIComponent(blobId)}`, {
      signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS),
    });
  } catch {
    throw new OwnerReadError("Walrus could not be reached. Try again in a moment.");
  }
  if (!res.ok) throw new OwnerReadError("Walrus no longer has this file, or could not serve it right now.");
  const declared = Number(res.headers.get("content-length") ?? "0");
  if (declared > MAX_CIPHERTEXT_BYTES) throw new OwnerReadError("The file on Walrus is larger than any PoC can be.");
  const bytes = new Uint8Array(await res.arrayBuffer());
  if (bytes.byteLength > MAX_CIPHERTEXT_BYTES) throw new OwnerReadError("The file on Walrus is larger than any PoC can be.");
  return bytes;
}

type State =
  | { readonly kind: "idle" }
  | { readonly kind: "working"; readonly step: string }
  | { readonly kind: "error"; readonly text: string }
  | { readonly kind: "read"; readonly text: string };

function Reader({ boxId, boxClient, blobId, deliverable, settings }: OwnerReadProps) {
  const account = useCurrentAccount();
  const signPersonalMessage = useSignPersonalMessage();
  const [state, setState] = useState<State>({ kind: "idle" });

  async function read(address: string) {
    try {
      setState({ kind: "working", step: "Downloading the encrypted file from Walrus…" });
      const ciphertext = await downloadCiphertext(blobId);
      let parsed;
      try {
        parsed = EncryptedObject.parse(ciphertext);
      } catch {
        throw new OwnerReadError("The file on Walrus is not an encrypted PoC.");
      }
      const id = checkCiphertext(parsed, boxId, settings);

      const sui = new SuiGrpcClient({ network: PUBLIC_NETWORK.suiNetwork, baseUrl: PUBLIC_NETWORK.suiGrpcUrl });
      setState({ kind: "working", step: "Sign the request in your wallet. It moves no funds." });
      const sessionKey = await SessionKey.create({
        address,
        packageId: settings.pocBoxPackageId,
        ttlMin: SESSION_TTL_MIN,
        suiClient: sui,
      });
      const { signature } = await signPersonalMessage.mutateAsync({ message: sessionKey.getPersonalMessage() });
      await sessionKey.setPersonalMessageSignature(signature);

      setState({ kind: "working", step: "Asking the key servers, which check your access on Sui…" });
      const tx = new Transaction();
      tx.moveCall({
        target: `${settings.pocBoxPackageId}::poc_box::seal_approve`,
        arguments: [tx.pure.vector("u8", Array.from(fromHex(id))), tx.object(boxId)],
      });
      tx.setSender(address);
      const txBytes = await tx.build({ client: sui, onlyTransactionKind: true });
      const decrypt = () =>
        // a fresh client per attempt, so no key cache outlives this read
        new SealClient({
          suiClient: sui,
          serverConfigs: settings.sealKeyServerIds.map((objectId) => ({ objectId, weight: 1 })),
          verifyKeyServers: true,
        }).decrypt({ data: ciphertext, sessionKey, txBytes });
      let plaintext: Uint8Array;
      try {
        plaintext = await decrypt();
      } catch (err) {
        if (!isSealClockSkewError(err)) throw err;
        await new Promise((resolve) => setTimeout(resolve, CLOCK_SKEW_RETRY_MS));
        plaintext = await decrypt();
      }
      setState({ kind: "read", text: readable(checkDeliverable(plaintext, deliverable)) });
    } catch (err) {
      setState({ kind: "error", text: describe(err) });
    }
  }

  const allowed = canAskForKey(account?.address, boxClient);
  return (
    <div className={styles.stack}>
      <div className={styles.row}>
        <ConnectButton connectText="Connect Sui wallet" />
      </div>
      {account === null ? (
        <p className={styles.muted}>Connect the Sui wallet the pool owner registered to read the paid exploit.</p>
      ) : !allowed ? (
        <p className="proseMeasure">
          This wallet is not the one Sui allows. Only the pool owner&apos;s registered Sui address can read this exploit.
        </p>
      ) : state.kind === "read" ? (
        <>
          <p className={styles.done}>Decrypted in your browser. It matches what the whitehat committed to on Arc.</p>
          <pre className={styles.code}>{state.text}</pre>
        </>
      ) : (
        <>
          <p className="proseMeasure">
            Decryption happens in this browser. The exploit is never sent to BlindPoC&apos;s server.
          </p>
          <button
            type="button"
            className={styles.primary}
            disabled={state.kind === "working"}
            onClick={() => void read(account.address)}
          >
            {state.kind === "working" ? "Reading…" : "Read the exploit"}
          </button>
          {state.kind === "working" ? (
            <p className={styles.muted} role="status">
              {state.step}
            </p>
          ) : null}
          {state.kind === "error" ? (
            <p className={styles.error} role="alert">
              {state.text}
            </p>
          ) : null}
        </>
      )}
    </div>
  );
}

function readable(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

function describe(err: unknown): string {
  if (err instanceof OwnerReadError) return err.message;
  if (err instanceof NoAccessError) return "Sui does not allow this address to read the exploit.";
  const message = err instanceof Error ? err.message : "";
  if (/reject|denied|cancel/i.test(message)) return "You declined the signature. Nothing was read.";
  return "The exploit could not be read. Try again in a moment.";
}
