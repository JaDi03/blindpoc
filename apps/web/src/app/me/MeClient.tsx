"use client";

import { BOUNTY_POOL_ABI } from "@blindpoc/core/browser";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import type { Hex } from "viem";
import { useConnection } from "wagmi";
import { readContract, writeContract } from "wagmi/actions";
import { HashValue } from "../../components/HashValue.tsx";
import { ConnectWallet } from "../../components/wallet/ConnectWallet.tsx";
import { WalletProviders } from "../../components/wallet/WalletProviders.tsx";
import { buildArcTxUrl } from "../../config/network.ts";
import { describeTxError, sendArcTx } from "../../lib/arc-tx.ts";
import { formatUsdc } from "../../lib/format.ts";
import { wagmiConfig } from "../../lib/wagmi-config.ts";
import styles from "./Me.module.css";

interface MeClientProps {
  readonly address: string | null;
  readonly bountyPoolAddress: Hex;
  readonly decimals: number;
}

export function MeClient(props: MeClientProps) {
  return (
    <WalletProviders>
      <Me {...props} />
    </WalletProviders>
  );
}

type Notice = { readonly kind: "done"; readonly text: string; readonly txHash: Hex } | { readonly kind: "error"; readonly text: string };

function Me({ address, bountyPoolAddress, decimals }: MeClientProps) {
  const router = useRouter();
  const account = useConnection().address;
  const own = account !== undefined && address !== null && account.toLowerCase() === address.toLowerCase();

  // the page follows the connected wallet, so nobody has to type their own address
  useEffect(() => {
    if (account !== undefined && !own) router.replace(`/me?address=${account}`);
  }, [account, own, router]);

  const [claimable, setClaimable] = useState<bigint | null>(null);
  const [readFailed, setReadFailed] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);

  const read = useCallback(async () => {
    if (!own) return;
    try {
      setClaimable(
        await readContract(wagmiConfig, { address: bountyPoolAddress, abi: BOUNTY_POOL_ABI, functionName: "claimable", args: [account] }),
      );
      setReadFailed(false);
    } catch {
      setReadFailed(true);
    }
  }, [own, account, bountyPoolAddress]);

  useEffect(() => {
    void read();
  }, [read]);

  async function claim(amount: bigint) {
    setBusy(true);
    setNotice(null);
    try {
      const txHash = await sendArcTx(
        () => writeContract(wagmiConfig, { address: bountyPoolAddress, abi: BOUNTY_POOL_ABI, functionName: "claim" }),
        "Arc refused the claim. It may have been claimed already. Nothing was sent.",
      );
      setNotice({ kind: "done", text: `Sent ${formatUsdc(amount, decimals)} to your wallet.`, txHash });
      setConfirming(false);
    } catch (err) {
      setNotice({ kind: "error", text: describeTxError(err) });
    } finally {
      setBusy(false);
      await read();
    }
  }

  return (
    <section aria-labelledby="claim" className={styles.section}>
      <h2 id="claim">Money you can collect</h2>
      {notice !== null ? (
        <div role={notice.kind === "error" ? "alert" : "status"} className={notice.kind === "error" ? styles.error : styles.done}>
          <p>{notice.text}</p>
          {notice.kind === "done" ? (
            <HashValue value={notice.txHash} label="transaction" explorerUrl={buildArcTxUrl(notice.txHash)} />
          ) : null}
        </div>
      ) : null}
      {account === undefined ? (
        <>
          <p className="proseMeasure">
            Returned bonds and evaluation fees wait in the bounty contract until their owner collects them.
          </p>
          <ConnectWallet purpose="see your submissions and collect what you are owed" />
        </>
      ) : !own ? (
        <p className={styles.muted}>Opening your wallet&apos;s page…</p>
      ) : readFailed ? (
        <p className="proseMeasure">Arc could not be reached to read your balance. Reload in a moment.</p>
      ) : claimable === null ? (
        <p className={styles.muted} aria-busy="true">
          Reading your balance from Arc…
        </p>
      ) : claimable === 0n ? (
        <p className="proseMeasure">
          Nothing to collect right now. Bonds come back after a paid or unanswered submission is settled.
        </p>
      ) : confirming ? (
        <div className={styles.confirm}>
          <p>Send {formatUsdc(claimable, decimals)} from the bounty contract to your wallet.</p>
          <div className={styles.row}>
            <button type="button" className={styles.primary} disabled={busy} onClick={() => void claim(claimable)}>
              {busy ? "Collecting…" : `Collect ${formatUsdc(claimable, decimals)}`}
            </button>
            <button
              type="button"
              className={styles.secondary}
              disabled={busy}
              onClick={() => {
                setConfirming(false);
              }}
            >
              Back
            </button>
          </div>
        </div>
      ) : (
        <>
          <p className="proseMeasure">
            You can collect {formatUsdc(claimable, decimals)} in returned bonds and evaluation fees.
          </p>
          <button
            type="button"
            className={styles.primary}
            onClick={() => {
              setConfirming(true);
            }}
          >
            Review collection
          </button>
        </>
      )}
    </section>
  );
}
