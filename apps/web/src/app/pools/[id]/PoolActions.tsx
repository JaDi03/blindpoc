"use client";

import { AGENTIC_ESCROW_ABI, BLIND_EVALUATOR_ABI, BOUNTY_POOL_ABI } from "@blindpoc/core/browser";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { erc20Abi, type Hex } from "viem";
import { WagmiProvider, useConnect, useConnection, useConnectors } from "wagmi";
import { getBlock, readContract, switchChain, waitForTransactionReceipt, writeContract } from "wagmi/actions";
import { HashValue } from "../../../components/HashValue.tsx";
import { buildArcTxUrl } from "../../../config/network.ts";
import { cx } from "../../../lib/cx.ts";
import { formatUsdc } from "../../../lib/format.ts";
import {
  approvalNeeded,
  evaluationsCovered,
  ownerActions,
  parseUsdcAmount,
  releaseOutcome,
  releaseSummary,
  type LiveEntry,
  type LiveJob,
  type LivePool,
  type ReleaseOutcome,
} from "../../../lib/pool-actions.ts";
import { ARC_CHAIN, wagmiConfig } from "../../../lib/wagmi-config.ts";
import type { PublicArcAddresses } from "../../../server/chain/instance.ts";
import styles from "./PoolActions.module.css";

const queryClient = new QueryClient();

interface PoolActionsProps {
  readonly poolId: string;
  readonly arc: PublicArcAddresses;
  readonly decimals: number;
  /** Jobs of this pool the server has not seen released; each is checked live before it is offered. */
  readonly candidateJobIds: readonly string[];
}

export function PoolActions(props: PoolActionsProps) {
  return (
    <WagmiProvider config={wagmiConfig}>
      <QueryClientProvider client={queryClient}>
        <Actions {...props} />
      </QueryClientProvider>
    </WagmiProvider>
  );
}

interface Settleable {
  readonly jobId: bigint;
  readonly entry: LiveEntry;
  readonly job: LiveJob;
  readonly voters: number;
  readonly outcome: ReleaseOutcome;
}

interface Live {
  readonly pool: LivePool;
  readonly now: bigint;
  readonly settleable: readonly Settleable[];
  readonly balance: bigint | null;
}

type Review = { readonly kind: "topup"; readonly amount: bigint } | { readonly kind: "withdraw" } | { readonly kind: "release"; readonly jobId: bigint };

type Notice =
  | { readonly kind: "done"; readonly text: string; readonly txHash: Hex }
  | { readonly kind: "error"; readonly text: string };

class ActionError extends Error {}

function describeError(err: unknown): string {
  if (err instanceof ActionError) return err.message;
  const name = err instanceof Error ? err.name : "";
  const message = err instanceof Error ? err.message : "";
  if (name === "UserRejectedRequestError" || /user rejected|denied/i.test(message)) {
    return "You declined the request in your wallet. Nothing was sent.";
  }
  return "The transaction could not be sent. Check your wallet and try again.";
}

function Actions({ poolId, arc, decimals, candidateJobIds }: PoolActionsProps) {
  const router = useRouter();
  const connection = useConnection();
  const connectors = useConnectors();
  const connect = useConnect();
  const account = connection.address;
  const injectedConnector = connectors[0];

  const [live, setLive] = useState<Live | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [amountText, setAmountText] = useState("");
  const [review, setReview] = useState<Review | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);

  const load = useCallback(async (): Promise<Live> => {
    const id = BigInt(poolId);
    const [raw, block] = await Promise.all([
      readContract(wagmiConfig, { address: arc.bountyPoolAddress, abi: BOUNTY_POOL_ABI, functionName: "pools", args: [id] }),
      getBlock(wagmiConfig, { chainId: ARC_CHAIN.id }),
    ]);
    const pool: LivePool = { owner: raw[0], evaluationFee: raw[4], funds: raw[5], feeFunds: raw[6], endTime: raw[7] };
    const now = block.timestamp;
    const settleable: Settleable[] = [];
    for (const raw of candidateJobIds) {
      const jobId = BigInt(raw);
      const [e, j] = await Promise.all([
        readContract(wagmiConfig, { address: arc.bountyPoolAddress, abi: BOUNTY_POOL_ABI, functionName: "entries", args: [jobId] }),
        readContract(wagmiConfig, { address: arc.escrowAddress, abi: AGENTIC_ESCROW_ABI, functionName: "getJob", args: [jobId] }),
      ]);
      const entry: LiveEntry = { poolId: e[0], bond: e[2], fee: e[3], released: e[4] };
      if (entry.poolId !== id) continue;
      const job: LiveJob = { status: j.status, expiredAt: j.expiredAt, deliverable: j.deliverable, budget: j.budget };
      const outcome = releaseOutcome(entry, job, now);
      if (outcome === null) continue;
      const voters = await readContract(wagmiConfig, {
        address: arc.blindEvaluatorAddress,
        abi: BLIND_EVALUATOR_ABI,
        functionName: "majorityPayouts",
        args: [jobId],
      });
      settleable.push({ jobId, entry, job, voters: voters.length, outcome });
    }
    const balance =
      account === undefined
        ? null
        : await readContract(wagmiConfig, { address: arc.usdcAddress, abi: erc20Abi, functionName: "balanceOf", args: [account] });
    return { pool, now, settleable, balance };
  }, [poolId, arc, candidateJobIds, account]);

  useEffect(() => {
    let cancelled = false;
    load()
      .then((next) => {
        if (!cancelled) setLive(next);
      })
      .catch(() => {
        if (!cancelled) setLoadFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [load]);

  /** Switches to Arc, signs, and waits for the receipt; only a successful receipt counts as done. */
  async function sendTx(write: () => Promise<Hex>, revertText: string): Promise<Hex> {
    await switchChain(wagmiConfig, { chainId: ARC_CHAIN.id });
    const hash = await write();
    const receipt = await waitForTransactionReceipt(wagmiConfig, { hash });
    if (receipt.status !== "success") throw new ActionError(revertText);
    return hash;
  }

  async function run(key: string, action: () => Promise<{ text: string; txHash: Hex }>) {
    setBusy(key);
    setNotice(null);
    try {
      const done = await action();
      setNotice({ kind: "done", ...done });
      setReview(null);
      setAmountText("");
      router.refresh();
    } catch (err) {
      setNotice({ kind: "error", text: describeError(err) });
    } finally {
      setBusy(null);
      load().then(setLive, () => {
        setLoadFailed(true);
      });
    }
  }

  async function topUp(amount: bigint) {
    if (account === undefined) return;
    await run("topup", async () => {
      // the amount signed is checked again against the wallet right before signing
      const balance = await readContract(wagmiConfig, { address: arc.usdcAddress, abi: erc20Abi, functionName: "balanceOf", args: [account] });
      if (balance < amount) throw new ActionError(`Your wallet holds ${formatUsdc(balance, decimals)}, less than the top-up.`);
      const allowance = await readContract(wagmiConfig, {
        address: arc.usdcAddress,
        abi: erc20Abi,
        functionName: "allowance",
        args: [account, arc.bountyPoolAddress],
      });
      const approve = approvalNeeded(allowance, amount);
      if (approve !== null) {
        setBusy("approve");
        await sendTx(
          () => writeContract(wagmiConfig, { address: arc.usdcAddress, abi: erc20Abi, functionName: "approve", args: [arc.bountyPoolAddress, approve] }),
          "The approval failed on Arc. Nothing was added.",
        );
        setBusy("topup");
      }
      const txHash = await sendTx(
        () =>
          writeContract(wagmiConfig, {
            address: arc.bountyPoolAddress,
            abi: BOUNTY_POOL_ABI,
            functionName: "topUpFees",
            args: [BigInt(poolId), amount],
          }),
        "Arc refused the top-up. The pool may have ended. Nothing was added.",
      );
      return { text: `Added ${formatUsdc(amount, decimals)} to the fee funds.`, txHash };
    });
  }

  async function withdraw(expected: bigint) {
    await run("withdraw", async () => {
      const txHash = await sendTx(
        () => writeContract(wagmiConfig, { address: arc.bountyPoolAddress, abi: BOUNTY_POOL_ABI, functionName: "withdraw", args: [BigInt(poolId)] }),
        "Arc refused the withdrawal. Nothing was sent.",
      );
      return { text: `Withdrew ${formatUsdc(expected, decimals)} to your wallet.`, txHash };
    });
  }

  async function release(jobId: bigint) {
    await run(`release-${jobId.toString()}`, async () => {
      const txHash = await sendTx(
        () => writeContract(wagmiConfig, { address: arc.bountyPoolAddress, abi: BOUNTY_POOL_ABI, functionName: "release", args: [jobId] }),
        "Arc refused to settle this job. Someone may have settled it first.",
      );
      return { text: `Job #${jobId.toString()} is settled.`, txHash };
    });
  }

  if (loadFailed && live === null) {
    return <p className="proseMeasure">The live pool state could not be read from Arc. Reload the page to try again.</p>;
  }
  if (live === null) {
    return <p className={cx("proseMeasure", styles.muted)} aria-busy="true">Reading the live pool state from Arc…</p>;
  }

  const { pool, now, settleable, balance } = live;
  const owner = ownerActions(pool, account, now);
  const amountCheck = parseUsdcAmount(amountText, decimals, balance);
  const withdrawable = pool.funds + pool.feeFunds;
  const locked = busy !== null;

  const connectPrompt =
    account !== undefined ? null : injectedConnector === undefined ? (
      <p className={styles.muted}>Install a browser wallet such as MetaMask or Rabby to manage pools or settle jobs.</p>
    ) : (
      <div className={styles.row}>
        <button
          type="button"
          className={styles.secondary}
          onClick={() => {
            connect.mutate({ connector: injectedConnector });
          }}
          disabled={connect.isPending}
        >
          {connect.isPending ? "Connecting…" : "Connect wallet"}
        </button>
        {connect.error !== null ? (
          <span className={styles.errorText} role="alert">
            The wallet did not connect. Open it and try again.
          </span>
        ) : null}
      </div>
    );

  const nothingToDo = !owner.canTopUp && !owner.canWithdraw && settleable.length === 0;

  return (
    <div className={styles.stack}>
      {notice !== null ? (
        <div role={notice.kind === "error" ? "alert" : "status"} className={notice.kind === "error" ? styles.error : styles.done}>
          <p>{notice.text}</p>
          {notice.kind === "done" ? (
            <>
              <HashValue value={notice.txHash} label="transaction" explorerUrl={buildArcTxUrl(notice.txHash)} />
              <p className={styles.muted}>The rest of the page catches up within about 15 seconds.</p>
            </>
          ) : null}
        </div>
      ) : null}

      {owner.canTopUp ? (
        <div className={styles.block}>
          <h3>Add fee funds</h3>
          <p className="proseMeasure">
            Each submission reserves {formatUsdc(pool.evaluationFee, decimals)} for the evaluators. The pool holds{" "}
            {formatUsdc(pool.feeFunds, decimals)}, enough for {evaluationsCovered(pool, 0n).toString()} more.
          </p>
          {review?.kind === "topup" ? (
            <div className={styles.confirm}>
              <p>
                Add {formatUsdc(review.amount, decimals)} from your wallet to the fee funds of pool #{poolId}. It will
                cover {evaluationsCovered(pool, review.amount).toString()} evaluations in total.
              </p>
              <p className={styles.muted}>
                You may sign twice: first to let the pool take exactly this amount, then to add it.
              </p>
              <div className={styles.row}>
                <button type="button" className={styles.primary} disabled={locked} onClick={() => void topUp(review.amount)}>
                  {busy === "approve" ? "Approving…" : busy === "topup" ? "Adding…" : `Add ${formatUsdc(review.amount, decimals)}`}
                </button>
                <button type="button" className={styles.secondary} disabled={locked} onClick={() => { setReview(null); }}>
                  Back
                </button>
              </div>
            </div>
          ) : (
            <form
              className={styles.form}
              onSubmit={(event) => {
                event.preventDefault();
                if (amountCheck.ok) setReview({ kind: "topup", amount: amountCheck.amount });
              }}
            >
              <label htmlFor="topup-amount">Amount in USDC</label>
              <div className={styles.row}>
                <input
                  id="topup-amount"
                  inputMode="decimal"
                  autoComplete="off"
                  value={amountText}
                  onChange={(event) => {
                    setAmountText(event.target.value);
                  }}
                  aria-describedby="topup-help"
                  disabled={locked}
                />
                <button type="submit" className={styles.primary} disabled={!amountCheck.ok || locked}>
                  Review top-up
                </button>
              </div>
              <p id="topup-help" className={amountText !== "" && !amountCheck.ok ? styles.errorText : styles.muted}>
                {amountText !== "" && !amountCheck.ok
                  ? amountCheck.reason
                  : balance === null
                    ? ""
                    : `Your wallet holds ${formatUsdc(balance, decimals)}.`}
              </p>
            </form>
          )}
        </div>
      ) : null}

      {owner.canWithdraw ? (
        <div className={styles.block}>
          <h3>Withdraw what is left</h3>
          {review?.kind === "withdraw" ? (
            <div className={styles.confirm}>
              <p>
                Send {formatUsdc(withdrawable, decimals)} back to your wallet: {formatUsdc(pool.funds, decimals)} of
                unused payouts and {formatUsdc(pool.feeFunds, decimals)} of unused fees.
              </p>
              <div className={styles.row}>
                <button type="button" className={styles.primary} disabled={locked} onClick={() => void withdraw(withdrawable)}>
                  {busy === "withdraw" ? "Withdrawing…" : `Withdraw ${formatUsdc(withdrawable, decimals)}`}
                </button>
                <button type="button" className={styles.secondary} disabled={locked} onClick={() => { setReview(null); }}>
                  Back
                </button>
              </div>
            </div>
          ) : (
            <>
              <p className="proseMeasure">
                The pool has ended. {formatUsdc(withdrawable, decimals)} is still in it and goes back to you.
              </p>
              <button type="button" className={styles.primary} disabled={locked} onClick={() => { setReview({ kind: "withdraw" }); }}>
                Review withdrawal
              </button>
            </>
          )}
        </div>
      ) : null}

      {settleable.length > 0 ? (
        <div className={styles.block}>
          <h3>Finished jobs to settle</h3>
          <p className="proseMeasure">Anyone can settle a finished job. It returns bonds and fees to where they belong.</p>
          <ul className={styles.list}>
            {settleable.map((item) => {
              const key = `release-${item.jobId.toString()}`;
              const open = review?.kind === "release" && review.jobId === item.jobId;
              return (
                <li key={key} className={styles.item}>
                  <span>Job #{item.jobId.toString()}</span>
                  {open ? (
                    <div className={styles.confirm}>
                      <ul className={styles.lines}>
                        {releaseSummary(item.outcome, item.entry, item.job, item.voters, decimals).map((line) => (
                          <li key={line}>{line}</li>
                        ))}
                      </ul>
                      {account === undefined ? (
                        <p className={styles.muted}>Connect your wallet below to settle this job.</p>
                      ) : (
                        <div className={styles.row}>
                          <button type="button" className={styles.primary} disabled={locked} onClick={() => void release(item.jobId)}>
                            {busy === key ? "Settling…" : `Settle job #${item.jobId.toString()}`}
                          </button>
                          <button type="button" className={styles.secondary} disabled={locked} onClick={() => { setReview(null); }}>
                            Back
                          </button>
                        </div>
                      )}
                    </div>
                  ) : (
                    <button
                      type="button"
                      className={styles.secondary}
                      disabled={locked}
                      onClick={() => {
                        setReview({ kind: "release", jobId: item.jobId });
                      }}
                    >
                      Review settlement
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}

      {nothingToDo ? (
        <p className={cx("proseMeasure", styles.muted)}>
          {account === undefined
            ? "Nothing needs settling. The owner can connect their wallet here to add fee funds or withdraw after the end."
            : owner.isOwner
              ? "Nothing to do right now. You can withdraw what is left once the pool ends."
              : "Nothing needs settling right now."}
        </p>
      ) : null}
      {connectPrompt}
    </div>
  );
}
