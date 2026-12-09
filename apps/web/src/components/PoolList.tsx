import Link from "next/link";
import { formatUnixTime, formatUsdc } from "../lib/format.ts";
import type { PoolSummary } from "../server/chain/views.ts";
import styles from "./PoolList.module.css";

function poolState(pool: PoolSummary, nowSeconds: bigint): string {
  if (pool.acceptsSubmissions) return "Open";
  if (nowSeconds >= pool.endTime) return "Ended";
  if (pool.winners + pool.active >= pool.maxWinners) return "No free slot";
  return "Waiting for fee funds";
}

interface PoolListProps {
  pools: readonly PoolSummary[];
  decimals: number;
  /** Shown instead of the list when `pools` is empty. */
  empty: string;
}

export function PoolList({ pools, decimals, empty }: PoolListProps) {
  if (pools.length === 0) {
    return (
      <p className="proseMeasure">
        {empty} <Link href="/pools/new">Create a pool</Link>.
      </p>
    );
  }
  const nowSeconds = BigInt(Math.floor(Date.now() / 1000));
  return (
    <ul className={styles.list}>
      {pools.map((pool) => {
        const state = poolState(pool, nowSeconds);
        const slotsLeft = pool.maxWinners - pool.winners - pool.active;
        return (
          <li key={pool.poolId} className={styles.item}>
            <div className={styles.head}>
              <h3>
                <Link href={`/pools/${pool.poolId}`}>Pool #{pool.poolId}</Link>
              </h3>
              <span className={pool.acceptsSubmissions ? styles.open : styles.closed}>{state}</span>
            </div>
            <dl className={styles.facts}>
              <dt>Payout per winner</dt>
              <dd className="tabular">{formatUsdc(pool.payout, decimals)}</dd>
              <dt>Free slots</dt>
              <dd className="tabular">
                {Math.max(slotsLeft, 0)} of {pool.maxWinners}
              </dd>
              <dt>Ends</dt>
              <dd>{formatUnixTime(pool.endTime)}</dd>
              <dt>Submissions</dt>
              <dd className="tabular">{pool.entries}</dd>
            </dl>
            {pool.acceptsSubmissions ? (
              <Link href={`/submit?pool=${pool.poolId}`} className={styles.action}>
                Submit an exploit
              </Link>
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}
