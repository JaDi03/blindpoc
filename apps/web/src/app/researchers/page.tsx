import type { Metadata } from "next";
import Link from "next/link";
import { ChainError } from "../../components/ChainError.tsx";
import { PoolList } from "../../components/PoolList.tsx";
import styles from "../../components/Zone.module.css";
import { chainViews } from "../../server/chain/instance.ts";

export const metadata: Metadata = { title: "For researchers · BlindPoC" };
export const dynamic = "force-dynamic";

export default async function ResearchersPage() {
  let pools;
  try {
    const views = chainViews();
    const [all, decimals] = await Promise.all([views.listPools(), views.usdcDecimals()]);
    pools = (
      <PoolList
        pools={all.filter((p) => p.acceptsSubmissions)}
        decimals={decimals}
        empty={
          <>
            No bounty is taking submissions right now. <Link href="/pools">See all bounties</Link>.
          </>
        }
      />
    );
  } catch (err) {
    pools = <ChainError error={err} />;
  }

  return (
    <div className="pageStack">
      <div className="pageHead">
        <h1>For researchers</h1>
        <Link href="/me" className="buttonLink">
          Your submissions and payouts
        </Link>
      </div>
      <ol className={styles.steps}>
        <li>Pick an open bounty and read its rules: the contracts, the setup and what counts as broken.</li>
        <li>Write your PoC and lock the bounty&apos;s bond. It is encrypted in your browser.</li>
        <li>The enclave runs it. If it breaks the contracts, Arc pays you and returns your bond.</li>
      </ol>

      <section aria-labelledby="open-title" className={styles.section}>
        <div className="pageHead">
          <h2 id="open-title">Open bounties</h2>
          <Link href="/pools">All bounties</Link>
        </div>
        {pools}
      </section>
    </div>
  );
}
