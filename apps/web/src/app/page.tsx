import Link from "next/link";
import { ChainError } from "../components/ChainError.tsx";
import { PoolList } from "../components/PoolList.tsx";
import { chainViews } from "../server/chain/instance.ts";
import styles from "./page.module.css";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  let pools;
  try {
    const views = chainViews();
    const [all, decimals] = await Promise.all([views.listPools(), views.usdcDecimals()]);
    pools = (
      <PoolList
        pools={all.filter((p) => p.acceptsSubmissions)}
        decimals={decimals}
        empty="No bounty is taking submissions right now."
      />
    );
  } catch (err) {
    pools = <ChainError error={err} />;
  }

  return (
    <div className={styles.stack}>
      <section className={styles.intro} aria-labelledby="home-title">
        <h1 id="home-title">BlindPoC</h1>
        <p className={styles.lead}>
          Bug bounties where nobody sees the proof of concept (PoC) before it is paid. Whitehats encrypt their PoC, an
          attested enclave runs it against the bounty&apos;s contracts, and Arc pays out on the enclave&apos;s signed
          verdict. Only then does the bounty owner get the key.
        </p>
      </section>

      <section className={styles.caseGrid} aria-label="Choose your side">
        <div className={styles.caseBox}>
          <h2>For projects</h2>
          <p>
            Lock USDC for each valid PoC against your contracts. You read a PoC only after it is paid, and you
            get back what is left when the bounty ends.
          </p>
          <div className={styles.actions}>
            <Link href="/projects" className={styles.primaryLink}>
              Open the project side
            </Link>
          </div>
        </div>
        <div className={styles.caseBox}>
          <h2>For researchers</h2>
          <p>
            Send an encrypted PoC to an open bounty. If it breaks the contracts, Arc pays you without the project
            seeing it first.
          </p>
          <div className={styles.actions}>
            <Link href="/researchers" className={styles.primaryLink}>
              Open the researcher side
            </Link>
          </div>
        </div>
      </section>

      <section className={styles.section} aria-labelledby="open-title">
        <div className="pageHead">
          <h2 id="open-title">Open bounties</h2>
          <Link href="/pools">All bounties</Link>
        </div>
        {pools}
      </section>
    </div>
  );
}
