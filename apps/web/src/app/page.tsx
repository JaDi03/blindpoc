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
        empty="No pool is taking submissions right now."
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
          Bug bounties where nobody sees the exploit before it is paid. Whitehats encrypt their proof of concept, an
          attested enclave runs it against the pool&apos;s contracts, and Arc pays out on the enclave&apos;s signed
          verdict. Only then does the pool owner get the key.
        </p>
      </section>

      <section className={styles.caseGrid} aria-label="Choose your side">
        <div className={styles.caseBox}>
          <h2>For projects</h2>
          <p>
            Lock USDC for each valid exploit against your contracts. You read an exploit only after it is paid, and you
            get back what is left when the pool ends.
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
            Send an encrypted exploit to an open pool. If it breaks the contracts, Arc pays you without the project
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
          <h2 id="open-title">Open pools</h2>
          <Link href="/pools">All pools</Link>
        </div>
        {pools}
      </section>
    </div>
  );
}
