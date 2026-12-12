import Link from "next/link";
import { ChainError } from "../components/ChainError.tsx";
import { PoolList } from "../components/PoolList.tsx";
import { cipherRows } from "../lib/cipher-rows.ts";
import { chainViews } from "../server/chain/instance.ts";
import styles from "./page.module.css";

export const dynamic = "force-dynamic";

const STEPS = [
  { title: "The project locks the payout", text: "USDC waits in a contract on Arc." },
  { title: "The researcher sends an encrypted PoC", text: "Nobody can read it." },
  { title: "A sealed enclave runs it", text: "And signs the verdict." },
  { title: "Arc pays on its own", text: "Then the project can read the PoC." },
] as const;

const CIPHER_ROW_COUNT = 24;
const CIPHER_ROW_LENGTH = 160;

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
      <section className={styles.hero} aria-labelledby="home-title">
        {/* faint ciphertext behind the headline: the PoC nobody can read before it is paid */}
        <div className={styles.cipher} aria-hidden="true">
          {cipherRows(CIPHER_ROW_COUNT, CIPHER_ROW_LENGTH).map((row, i) => (
            <div key={i}>
              {row} {row}
            </div>
          ))}
        </div>
        <div className={styles.heroText}>
          <h1 id="home-title">In a bug bounty, someone has to trust first.</h1>
          <p className={styles.lead}>
            BlindPoC removes that bet. The exploit stays encrypted until it is paid, and the payout follows a verdict
            neither side controls.
          </p>
          <div className={styles.actions}>
            <Link href="/pools/new" className={styles.primary}>
              Post a bounty
            </Link>
            <Link href="/researchers" className={styles.secondary}>
              Submit a PoC
            </Link>
          </div>
        </div>
      </section>

      <section className={styles.section} aria-labelledby="how-title">
        <h2 id="how-title">How it works</h2>
        <ol className={styles.steps}>
          {STEPS.map((step) => (
            <li key={step.title}>
              <h3>{step.title}</h3>
              <p>{step.text}</p>
            </li>
          ))}
        </ol>
      </section>

      <section className={styles.section} aria-labelledby="trust-title">
        <h2 id="trust-title">Why you can trust it</h2>
        <ul className={styles.trust}>
          <li>Nobody reads a PoC before it is paid, not even us.</li>
          <li>The project cannot refuse to pay.</li>
          <li>
            Anyone can check a verdict. <Link href="/verify">Verify one</Link>
          </li>
        </ul>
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
