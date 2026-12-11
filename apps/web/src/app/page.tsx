import Link from "next/link";
import { ChainError } from "../components/ChainError.tsx";
import { PoolList } from "../components/PoolList.tsx";
import { chainViews } from "../server/chain/instance.ts";
import styles from "./page.module.css";

export const dynamic = "force-dynamic";

const STEPS = [
  {
    title: "The project locks the payout",
    text: "It uploads its compiled contracts, sets the rules of what counts as broken, and locks the USDC for each payout in a contract on Arc.",
  },
  {
    title: "The researcher sends an encrypted PoC",
    text: "They build the PoC from the contract's functions and try it in their browser first. It is encrypted with Seal before it leaves the browser and stored on Walrus.",
  },
  {
    title: "An enclave runs it in private",
    text: "Only a Nautilus enclave, a sealed machine whose code is checked on Sui, can decrypt the PoC. It runs it against the rules and signs the verdict.",
  },
  {
    title: "The contract pays, then the project reads it",
    text: "If the PoC breaks the contract, the bounty contract on Arc pays the researcher in USDC on its own. Only then does the project get the key to read the PoC.",
  },
] as const;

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
        <h1 id="home-title">In a bug bounty, someone has to trust first.</h1>
        <p className={styles.lead}>
          The researcher shows the exploit and hopes the project pays. The project pays for reports it cannot check
          on its own. BlindPoC removes that bet: the proof of concept (PoC) stays encrypted until it is paid, and the
          payout follows a verdict that neither side controls.
        </p>
        <div className={styles.sides}>
          <p>
            <strong>For projects:</strong> you pay only for a PoC that breaks your contract under your rules.
          </p>
          <p>
            <strong>For researchers:</strong> you get paid without depending on the project&apos;s good will.
          </p>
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
        <ul className={styles.points}>
          <li>
            <h3>Nobody reads a PoC before it is paid</h3>
            <p>Not the project, not BlindPoC, not whoever runs the server. Only the enclave decrypts it.</p>
          </li>
          <li>
            <h3>The project cannot refuse to pay</h3>
            <p>
              The USDC sits in a contract on Arc before any PoC arrives, and the contract pays on the enclave&apos;s
              verdict. The project has no say in it.
            </p>
          </li>
          <li>
            <h3>Anyone can check a verdict</h3>
            <p>
              <Link href="/verify">Verify</Link> shows that the attested enclave signed it, that it matches what Arc
              stored, and that the public record holds no PoC.
            </p>
          </li>
        </ul>
      </section>

      <section className={styles.section} aria-labelledby="gets-title">
        <h2 id="gets-title">What each side gets</h2>
        <div className={styles.columns}>
          <div>
            <h3>Projects</h3>
            <p>
              You set the payout, the bond and the deadline. Each paid PoC opens in your browser, and when the bounty
              ends the USDC that is left comes back to you.
            </p>
          </div>
          <div>
            <h3>Researchers</h3>
            <p>
              You try your PoC for free with the same rule the evaluator uses. If it breaks the contract you get the
              payout and your bond back; if it does not, you lose the bond.
            </p>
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
