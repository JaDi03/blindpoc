import Link from "next/link";
import { dataSource } from "../data/index.ts";
import styles from "./page.module.css";

export default async function HomePage() {
  const jobs = await dataSource.listJobs();

  return (
    <div className={styles.stack}>
      <section className={styles.intro} aria-labelledby="home-title">
        <h1 id="home-title">BlindPoC</h1>
        <p className={styles.lead}>
          Escrow bug bounties on Arc Testnet where whitehats submit Seal-encrypted
          exploits and a deterministic EVM evaluator settles USDC without
          exposing the PoC before payment. Anyone can re-verify the public
          EIP-712 verdict and execution trace without a wallet.
        </p>
      </section>

      <section className={styles.section} aria-labelledby="cases-title">
        <h2 id="cases-title">Demo cases</h2>
        <div className={styles.caseGrid}>
          {jobs.map((job) => {
            const isPass = job.bundle.verdict.pass;
            const flowSummary = job.steps.map((s) => s.state).join(" -> ");
            return (
              <article key={job.id} className={styles.caseBox}>
                <div className={styles.caseHeader}>
                  <h3>
                    Job #{job.id}:{" "}
                    {job.scenario === "exploit"
                      ? "Exploit (valid PoC)"
                      : "Reject (invalid PoC)"}
                  </h3>
                  <span
                    className={isPass ? styles.badgePass : styles.badgeFail}
                  >
                    {isPass ? "PASS / PAID" : "FAIL / REFUNDED"}
                  </span>
                </div>

                <dl className={styles.metaList}>
                  <dt>Target</dt>
                  <dd className="mono">{job.targetName}</dd>
                  <dt>Escrow</dt>
                  <dd className="mono tabular">{job.bountyUsdc} USDC</dd>
                  <dt>Seal access</dt>
                  <dd>
                    {job.decryption.allowed
                      ? "Granted to protocol after payment"
                      : "Denied (invariant held)"}
                  </dd>
                </dl>

                <p className={styles.flowLine}>{flowSummary}</p>

                <div className={styles.actions}>
                  <Link
                    href={`/demo?scenario=${job.scenario}`}
                    className={styles.primaryLink}
                  >
                    Run {job.scenario} in demo
                  </Link>
                  <Link
                    href={`/verify?job=${job.id}`}
                    className={styles.secondaryLink}
                  >
                    Verify job #{job.id}
                  </Link>
                </div>
              </article>
            );
          })}
        </div>
      </section>

      <section className={styles.verifyBox} aria-labelledby="verify-cta-title">
        <h2 id="verify-cta-title">Verify any job without a wallet</h2>
        <p className="proseMeasure">
          Inspect the public verdict JSON, check the EIP-712 enclave signature
          in your browser, and test 1-byte tamper detection on any settled job.
        </p>
        <Link href="/verify?job=101" className={styles.secondaryLink}>
          Open Public Verifier
        </Link>
      </section>
    </div>
  );
}
