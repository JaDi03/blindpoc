import type { Metadata } from "next";
import Link from "next/link";
import { ChainError } from "../../components/ChainError.tsx";
import styles from "../../components/Zone.module.css";
import { chainViews } from "../../server/chain/instance.ts";
import { ProjectPools } from "./ProjectPools.tsx";

export const metadata: Metadata = { title: "For projects · BlindPoC" };
export const dynamic = "force-dynamic";

export default async function ProjectsPage() {
  let pools;
  try {
    const views = chainViews();
    const [all, decimals] = await Promise.all([views.listPools(), views.usdcDecimals()]);
    pools = <ProjectPools pools={all} decimals={decimals} />;
  } catch (err) {
    pools = <ChainError error={err} />;
  }

  return (
    <div className="pageStack">
      <div className="pageHead">
        <h1>For projects</h1>
        <Link href="/pools/new" className="buttonLink">
          Create a bounty
        </Link>
      </div>
      <ol className={styles.steps}>
        <li>Upload your compiled contracts and describe the setup. The rules are published on Walrus.</li>
        <li>Lock the USDC for every payout and the evaluation fees on Arc.</li>
        <li>Each paid PoC opens for you on its job page. What is left comes back to you when the bounty ends.</li>
      </ol>

      <section aria-labelledby="mine-title" className={styles.section}>
        <h2 id="mine-title">Your bounties</h2>
        <p className={styles.muted}>Open a bounty to add fee funds, withdraw after the end, or settle finished jobs.</p>
        {pools}
      </section>
    </div>
  );
}
