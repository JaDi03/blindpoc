import type { Metadata } from "next";
import Link from "next/link";
import { isAddress, type Hex } from "viem";
import { ChainError } from "../../components/ChainError.tsx";
import { jobStateText } from "../../lib/job-state.ts";
import { chainViews, publicArcAddresses } from "../../server/chain/instance.ts";
import type { JobSummary } from "../../server/chain/views.ts";
import { MeClient } from "./MeClient.tsx";
import styles from "./Me.module.css";

export const dynamic = "force-dynamic";

export const metadata: Metadata = { title: "My submissions · BlindPoC" };

interface MePageProps {
  searchParams: Promise<{ address?: string | string[] }>;
}

export default async function MePage({ searchParams }: MePageProps) {
  const params = await searchParams;
  const raw = (Array.isArray(params.address) ? params.address[0] : params.address)?.trim() ?? "";
  const address = raw !== "" && isAddress(raw, { strict: false }) ? (raw) : null;

  let data: { jobs: JobSummary[] | null; decimals: number; bountyPool: Hex } | { error: unknown };
  try {
    const views = chainViews();
    data = {
      jobs: address === null ? null : await views.listJobsBy(address),
      decimals: await views.usdcDecimals(),
      bountyPool: publicArcAddresses().bountyPoolAddress,
    };
  } catch (error) {
    data = { error };
  }

  return (
    <div className="pageStack">
      <div className="pageHead">
        <h1>My submissions</h1>
      </div>
      {raw !== "" && address === null ? (
        <p className={styles.errorText}>That is not an Arc address. Connect your wallet to open your own page.</p>
      ) : null}
      {"error" in data ? (
        <ChainError error={data.error} />
      ) : (
        <>
          <MeClient address={address} bountyPoolAddress={data.bountyPool} decimals={data.decimals} />
          {data.jobs !== null ? (
            <section aria-labelledby="jobs" className={styles.section}>
              <h2 id="jobs">Submissions</h2>
              {data.jobs.length === 0 ? (
                <p className="proseMeasure">
                  No submissions from this wallet yet. <Link href="/pools">Find an open bounty</Link> to send one.
                </p>
              ) : (
                <ul className={styles.jobs}>
                  {data.jobs.map((job) => (
                    <li key={job.jobId} className={styles.job}>
                      <Link href={`/pools/${job.poolId}/jobs/${job.jobId}`}>Job #{job.jobId}</Link>
                      <span>Bounty #{job.poolId}</span>
                      <span>{jobStateText(job, data.decimals, true)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          ) : null}
        </>
      )}
    </div>
  );
}
