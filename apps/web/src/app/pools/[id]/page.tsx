import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { ChainError } from "../../../components/ChainError.tsx";
import { HashValue } from "../../../components/HashValue.tsx";
import { SubmitLink } from "../../../components/SubmitLink.tsx";
import { buildArcAddressUrl, buildArcTxUrl, buildWalrusBlobUrl } from "../../../config/network.ts";
import { formatUnixTime, formatUsdc, shortAddress } from "../../../lib/format.ts";
import { jobStateText } from "../../../lib/job-state.ts";
import { cx } from "../../../lib/cx.ts";
import type { Hex } from "viem";
import { readBountyCode } from "../../../server/chain/bounty-code.ts";
import { chainViews, publicArcAddresses } from "../../../server/chain/instance.ts";
import type { SpecView } from "../../../server/chain/views.ts";
import { PoolActions } from "./PoolActions.tsx";
import { SourceCode, type SourceCodeView } from "./SourceCode.tsx";
import styles from "./Pool.module.css";

export const dynamic = "force-dynamic";

interface PoolPageProps {
  params: Promise<{ id: string }>;
}

export async function generateMetadata({ params }: PoolPageProps): Promise<Metadata> {
  const { id } = await params;
  return { title: `Bounty #${id} · BlindPoC` };
}

const SPEC_STATUS: Record<SpecView["status"], string> = {
  verified: "The rules on Walrus match the hash the bounty committed to on Arc.",
  mismatch: "The file on Walrus does not match the hash on Arc. Do not submit to this bounty.",
  unavailable: "Walrus could not be reached right now. Reload to check the rules again.",
  "invalid-uri": "This bounty does not point to a Walrus file, so its rules cannot be checked.",
};

const LONG_HEX = /^0x[0-9a-fA-F]{130,}$/;

/** Indented JSON for reading, with bytecode shortened; the Walrus link has the full file. */
function readableJson(text: string): string {
  try {
    return JSON.stringify(
      JSON.parse(text),
      (_key, value: unknown) =>
        typeof value === "string" && LONG_HEX.test(value)
          ? `${value.slice(0, 18)}... (${String((value.length - 2) / 2)} bytes)`
          : value,
      2,
    );
  } catch {
    return text;
  }
}

async function readSourceCode(specText: string | null, specHash: Hex): Promise<{ code: SourceCodeView; scope: readonly string[] }> {
  const found = await readBountyCode(specText, specHash);
  if (found.status === "no-rules" || found.status === "old-rules") return { code: found, scope: [] };
  const code: SourceCodeView = found.status === "verified" ? { status: "verified", contracts: found.contracts } : { status: found.status };
  return { code, scope: found.spec.scope };
}

export default async function PoolPage({ params }: PoolPageProps) {
  const { id } = await params;
  if (!/^[1-9][0-9]{0,18}$/.test(id)) notFound();

  let data;
  try {
    const views = chainViews();
    const found = await views.getPool(BigInt(id));
    if (found === null) {
      data = null;
    } else {
      const spec = await views.getSpec(found.pool.specUri, found.pool.specHash);
      data = { ...found, decimals: await views.usdcDecimals(), spec, ...(await readSourceCode(spec.text, found.pool.specHash)) };
    }
  } catch (err) {
    return (
      <div className="pageStack">
        <h1>Bounty #{id}</h1>
        <ChainError error={err} />
      </div>
    );
  }
  if (data === null) notFound();
  const { pool, jobs, decimals, spec, code, scope } = data;
  const canSubmit = pool.acceptsSubmissions && spec.status === "verified";
  const slotsLeft = Math.max(pool.maxWinners - pool.winners - pool.active, 0);

  return (
    <div className="pageStack">
      <div className="pageHead">
        <h1>Bounty #{pool.poolId}</h1>
        {canSubmit ? <SubmitLink poolId={pool.poolId} owner={pool.owner} className={styles.primary} /> : null}
      </div>

      <section aria-labelledby="terms" className={styles.section}>
        <h2 id="terms">Terms</h2>
        <dl className={styles.facts}>
          <dt>Payout per winner</dt>
          <dd className="tabular">{formatUsdc(pool.payout, decimals)}</dd>
          <dt>Bond to submit</dt>
          <dd className="tabular">{formatUsdc(pool.bond, decimals)}</dd>
          <dt>Evaluation fee</dt>
          <dd className="tabular">{formatUsdc(pool.evaluationFee, decimals)} per submission, paid by the owner</dd>
          <dt>Prize funds left</dt>
          <dd className="tabular">{formatUsdc(pool.funds, decimals)}</dd>
          <dt>Fee funds left</dt>
          <dd className="tabular">{formatUsdc(pool.feeFunds, decimals)}</dd>
          <dt>Free slots</dt>
          <dd className="tabular">
            {slotsLeft} of {pool.maxWinners} ({pool.winners} paid, {pool.active} being evaluated)
          </dd>
          <dt>Ends</dt>
          <dd>{formatUnixTime(pool.endTime)}</dd>
          <dt>Owner</dt>
          <dd>
            <HashValue value={pool.owner} label="owner address" explorerUrl={buildArcAddressUrl(pool.owner)} />
          </dd>
          <dt>Created in</dt>
          <dd>
            <HashValue
              value={pool.created.txHash}
              label="bounty creation transaction"
              explorerUrl={buildArcTxUrl(pool.created.txHash)}
            />
          </dd>
        </dl>
      </section>

      <section aria-labelledby="code" className={styles.section}>
        <h2 id="code">Code</h2>
        <SourceCode view={code} scope={scope} />
      </section>

      <section aria-labelledby="manage" className={styles.section}>
        <h2 id="manage">Fees, withdrawals and settling</h2>
        <PoolActions
          poolId={pool.poolId}
          arc={publicArcAddresses()}
          decimals={decimals}
          candidateJobIds={jobs.filter((job) => job.released === null).map((job) => job.jobId)}
        />
      </section>

      <section aria-labelledby="rules" className={styles.section}>
        <h2 id="rules">Rules</h2>
        <p className={cx("proseMeasure", spec.status !== "verified" && styles.warn)}>
          {SPEC_STATUS[spec.status]}
        </p>
        <dl className={styles.facts}>
          <dt>Rules hash on Arc</dt>
          <dd>
            <HashValue value={pool.specHash} label="rules hash" />
          </dd>
          {spec.blobId !== null ? (
            <>
              <dt>Rules file on Walrus</dt>
              <dd>
                <HashValue value={spec.blobId} label="rules file" explorerUrl={buildWalrusBlobUrl(spec.blobId)} />
              </dd>
            </>
          ) : null}
        </dl>
        {spec.text !== null ? (
          <details className={styles.details}>
            <summary>Show the full rules</summary>
            <pre className={styles.code}>{readableJson(spec.text)}</pre>
          </details>
        ) : null}
      </section>

      <section aria-labelledby="submissions" className={styles.section}>
        <h2 id="submissions">Submissions</h2>
        {jobs.length === 0 ? (
          <p>No PoC has been submitted to this bounty yet.</p>
        ) : (
          <ul className={styles.jobs}>
            {jobs.map((job) => (
              <li key={job.jobId} className={styles.job}>
                <Link href={`/pools/${pool.poolId}/jobs/${job.jobId}`}>Job #{job.jobId}</Link>
                <span>{jobStateText(job, decimals)}</span>
                <span className={cx("mono", styles.muted)} title={job.whitehat}>
                  by {shortAddress(job.whitehat)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
