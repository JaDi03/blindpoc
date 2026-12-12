import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { normalizeSuiAddress } from "@mysten/sui/utils";
import { ChainError } from "../../../../../components/ChainError.tsx";
import { HashValue } from "../../../../../components/HashValue.tsx";
import {
  buildArcAddressUrl,
  buildArcTxUrl,
  buildSuiObjectUrl,
  buildWalrusBlobUrl,
} from "../../../../../config/network.ts";
import { jobStateText } from "../../../../../lib/job-state.ts";
import { cx } from "../../../../../lib/cx.ts";
import { chainViews, ownerReadSettings } from "../../../../../server/chain/instance.ts";
import type { ChainRef } from "../../../../../server/chain/arc-index.ts";
import type { EnclaveView, JobDetail } from "../../../../../server/chain/views.ts";
import { OwnerRead } from "./OwnerRead.tsx";
import styles from "./Job.module.css";

export const dynamic = "force-dynamic";

const ID = /^[1-9][0-9]{0,18}$/;

interface JobPageProps {
  params: Promise<{ id: string; jobId: string }>;
}

export async function generateMetadata({ params }: JobPageProps): Promise<Metadata> {
  const { jobId } = await params;
  return { title: `Job #${jobId} · BlindPoC` };
}

function TxLine({ label, at }: { label: string; at: ChainRef | null }) {
  if (at === null) return null;
  return (
    <li className={styles.step}>
      <span>{label}</span>
      <HashValue value={at.txHash} label={`${label} transaction`} explorerUrl={buildArcTxUrl(at.txHash)} />
    </li>
  );
}

function ownerAccess(job: JobDetail): string {
  if ((job.box?.client ?? null) !== null) return "Allowed, because the bounty was paid.";
  if (job.verdict === null) return "Not allowed. Access is only possible after a confirmed PoC is paid.";
  if (!job.verdict.pass) return "Never. The PoC was rejected, so the owner gets no access.";
  return "Not yet. The enclave grants access once the payout settles.";
}

function sameSuiAddress(a: string, b: string): boolean {
  return normalizeSuiAddress(a) === normalizeSuiAddress(b);
}

export default async function JobPage({ params }: JobPageProps) {
  const { id, jobId } = await params;
  if (!ID.test(id) || !ID.test(jobId)) notFound();

  let data: { job: JobDetail; enclave: EnclaveView; decimals: number } | null;
  try {
    const views = chainViews();
    const job = await views.getJob(BigInt(jobId));
    data = job?.poolId === id ? { job, enclave: await views.enclave(), decimals: await views.usdcDecimals() } : null;
  } catch (err) {
    return (
      <div className="pageStack">
        <h1>Job #{jobId}</h1>
        <ChainError error={err} />
      </div>
    );
  }
  if (data === null) notFound();
  const { job, enclave, decimals } = data;
  const box = job.box;
  const attested = enclave.status === "verified" ? enclave.identity : null;
  const boxBoundToEnclave = box !== null && attested !== null && sameSuiAddress(box.enclave, attested.enclaveSuiAddress);

  return (
    <div className="pageStack">
      <div className={styles.head}>
        <Link href={`/pools/${id}`}>Bounty #{id}</Link>
        <h1>Job #{job.jobId}</h1>
        <p className={styles.state}>{jobStateText(job, decimals)}</p>
      </div>

      <section aria-labelledby="timeline" className={styles.section}>
        <h2 id="timeline">On Arc</h2>
        <ul className={styles.steps}>
          {job.submitted?.txHash === job.opened.txHash ? (
            <TxLine label="Bond locked and encrypted PoC submitted" at={job.submitted} />
          ) : (
            <>
              <TxLine label="Bond locked and job opened" at={job.opened} />
              <TxLine label="Encrypted PoC submitted" at={job.submitted} />
            </>
          )}
          <TxLine label={job.verdict?.pass === true ? "Verdict: PoC confirmed" : "Verdict: PoC rejected"} at={job.verdict} />
          <TxLine label="Payout and bond settled" at={job.released} />
        </ul>
        <p className={styles.muted}>
          Submitted by{" "}
          <HashValue value={job.whitehat} label="whitehat address" explorerUrl={buildArcAddressUrl(job.whitehat)} />
        </p>
      </section>

      <section aria-labelledby="privacy" className={styles.section}>
        <h2 id="privacy">Who can read this PoC</h2>
        {box === null ? (
          <p className="proseMeasure">
            {job.submitted === null
              ? "No PoC has been sent for this job yet."
              : "The encrypted PoC for this job could not be found on Sui."}
          </p>
        ) : (
          <ol className={styles.proofs}>
            <li>
              <h3>It is stored encrypted</h3>
              <p className="proseMeasure">
                Anyone can download the file from Walrus. Without a key from the Seal key servers it is unreadable
                ciphertext.
              </p>
              {box.blobId !== null ? (
                <HashValue value={box.blobId} label="encrypted file" explorerUrl={buildWalrusBlobUrl(box.blobId)} />
              ) : null}
            </li>
            <li>
              <h3>Sui decides who gets a key</h3>
              <p className="proseMeasure">
                The key servers release a key only to the addresses written in this object.
              </p>
              <HashValue value={box.boxId} label="access object" explorerUrl={buildSuiObjectUrl(box.boxId)} />
              <dl className={styles.facts}>
                <dt>Evaluation enclave</dt>
                <dd>{boxBoundToEnclave ? "Allowed, and it is the attested enclave below." : "Allowed."}</dd>
                <dt>Bounty owner</dt>
                <dd>{ownerAccess(job)}</dd>
                <dt>Anyone else</dt>
                <dd>Never, including the whitehat&apos;s own server and this website.</dd>
              </dl>
            </li>
            <li>
              <h3>The enclave runs the published code</h3>
              {attested !== null ? (
                <>
                  <p className="proseMeasure">
                    Sui checked the enclave&apos;s hardware attestation against the measurements of the published
                    image before registering it. Only this enclave can sign verdicts.
                  </p>
                  <dl className={styles.facts}>
                    <dt>Enclave on Sui</dt>
                    <dd>
                      <HashValue
                        value={attested.enclaveId}
                        label="enclave object"
                        explorerUrl={buildSuiObjectUrl(attested.enclaveId)}
                      />
                    </dd>
                    <dt>Verdict signer on Arc</dt>
                    <dd>
                      <HashValue
                        value={attested.enclaveEvmAddress}
                        label="verdict signer"
                        explorerUrl={buildArcAddressUrl(attested.enclaveEvmAddress)}
                      />
                    </dd>
                  </dl>
                </>
              ) : (
                <p className={cx("proseMeasure", styles.warn)}>
                  The enclave registered on Sui could not be checked right now. Reload in a moment.
                </p>
              )}
            </li>
            <li>
              <h3>The public verdict carries no PoC</h3>
              {job.verdict !== null ? (
                <>
                  <p className="proseMeasure">
                    Arc stores only the result and a hash of the verdict. The steps of the PoC are never published.
                  </p>
                  <HashValue value={job.verdict.verdictHash} label="verdict hash" />
                  <Link href={`/verify?job=${job.jobId}`}>Check the signature and the public record</Link>
                </>
              ) : (
                <p className="proseMeasure">The enclave has not signed a verdict for this job yet.</p>
              )}
            </li>
          </ol>
        )}
      </section>

      {box?.client != null && box.blobId !== null ? (
        <section aria-labelledby="owner-read" className={styles.section}>
          <h2 id="owner-read">Read the paid PoC</h2>
          <OwnerRead
            boxId={box.boxId}
            boxClient={box.client}
            blobId={box.blobId}
            deliverable={job.deliverable}
            settings={ownerReadSettings()}
          />
        </section>
      ) : null}
    </div>
  );
}
