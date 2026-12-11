import type { Metadata } from "next";
import Link from "next/link";
import { ChainError } from "../../components/ChainError.tsx";
import { HashValue } from "../../components/HashValue.tsx";
import { buildArcAddressUrl, buildArcTxUrl, buildWalrusBlobUrl } from "../../config/network.ts";
import { chainViews, publicArcAddresses, verdictRecords } from "../../server/chain/instance.ts";
import type { VerifiedVerdictRecord } from "../../server/chain/verdict-records.ts";
import type { EnclaveView, JobDetail, VerdictSummary } from "../../server/chain/views.ts";
import { parseExampleJobs } from "../../lib/verify-examples.ts";
import { CheckInBrowser } from "./CheckInBrowser.tsx";
import styles from "./Verify.module.css";

export const dynamic = "force-dynamic";

export const metadata: Metadata = { title: "Check a verdict · BlindPoC" };

const ID = /^[1-9][0-9]{0,18}$/;

interface VerifyPageProps {
  searchParams: Promise<{ job?: string | string[] }>;
}

interface Found {
  readonly kind: "found";
  readonly job: JobDetail;
  readonly enclave: EnclaveView;
  readonly record: VerifiedVerdictRecord | null;
  readonly publisherConfigured: boolean;
}

type Lookup =
  | { readonly kind: "none" }
  | { readonly kind: "invalid"; readonly value: string }
  | { readonly kind: "unknown"; readonly value: string }
  | { readonly kind: "error"; readonly value: string; readonly error: unknown }
  | (Found & { readonly value: string });

async function lookUp(raw: string | undefined): Promise<Lookup> {
  const value = raw?.trim() ?? "";
  if (value === "") return { kind: "none" };
  if (!ID.test(value)) return { kind: "invalid", value };
  try {
    const views = chainViews();
    const job = await views.getJob(BigInt(value));
    if (job === null) return { kind: "unknown", value };
    const records = verdictRecords();
    const [enclave, record] = await Promise.all([
      views.enclave(),
      job.verdict !== null && records !== null ? records.forJob(BigInt(value), job.verdict) : Promise.resolve(null),
    ]);
    return { kind: "found", value, job, enclave, record, publisherConfigured: records !== null };
  } catch (error) {
    return { kind: "error", value, error };
  }
}

async function loadExamples(): Promise<VerdictSummary[]> {
  const jobIds = parseExampleJobs(process.env.VERIFY_EXAMPLE_JOBS);
  if (jobIds.length === 0) return [];
  try {
    return await chainViews().verdictsFor(jobIds);
  } catch {
    return [];
  }
}

/** Example verdicts chosen by the operator, so a visitor can check one without knowing a job number. */
function Examples({ verdicts, current }: { readonly verdicts: readonly VerdictSummary[]; readonly current: string }) {
  if (verdicts.length === 0) return null;
  return (
    <section aria-labelledby="examples" className={styles.examples}>
      <h2 id="examples">Or pick an example</h2>
      <ul className={styles.exampleList}>
        {verdicts.map((v) => (
          <li key={v.jobId}>
            <Link href={`/verify?job=${v.jobId}`} aria-current={current === v.jobId ? "page" : undefined}>
              Job #{v.jobId}
            </Link>{" "}
            in bounty #{v.poolId}:{" "}
            <span className={v.pass ? styles.passText : styles.failText}>{v.pass ? "PoC confirmed" : "PoC rejected"}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

function signerText(attested: string | null, signer: string): string {
  if (attested === null) {
    return "The signature is valid. The enclave registered on Sui could not be checked right now; reload in a moment.";
  }
  return attested === signer
    ? "The signature recovers to the enclave that Sui verified from its hardware attestation."
    : "The signature recovers to an earlier enclave, not the one registered on Sui today.";
}

function Result({ found }: { found: Found }) {
  const { job, enclave, record, publisherConfigured } = found;
  const heading = (
    <h2 id="result">
      <Link href={`/pools/${job.poolId}/jobs/${job.jobId}`}>
        Job #{job.jobId} in bounty #{job.poolId}
      </Link>
    </h2>
  );

  if (job.verdict === null) {
    return (
      <section aria-labelledby="result" className={styles.section}>
        {heading}
        <p className="proseMeasure">The enclave has not signed a verdict for this job yet, so there is nothing to check.</p>
      </section>
    );
  }

  const settled = job.verdict;
  const attested = enclave.status === "verified" ? enclave.identity.enclaveEvmAddress : null;
  const arc = publicArcAddresses();
  return (
    <section aria-labelledby="result" className={styles.section}>
      {heading}
      <p className={settled.pass ? styles.pass : styles.fail}>{settled.pass ? "PoC confirmed" : "PoC rejected"}</p>

      <ol className={styles.checks}>
        <li>
          <h3>Arc settled this verdict</h3>
          <p className="proseMeasure">
            The evaluator contract accepted this verdict from its registered enclave signer and stored its hash.
          </p>
          <HashValue value={settled.txHash} label="verdict transaction" explorerUrl={buildArcTxUrl(settled.txHash)} />
          <HashValue value={settled.verdictHash} label="verdict hash" />
        </li>

        {record === null ? (
          <li>
            <h3>Public record</h3>
            <p className="proseMeasure">
              {publisherConfigured
                ? "There is no public record of this verdict on Walrus. The evaluator publishes each new verdict a few minutes after Arc settles it."
                : "This server is not set up to look for published verdict records."}
            </p>
          </li>
        ) : (
          <>
            <li>
              <h3>The public record matches Arc</h3>
              <p className="proseMeasure">
                The record stored on Walrus hashes to the verdict hash above and carries the same result.
              </p>
              <HashValue value={record.blobId} label="verdict record" explorerUrl={buildWalrusBlobUrl(record.blobId)} />
            </li>
            <li>
              <h3>The attested enclave signed it</h3>
              <p className="proseMeasure">{signerText(attested, record.verdict.enclaveEvmAddress)}</p>
              <HashValue
                value={record.verdict.enclaveEvmAddress}
                label="verdict signer"
                explorerUrl={buildArcAddressUrl(record.verdict.enclaveEvmAddress)}
              />
            </li>
            <li>
              <h3>It carries no PoC</h3>
              <p className="proseMeasure">
                The record holds the result, the balances the enclave measured and whether each step ran. The calls of
                the PoC are not in it.
              </p>
              <table className={styles.trace}>
                <caption>Steps the enclave ran</caption>
                <thead>
                  <tr>
                    <th scope="col">Step</th>
                    <th scope="col">Phase</th>
                    <th scope="col">Result</th>
                    <th scope="col" className={styles.num}>
                      Gas used
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {record.verdict.trace.map((step) => (
                    <tr key={`${step.phase}-${String(step.index)}`}>
                      <td className={styles.num}>{step.index + 1}</td>
                      <td>{step.phase === "setup" ? "Setup" : "PoC"}</td>
                      <td>{step.ok ? "Ran" : "Reverted"}</td>
                      <td className={styles.num}>{step.gasUsed}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <details>
                <summary>Full public record</summary>
                <pre className={styles.json}>{JSON.stringify(record.verdict, null, 2)}</pre>
              </details>
            </li>
            <li>
              <h3>Check it yourself</h3>
              <CheckInBrowser
                record={record.text}
                arc={{ pass: settled.pass, verdictHash: settled.verdictHash, chainId: arc.chainId, verifyingContract: arc.blindEvaluatorAddress }}
              />
            </li>
          </>
        )}
      </ol>
    </section>
  );
}

export default async function VerifyPage({ searchParams }: VerifyPageProps) {
  const params = await searchParams;
  const raw = Array.isArray(params.job) ? params.job[0] : params.job;
  const [lookup, examples] = await Promise.all([lookUp(raw), loadExamples()]);
  const value = lookup.kind === "none" ? "" : lookup.value;

  return (
    <div className="pageStack">
      <div className="pageHead">
        <h1>Check a verdict</h1>
        <p className="proseMeasure">
          Every verdict is signed inside the attested enclave and settled on Arc. Enter a job number, or pick one
          below, to check its signature, its public record and that the record holds no PoC.
        </p>
      </div>

      <form method="get" action="/verify" className={styles.form}>
        <label htmlFor="job">Job number</label>
        <div className={styles.row}>
          <input
            id="job"
            name="job"
            inputMode="numeric"
            autoComplete="off"
            defaultValue={value}
            required
            aria-invalid={lookup.kind === "invalid" ? true : undefined}
            aria-describedby={lookup.kind === "invalid" ? "job-error" : undefined}
          />
          <button type="submit">Check verdict</button>
        </div>
        {lookup.kind === "invalid" ? (
          <p id="job-error" className={styles.error}>
            A job number is a whole number, like 3.
          </p>
        ) : null}
      </form>

      <Examples verdicts={examples} current={value} />

      {lookup.kind === "unknown" ? <p className="proseMeasure">There is no BlindPoC job #{lookup.value} on Arc.</p> : null}
      {lookup.kind === "error" ? <ChainError error={lookup.error} /> : null}
      {lookup.kind === "found" ? <Result found={lookup} /> : null}
    </div>
  );
}
