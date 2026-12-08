"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState, type SubmitEvent } from "react";
import { HashValue } from "../../components/HashValue.tsx";
import { LifecycleStrip } from "../../components/LifecycleStrip.tsx";
import { buildArcAddressUrl } from "../../config/network.ts";
import { dataSource, tamperOneByte } from "../../data/index.ts";
import type {
  JobRecord,
  SignedVerdictBundle,
  VerificationReport,
} from "../../data/types.ts";
import styles from "./VerifierClient.module.css";

interface VerifierClientProps {
  jobIdParam: string | null;
  initialJob: JobRecord | null;
  initialReport: VerificationReport | null;
  initialError: string | null;
}

interface TamperState {
  bundle: SignedVerdictBundle;
  byteIndex: number;
  originalByte: string;
  mutatedByte: string;
}

export function VerifierClient({
  jobIdParam,
  initialJob,
  initialReport,
  initialError,
}: VerifierClientProps) {
  const router = useRouter();
  const [inputValue, setInputValue] = useState(jobIdParam ?? "");
  const [tamperState, setTamperState] = useState<TamperState | null>(null);
  const [report, setReport] = useState<VerificationReport | null>(initialReport);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    setInputValue(jobIdParam ?? "");
    setTamperState(null);
    setReport(initialReport);
    setFormError(null);
  }, [jobIdParam, initialReport]);

  function handleSearch(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = inputValue.trim();
    if (!/^\d+$/.test(trimmed)) {
      setFormError("Enter a decimal job ID (for example: 101 or 102).");
      return;
    }
    setFormError(null);
    router.push(`/verify?job=${trimmed}`);
  }

  async function handleTamperToggle() {
    if (!initialJob) return;
    if (tamperState !== null) {
      setTamperState(null);
      const cleanReport = await dataSource.verifyVerdict(initialJob.bundle);
      setReport(cleanReport);
      return;
    }

    const tampered = tamperOneByte(initialJob.bundle, "verdictJson");
    const tamperedReport = await dataSource.verifyVerdict(tampered.tampered);
    setTamperState({
      bundle: tampered.tampered,
      byteIndex: tampered.byteIndex,
      originalByte: tampered.originalByte,
      mutatedByte: tampered.mutatedByte,
    });
    setReport(tamperedReport);
  }

  const activeBundle = tamperState?.bundle ?? initialJob?.bundle ?? null;

  return (
    <div className={styles.stack}>
      <section className={styles.intro} aria-labelledby="verify-title">
        <h1 id="verify-title">Public Verifier</h1>
        <p className="proseMeasure">
          Re-verify any settled BlindPoC job in the browser without a wallet:
          check the verdict JSON hash, description hash, and EIP-712 enclave
          signature recovery.
        </p>
      </section>

      <form className={styles.searchForm} onSubmit={handleSearch} noValidate>
        <div className={styles.fieldGroup}>
          <label htmlFor="job-id-input" className={styles.label}>
            Job ID (decimal)
          </label>
          <input
            id="job-id-input"
            name="job"
            type="text"
            inputMode="numeric"
            value={inputValue}
            onChange={(event) => {
              setInputValue(event.target.value);
            }}
            placeholder="101"
            aria-invalid={formError !== null}
            aria-describedby={formError !== null ? "job-id-error" : undefined}
            className={styles.input}
          />
          {formError !== null ? (
            <span id="job-id-error" role="alert" className={styles.statusFail}>
              {formError}
            </span>
          ) : null}
        </div>
        <button type="submit" className={styles.primaryButton}>
          Verify job
        </button>
      </form>

      {jobIdParam === null ? (
        <section className={styles.noticeBox} aria-label="Empty verifier state">
          <h2>Select a job to verify</h2>
          <p className="proseMeasure">
            Enter a decimal job ID above or open one of the settled demo jobs:
          </p>
          <div className={styles.quickLinks}>
            <Link href="/verify?job=101" className={styles.secondaryButton}>
              Job #101 (Exploit / PASS)
            </Link>
            <Link href="/verify?job=102" className={styles.secondaryButton}>
              Job #102 (Reject / FAIL)
            </Link>
          </div>
        </section>
      ) : initialError !== null ? (
        <section className={styles.bannerFail} role="alert">
          <h2>Invalid job query</h2>
          <p className="proseMeasure">{initialError}</p>
          <div className={styles.quickLinks}>
            <Link href="/verify?job=101" className={styles.secondaryButton}>
              Open Job #101
            </Link>
          </div>
        </section>
      ) : initialJob === null ? (
        <section className={styles.noticeBox} role="status">
          <h2>Job #{jobIdParam} not found</h2>
          <p className="proseMeasure">
            No settled BlindPoC record exists for job #{jobIdParam} in this
            demo dataset. Try one of the seeded jobs below.
          </p>
          <div className={styles.quickLinks}>
            <Link href="/verify?job=101" className={styles.secondaryButton}>
              Job #101 (Exploit / PASS)
            </Link>
            <Link href="/verify?job=102" className={styles.secondaryButton}>
              Job #102 (Reject / FAIL)
            </Link>
          </div>
        </section>
      ) : report !== null && activeBundle !== null ? (
        <>
          <section
            className={report.valid ? styles.bannerPass : styles.bannerFail}
            role="status"
            aria-label="Cryptographic verification result"
          >
            <div className={styles.bannerRow}>
              <div>
                <h2
                  className={
                    report.valid ? styles.statusPass : styles.statusFail
                  }
                >
                  {report.valid
                    ? "VERIFIED: SIGNATURE & HASHES MATCH"
                    : "VERIFICATION FAILED: PAYLOAD TAMPERED"}
                </h2>
                <p className="proseMeasure">
                  {report.valid
                    ? "EIP-712 signer recovery matches the expected enclave address and every hash matches."
                    : "Computed verdictHash changed, so EIP-712 recovery does not match the enclave address."}
                </p>
              </div>
              <button
                type="button"
                className={
                  tamperState === null
                    ? styles.dangerButton
                    : styles.secondaryButton
                }
                onClick={() => {
                  void handleTamperToggle();
                }}
              >
                {tamperState === null ? "Tamper 1 byte" : "Restore original"}
              </button>
            </div>
            {tamperState !== null ? (
              <p className={styles.tamperNote}>
                Mutated verdictJson byte[{tamperState.byteIndex}] from{" "}
                {tamperState.originalByte} to {tamperState.mutatedByte}.
              </p>
            ) : null}
          </section>

          <section className={styles.sectionBox} aria-labelledby="proof-title">
            <h2 id="proof-title">
              Job #{initialJob.id} cryptographic proof
            </h2>
            <div className={styles.tableWrap}>
              <table className={styles.dataTable}>
                <thead>
                  <tr>
                    <th scope="col">Check</th>
                    <th scope="col">Result</th>
                    <th scope="col">Value</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>verdictHash match</td>
                    <td
                      className={
                        report.verdictHashMatches
                          ? styles.statusPass
                          : styles.statusFail
                      }
                    >
                      {report.verdictHashMatches ? "PASS" : "FAIL"}
                    </td>
                    <td>
                      <HashValue
                        value={report.computedVerdictHash}
                        label="Computed verdictHash"
                      />
                    </td>
                  </tr>
                  <tr>
                    <td>descriptionHash match</td>
                    <td
                      className={
                        report.descriptionHashMatches
                          ? styles.statusPass
                          : styles.statusFail
                      }
                    >
                      {report.descriptionHashMatches ? "PASS" : "FAIL"}
                    </td>
                    <td>
                      <HashValue
                        value={report.computedDescriptionHash}
                        label="Computed descriptionHash"
                      />
                    </td>
                  </tr>
                  <tr>
                    <td>Enclave signer match</td>
                    <td
                      className={
                        report.signerMatches
                          ? styles.statusPass
                          : styles.statusFail
                      }
                    >
                      {report.signerMatches ? "PASS" : "FAIL"}
                    </td>
                    <td>
                      <HashValue
                        value={
                          report.recoveredAddress ?? "recovery failed"
                        }
                        label="Recovered signer"
                        explorerUrl={
                          report.recoveredAddress
                            ? buildArcAddressUrl(report.recoveredAddress)
                            : null
                        }
                      />
                    </td>
                  </tr>
                  <tr>
                    <td>Expected enclave</td>
                    <td>INFO</td>
                    <td>
                      <HashValue
                        value={report.expectedEnclaveAddress}
                        label="Expected enclave address"
                        explorerUrl={buildArcAddressUrl(
                          report.expectedEnclaveAddress,
                        )}
                      />
                    </td>
                  </tr>
                  <tr>
                    <td>EIP-712 digest</td>
                    <td>INFO</td>
                    <td>
                      <HashValue value={report.digest} label="EIP-712 digest" />
                    </td>
                  </tr>
                  <tr>
                    <td>PoC deliverable sha256</td>
                    <td>INFO</td>
                    <td>
                      <HashValue
                        value={activeBundle.verdict.deliverable}
                        label="Deliverable sha256"
                      />
                    </td>
                  </tr>
                  <tr>
                    <td>Signature (65 bytes)</td>
                    <td>INFO</td>
                    <td>
                      <HashValue
                        value={activeBundle.signature}
                        label="Enclave signature"
                      />
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <section className={styles.sectionBox} aria-labelledby="trace-title">
            <h2 id="trace-title">Execution trace (no exploit leaked)</h2>
            <div className={styles.tableWrap}>
              <table className={styles.dataTable}>
                <thead>
                  <tr>
                    <th scope="col">Step</th>
                    <th scope="col">Phase</th>
                    <th scope="col">Status</th>
                    <th scope="col">Gas used</th>
                  </tr>
                </thead>
                <tbody>
                  {activeBundle.verdict.trace.map((step) => (
                    <tr key={step.index}>
                      <td className="mono tabular">{step.index}</td>
                      <td>{step.phase}</td>
                      <td
                        className={
                          step.ok ? styles.statusPass : styles.statusFail
                        }
                      >
                        {step.ok ? "OK" : "REVERT"}
                      </td>
                      <td className="mono tabular">
                        {step.gasUsed.toLocaleString("en-US")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <pre className={styles.preBlock}>{activeBundle.verdictJson}</pre>
          </section>

          <section
            className={styles.sectionBox}
            aria-labelledby="lifecycle-title"
          >
            <h2 id="lifecycle-title">On-chain lifecycle</h2>
            <LifecycleStrip steps={initialJob.steps} />
          </section>
        </>
      ) : null}
    </div>
  );
}
