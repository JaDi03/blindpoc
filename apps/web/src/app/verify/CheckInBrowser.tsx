"use client";

import { useEffect, useState } from "react";
import { changeOneByte, checkRecord, type ArcSettlement, type CheckState, type RecordChecks } from "./check-record.ts";
import styles from "./Verify.module.css";

const MARK: Record<CheckState, string> = { pass: "Passes", fail: "Fails", skipped: "Not reached" };

function Check({ state, title }: { state: CheckState; title: string }) {
  return (
    <li className={state === "pass" ? styles.checkPass : state === "fail" ? styles.checkFail : styles.checkSkipped}>
      <strong>{MARK[state]}:</strong> {title}
    </li>
  );
}

/** Lets anyone run the checks again in their own browser, and see them fail when one byte changes. */
export function CheckInBrowser({ record, arc }: { record: string; arc: ArcSettlement }) {
  const [text, setText] = useState(record);
  const [checks, setChecks] = useState<RecordChecks | null>(null);

  useEffect(() => {
    let cancelled = false;
    void checkRecord(text, arc).then((result) => {
      if (!cancelled) setChecks(result);
    });
    return () => {
      cancelled = true;
    };
  }, [text, arc]);

  const changed = text !== record;
  return (
    <div className={styles.browserCheck}>
      <p className="proseMeasure">
        Your browser checks the record below again with the same code, against what Arc stored. Change a byte and the
        check fails.
      </p>
      <div className={styles.row}>
        <button
          type="button"
          onClick={() => {
            setText(changeOneByte(text));
          }}
        >
          Change 1 byte
        </button>
        <button
          type="button"
          disabled={!changed}
          onClick={() => {
            setText(record);
          }}
        >
          Restore the record
        </button>
      </div>
      {checks === null ? (
        <p role="status">Checking…</p>
      ) : (
        <div role="status">
          <ul className={styles.browserChecks}>
            <Check state={checks.wellFormed} title="the record is a well formed verdict for this contract" />
            <Check state={checks.matchesArc} title="it hashes to the verdict hash and result Arc settled" />
            <Check
              state={checks.signed}
              title={checks.signer === null ? "the enclave named in it signed it" : `the enclave ${checks.signer} signed it`}
            />
          </ul>
          {checks.reason !== null ? <p className={styles.error}>Reason: {checks.reason}.</p> : null}
        </div>
      )}
      <label htmlFor="record-text">The record {changed ? "(changed)" : "as stored on Walrus"}</label>
      <textarea
        id="record-text"
        className={styles.recordText}
        value={text}
        spellCheck={false}
        onChange={(event) => {
          setText(event.target.value);
        }}
      />
    </div>
  );
}
