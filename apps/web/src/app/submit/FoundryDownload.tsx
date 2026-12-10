"use client";

import { parseSpecJson, type PocStep } from "@blindpoc/core/browser";
import { useState } from "react";
import { buildFoundryProject, zipProject, type ProjectSourceFile } from "./foundry-project.ts";
import styles from "./Submit.module.css";

interface FoundryDownloadProps {
  readonly poolId: string;
  readonly specJson: string;
  readonly steps: readonly PocStep[] | null;
  readonly sources: readonly ProjectSourceFile[];
}

/** Saves the bounty and the PoC as a Foundry project that passes `forge test` only when the evaluator would pay. */
export function FoundryDownload({ poolId, specJson, steps, sources }: FoundryDownloadProps) {
  const [error, setError] = useState<string | null>(null);

  function download() {
    if (steps === null) return;
    setError(null);
    try {
      const folder = `blindpoc-bounty-${poolId}`;
      const zip = zipProject(buildFoundryProject(poolId, specJson, parseSpecJson(specJson), steps, sources), folder);
      const url = URL.createObjectURL(new Blob([zip as BlobPart], { type: "application/zip" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = `${folder}.zip`;
      link.click();
      setTimeout(() => {
        URL.revokeObjectURL(url);
      }, 1000);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The project could not be built.");
    }
  }

  return (
    <div className={styles.stack}>
      <div className={styles.row}>
        <button type="button" className={styles.secondary} disabled={steps === null} onClick={download}>
          Download as a Foundry project
        </button>
        <span className={styles.muted}>Run it with forge test; it passes only when the evaluator would pay.</span>
      </div>
      {error !== null ? (
        <p className={styles.error} role="alert">
          {error}
        </p>
      ) : null}
    </div>
  );
}
