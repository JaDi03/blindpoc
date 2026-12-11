"use client";

import { useState } from "react";
import { sourceArchive, type ProjectSourceFile } from "./source-archive.ts";
import styles from "./Submit.module.css";

interface SourceDownloadProps {
  readonly poolId: string;
  readonly sources: readonly ProjectSourceFile[];
}

/** Saves the bounty's verified source code, without the rules or any PoC, for work in the researcher's own setup. */
export function SourceDownload({ poolId, sources }: SourceDownloadProps) {
  const [error, setError] = useState<string | null>(null);

  function download() {
    setError(null);
    try {
      const zip = sourceArchive(poolId, sources);
      const url = URL.createObjectURL(new Blob([zip as BlobPart], { type: "application/zip" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = `blindpoc-bounty-${poolId}-source.zip`;
      link.click();
      setTimeout(() => {
        URL.revokeObjectURL(url);
      }, 1000);
    } catch {
      setError("The source code could not be packed.");
    }
  }

  if (sources.length === 0) return null;
  return (
    <div className={styles.stack}>
      <div className={styles.row}>
        <button type="button" className={styles.secondary} onClick={download}>
          Download the source code
        </button>
        <span className={styles.muted}>Owner&apos;s code: run it only in an isolated setup. Your PoC stays on this page.</span>
      </div>
      {error !== null ? (
        <p className={styles.error} role="alert">
          {error}
        </p>
      ) : null}
    </div>
  );
}
