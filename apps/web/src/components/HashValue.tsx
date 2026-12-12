"use client";

import { useState } from "react";
import styles from "./HashValue.module.css";

interface HashValueProps {
  value: string;
  label: string;
  explorerUrl?: string | null;
  truncate?: boolean;
}

function formatShort(value: string): string {
  if (value.length <= 18) return value;
  return `${value.slice(0, 10)}...${value.slice(-6)}`;
}

export function HashValue({
  value,
  label,
  explorerUrl = null,
  truncate = true,
}: HashValueProps) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => {
        setCopied(false);
      }, 2000);
    } catch {
      setCopied(false);
    }
  }

  return (
    <span className={styles.wrap}>
      <bdi className={styles.value} title={value}>
        {truncate ? formatShort(value) : value}
      </bdi>
      <button
        type="button"
        className={styles.action}
        onClick={() => {
          void handleCopy();
        }}
        aria-label={copied ? `Copied ${label}` : `Copy ${label}`}
      >
        {copied ? "Copied" : "Copy"}
      </button>
      {explorerUrl ? (
        <a
          href={explorerUrl}
          target="_blank"
          rel="noopener noreferrer"
          className={styles.action}
          aria-label={`Open ${label} in explorer`}
        >
          Explorer
        </a>
      ) : null}
      <span role="status" className={styles.live}>
        {copied ? `${label} copied to clipboard` : ""}
      </span>
    </span>
  );
}
