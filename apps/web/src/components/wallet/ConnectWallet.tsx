"use client";

import { useConnect, useConnection, useConnectors } from "wagmi";
import styles from "./ConnectWallet.module.css";

/** The connect button, or a hint to install a wallet; renders nothing once connected. */
export function ConnectWallet({ purpose }: { purpose: string }) {
  const connection = useConnection();
  const connectors = useConnectors();
  const connect = useConnect();
  const injectedConnector = connectors[0];
  if (connection.address !== undefined) return null;
  if (injectedConnector === undefined) {
    return <p className={styles.muted}>Install a browser wallet such as MetaMask or Rabby to {purpose}.</p>;
  }
  return (
    <div className={styles.row}>
      <button
        type="button"
        className={styles.button}
        onClick={() => {
          connect.mutate({ connector: injectedConnector });
        }}
        disabled={connect.isPending}
      >
        {connect.isPending ? "Connecting…" : "Connect wallet"}
      </button>
      {connect.error !== null ? (
        <span className={styles.error} role="alert">
          The wallet did not connect. Open it and try again.
        </span>
      ) : null}
    </div>
  );
}
