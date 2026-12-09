import { ChainUnavailableError } from "../server/chain/instance.ts";

/** What a page shows when it cannot read the chain, in the visitor's terms. */
export function ChainError({ error }: { error: unknown }) {
  const notConfigured = error instanceof ChainUnavailableError;
  return (
    <section role="alert" className="noticeBox">
      <h2>{notConfigured ? "Chain data is not set up on this server" : "Arc or Sui could not be reached"}</h2>
      <p className="proseMeasure">
        {notConfigured
          ? "The server's chain settings are incomplete, so it cannot read bounties or verdicts yet."
          : "Nothing shown here is out of date: the page shows no data instead. Reload in a moment."}
      </p>
    </section>
  );
}
