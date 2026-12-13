import { loadEnvironmentConfig } from "@blindpoc/core";
import { getWalrusHealth, WALRUS_NOT_STORING } from "../server/walrus-health.ts";

/** Says up front, before anyone fills a form, that Walrus is not storing files; nothing when it is or nobody can tell. */
export async function WalrusNotice() {
  let network: string;
  try {
    network = loadEnvironmentConfig(process.env).sui.network;
  } catch {
    return null;
  }
  if ((await getWalrusHealth(network).check()) !== "not_storing") return null;
  return (
    <section role="status" className="noticeBox">
      <h2>{WALRUS_NOT_STORING}</h2>
      <p className="proseMeasure">Bounties and PoCs are stored on Walrus, so they cannot be sent until it is back. Try again later.</p>
    </section>
  );
}
