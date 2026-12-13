import { loadEnvironmentConfig } from "@blindpoc/core";
import { jsonResponse } from "../../../../server/submit/http.ts";
import { getWalrusHealth, WALRUS_NOT_STORING } from "../../../../server/walrus-health.ts";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** Whether Walrus is storing new files right now; null when it cannot be told. */
export async function GET(): Promise<Response> {
  let network: string;
  try {
    network = loadEnvironmentConfig(process.env).sui.network;
  } catch {
    return jsonResponse({ storing: null });
  }
  const health = await getWalrusHealth(network).check();
  if (health === "not_storing") return jsonResponse({ storing: false, message: WALRUS_NOT_STORING });
  return jsonResponse({ storing: health === "storing" ? true : null });
}
