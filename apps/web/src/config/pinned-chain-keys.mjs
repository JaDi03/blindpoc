import { morseConfig } from "@arcadiasystems/morse-sdk";

/**
 * Public chain values copied into the browser bundle at build time, so the page decides on its own
 * which contracts get the bond and which enclave can open the PoC. An allowlist: nothing else from
 * the environment reaches the bundle.
 *
 * @type {readonly string[]}
 */
export const PINNED_CHAIN_KEYS = [
  "ARC_CHAIN_ID",
  "USDC_ADDRESS",
  "MULTICALL3_FROM_ADDRESS",
  "ESCROW_ADDRESS",
  "BLIND_EVALUATOR_ADDRESS",
  "BOUNTY_POOL_ADDRESS",
  "SUI_NETWORK",
  "SUI_POC_BOX_PACKAGE_ID",
  "SEAL_KEY_SERVER_IDS",
  "SEAL_THRESHOLD",
  "SUI_ENCLAVE_PACKAGE_ID",
  "SUI_APP_PACKAGE_ID",
  "SUI_ENCLAVE_MODULE",
  "SUI_APP_MODULE",
  "SUI_APP_TYPE",
  "SUI_ENCLAVE_CONFIG_ID",
  "ENCLAVE_PCR0",
  "ENCLAVE_PCR1",
  "ENCLAVE_PCR2",
];

/**
 * The allowlisted values of `env`; Seal key servers default to the SDK's list, as on the server.
 *
 * @param {Readonly<Record<string, string | undefined>>} env
 * @returns {Record<string, string>}
 */
export function pinnedChainValues(env) {
  /** @type {Record<string, string>} */
  const values = {};
  for (const key of PINNED_CHAIN_KEYS) {
    const value = env[key]?.trim();
    if (value) values[key] = value;
  }
  if (values.SEAL_KEY_SERVER_IDS === undefined) {
    const network = values.SUI_NETWORK === "mainnet" ? "mainnet" : "testnet";
    values.SEAL_KEY_SERVER_IDS = morseConfig({ network }).sealKeyServers.map((server) => server.objectId).join(",");
  }
  return values;
}
