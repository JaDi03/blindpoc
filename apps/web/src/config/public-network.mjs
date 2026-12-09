// Public endpoints the browser talks to on testnet; next.config.mjs builds the CSP from this list.
export const PUBLIC_NETWORK = {
  suiNetwork: "testnet",
  suiGrpcUrl: "https://fullnode.testnet.sui.io:443",
  // URLs of the Seal key servers registered on Sui testnet for the default server ids
  sealKeyServerUrls: [
    "https://seal-key-server-testnet-1.mystenlabs.com",
    "https://seal-key-server-testnet-2.mystenlabs.com",
  ],
  arcRpcUrl: "https://rpc.testnet.arc.io",
  // the pool owner's browser reads the encrypted PoC from here
  walrusAggregatorUrl: "https://aggregator.walrus-testnet.walrus.space",
};

/** Origins for the CSP `connect-src` directive. */
export function connectSources() {
  const urls = [
    PUBLIC_NETWORK.suiGrpcUrl,
    PUBLIC_NETWORK.arcRpcUrl,
    PUBLIC_NETWORK.walrusAggregatorUrl,
    ...PUBLIC_NETWORK.sealKeyServerUrls,
  ];
  return [...new Set(urls.map((url) => url.replace(/:443$/, "").replace(/\/$/, "")))];
}
