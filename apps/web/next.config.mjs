import process from "node:process";
import { pinnedChainValues } from "./src/config/pinned-chain-keys.mjs";

// the Content-Security-Policy is set per request in src/proxy.ts, with a fresh nonce
/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  env: {
    BLINDPOC_PUBLIC_CHAIN_CONFIG: JSON.stringify(pinnedChainValues(process.env)),
  },
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  // loaded from node_modules at run time: Walrus reads its wasm file next to its own code
  serverExternalPackages: ["@mysten/walrus", "@mysten/walrus-wasm"],
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "no-referrer" },
          {
            key: "Permissions-Policy",
            value: "camera=(), microphone=(), geolocation=()",
          },
        ],
      },
    ];
  },
};

export default nextConfig;
