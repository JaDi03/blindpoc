import { arcTestnet } from "viem/chains";
import { createConfig, http, injected } from "wagmi";
import { PUBLIC_NETWORK } from "../../config/public-network.mjs";

export const ARC_CHAIN = arcTestnet;

export const wagmiConfig = createConfig({
  chains: [arcTestnet],
  connectors: [injected()],
  transports: { [arcTestnet.id]: http(PUBLIC_NETWORK.arcRpcUrl) },
  ssr: true,
});
