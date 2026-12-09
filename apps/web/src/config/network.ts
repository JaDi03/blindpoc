export const NETWORK_CONFIG = {
  arc: {
    name: "Arc Testnet",
    chainId: 5042002,
    explorerBaseUrl: "https://explorer.testnet.arc.io",
  },
  sui: {
    name: "Sui Testnet",
    explorerBaseUrl: "https://suiscan.xyz/testnet",
  },
  walrus: {
    explorerBaseUrl: "https://walruscan.com/testnet",
  },
} as const;

const HEX_TX_REGEX = /^0x[a-fA-F0-9]{64}$/;
const HEX_ADDR_REGEX = /^0x[a-fA-F0-9]{40}$/;
const SUI_DIGEST_REGEX = /^[1-9A-HJ-NP-Za-km-z]{32,64}$/;
const SUI_OBJECT_REGEX = /^0x[a-fA-F0-9]{64}$/;
const WALRUS_BLOB_REGEX = /^[A-Za-z0-9_-]{43}$/;

export function buildArcTxUrl(txHash: string): string | null {
  if (!HEX_TX_REGEX.test(txHash)) return null;
  return `${NETWORK_CONFIG.arc.explorerBaseUrl}/tx/${txHash}`;
}

export function buildArcAddressUrl(address: string): string | null {
  if (!HEX_ADDR_REGEX.test(address)) return null;
  return `${NETWORK_CONFIG.arc.explorerBaseUrl}/address/${address}`;
}

export function buildSuiTxUrl(digest: string): string | null {
  if (!SUI_DIGEST_REGEX.test(digest)) return null;
  return `${NETWORK_CONFIG.sui.explorerBaseUrl}/tx/${digest}`;
}

export function buildSuiObjectUrl(objectId: string): string | null {
  if (!SUI_OBJECT_REGEX.test(objectId)) return null;
  return `${NETWORK_CONFIG.sui.explorerBaseUrl}/object/${objectId}`;
}

export function buildWalrusBlobUrl(blobId: string): string | null {
  if (!WALRUS_BLOB_REGEX.test(blobId)) return null;
  return `${NETWORK_CONFIG.walrus.explorerBaseUrl}/blob/${blobId}`;
}
