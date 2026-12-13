import { MAINNET_WALRUS_PACKAGE_CONFIG, TESTNET_WALRUS_PACKAGE_CONFIG } from "@mysten/walrus";

/** Whether Walrus is storing new files: its nodes certify the blobs people register. */
export type WalrusWriteHealth = "storing" | "not_storing" | "unknown";

/** Below this many recent registrations there is too little traffic to judge. */
const MIN_REGISTERED = 20;
/** A burst of registrations in less time than this is not enough to judge. */
const MIN_WINDOW_MS = 5 * 60_000;
/** Registrations older than this say nothing about the network right now. */
const MAX_WINDOW_MS = 2 * 60 * 60_000;
/** A healthy network certifies most registered blobs within minutes. */
const MIN_CERTIFIED_RATIO = 0.2;
const EVENTS_PER_QUERY = 50;
const CACHE_MS = 60_000;
const QUERY_TIMEOUT_MS = 5_000;

export const WALRUS_NOT_STORING = "Walrus testnet is not storing new files right now";

const GRAPHQL_URLS: Readonly<Record<string, string>> = {
  testnet: "https://graphql.testnet.sui.io/graphql",
  mainnet: "https://graphql.mainnet.sui.io/graphql",
};

/**
 * Judges from the times (ms) of the latest `BlobRegistered` and `BlobCertified` events: since the
 * oldest of those registrations, did the nodes certify at least a fifth as many blobs?
 */
export function judgeWalrusWrites(registered: readonly number[], certified: readonly number[], nowMs: number): WalrusWriteHealth {
  if (registered.length < MIN_REGISTERED) return "unknown";
  const since = Math.min(...registered);
  if (nowMs - since > MAX_WINDOW_MS || nowMs - since < MIN_WINDOW_MS) return "unknown";
  const certifiedSince = certified.filter((t) => t >= since).length;
  return certifiedSince / registered.length < MIN_CERTIFIED_RATIO ? "not_storing" : "storing";
}

export interface WalrusHealth {
  check(): Promise<WalrusWriteHealth>;
}

export interface WalrusHealthOptions {
  readonly graphqlUrl: string;
  /** The Walrus `System` object; its type names the package that emits the blob events. */
  readonly systemObjectId: string;
  readonly fetch?: typeof fetch;
  readonly now?: () => number;
}

/** Reads the events from Sui GraphQL, at most once a minute; any failure reads as "unknown". */
export function createWalrusHealth(options: WalrusHealthOptions): WalrusHealth {
  const doFetch = options.fetch ?? fetch;
  const now = options.now ?? Date.now;
  let packageId: Promise<string> | null = null;
  let cached: { readonly at: number; readonly value: Promise<WalrusWriteHealth> } | null = null;

  async function query(text: string): Promise<unknown> {
    const res = await doFetch(options.graphqlUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ query: text }),
      signal: AbortSignal.timeout(QUERY_TIMEOUT_MS),
    });
    if (!res.ok) throw new Error(`Sui GraphQL answered ${String(res.status)}`);
    const body = (await res.json()) as { data?: unknown };
    if (body.data === undefined || body.data === null) throw new Error("Sui GraphQL returned no data");
    return body.data;
  }

  function walrusPackage(): Promise<string> {
    // both event reads start together: they share one lookup, retried after a failure
    packageId ??= lookUpPackage().catch((err: unknown) => {
      packageId = null;
      throw err;
    });
    return packageId;
  }

  async function lookUpPackage(): Promise<string> {
    const data = (await query(
      `{ object(address: "${options.systemObjectId}") { asMoveObject { contents { type { repr } } } } }`,
    )) as { object?: { asMoveObject?: { contents?: { type?: { repr?: string } } } } };
    const repr = data.object?.asMoveObject?.contents?.type?.repr;
    const found = repr?.split("::")[0];
    if (found === undefined || !/^0x[0-9a-f]{64}$/.test(found)) throw new Error("the Walrus system object has no package");
    return found;
  }

  async function eventTimes(kind: "BlobRegistered" | "BlobCertified"): Promise<number[]> {
    const pkg = await walrusPackage();
    const data = (await query(
      `{ events(last: ${String(EVENTS_PER_QUERY)}, filter: { type: "${pkg}::events::${kind}" }) { nodes { timestamp } } }`,
    )) as { events?: { nodes?: { timestamp?: string }[] } };
    return (data.events?.nodes ?? []).map((node) => Date.parse(node.timestamp ?? "")).filter((t) => Number.isFinite(t));
  }

  async function read(): Promise<WalrusWriteHealth> {
    try {
      const [registered, certified] = await Promise.all([eventTimes("BlobRegistered"), eventTimes("BlobCertified")]);
      return judgeWalrusWrites(registered, certified, now());
    } catch {
      return "unknown";
    }
  }

  return {
    check() {
      const at = now();
      if (cached === null || at - cached.at >= CACHE_MS) cached = { at, value: read() };
      return cached.value;
    },
  };
}

/** The Sui GraphQL endpoint of a network, or null when there is none to ask. */
export function suiGraphqlUrl(network: string): string | null {
  return GRAPHQL_URLS[network] ?? null;
}

/** A check that never blocks, for servers that cannot ask the network. */
export const WALRUS_HEALTH_UNKNOWN: WalrusHealth = { check: () => Promise.resolve("unknown") };

let shared: WalrusHealth | null = null;

/** The one check of this process, for the Sui network the server is configured for. */
export function getWalrusHealth(network: string): WalrusHealth {
  if (shared !== null) return shared;
  const graphqlUrl = suiGraphqlUrl(network);
  const systemObjectId =
    network === "mainnet"
      ? MAINNET_WALRUS_PACKAGE_CONFIG.systemObjectId
      : network === "testnet"
        ? TESTNET_WALRUS_PACKAGE_CONFIG.systemObjectId
        : null;
  shared = graphqlUrl === null || systemObjectId === null ? WALRUS_HEALTH_UNKNOWN : createWalrusHealth({ graphqlUrl, systemObjectId });
  return shared;
}
