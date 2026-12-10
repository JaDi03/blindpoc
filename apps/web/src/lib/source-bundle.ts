import type { RunSpec } from "@blindpoc/core/browser";
import { bytesToHex, hexToBytes, keccak256, sha256, stringToBytes, type Abi, type Hex } from "viem";

/**
 * A bounty's source code: the compiler metadata of each spec contract and every source file it
 * lists. The bytecode in the spec commits to the metadata, and the metadata commits to each file's
 * keccak256, so anyone can check the code without a compiler or trusting who stored it.
 */
export const SOURCE_BUNDLE_KIND = "blindpoc-sources";
export const SOURCE_BUNDLE_VERSION = 1;
export const MAX_SOURCE_BUNDLE_BYTES = 2 * 1024 * 1024;
/** Largest single source file read from the owner's disk. */
export const MAX_SOURCE_FILE_BYTES = 1024 * 1024;
/** solc hashes the metadata as one IPFS UnixFS chunk, which holds at most this many bytes. */
const IPFS_CHUNK_BYTES = 262_144;
/** CBOR `"ipfs": bytes(34)` followed by the sha2-256 multihash prefix. */
const IPFS_KEY = [0x64, 0x69, 0x70, 0x66, 0x73, 0x58, 0x22, 0x12, 0x20];
const KECCAK = /^0x[0-9a-f]{64}$/;

export class SourceBundleError extends Error {
  override readonly name = "SourceBundleError";
}

export interface SourceFile {
  readonly path: string;
  readonly content: string;
}

export interface ContractSource {
  readonly name: string;
  readonly abi: Abi;
  /** The contract's own file first, then the files it imports. */
  readonly files: readonly SourceFile[];
}

export interface CompilerMetadata {
  /** Source path to the keccak256 of its content. */
  readonly sources: ReadonlyMap<string, Hex>;
  readonly abi: Abi;
  /** The path of the file that defines the contract, when the metadata names it. */
  readonly target: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function varint(value: number): number[] {
  const out: number[] = [];
  let n = value;
  while (n >= 0x80) {
    out.push((n & 0x7f) | 0x80);
    n = Math.floor(n / 128);
  }
  out.push(n);
  return out;
}

function field(tag: number, bytes: Uint8Array): Uint8Array {
  const head = [tag, ...varint(bytes.length)];
  const out = new Uint8Array(head.length + bytes.length);
  out.set(head);
  out.set(bytes, head.length);
  return out;
}

/** The sha2-256 digest inside the IPFS CIDv0 that solc computes for a file of one chunk. */
export function ipfsDigest(content: Uint8Array): Hex {
  if (content.length > IPFS_CHUNK_BYTES) {
    throw new SourceBundleError("The compiler metadata is larger than 256 KiB, so its hash cannot be checked here.");
  }
  // UnixFS Data { Type: File, Data, filesize } wrapped in a dag-pb PBNode { Data }
  const data = field(0x12, content);
  const size = varint(content.length);
  const unixfs = new Uint8Array(2 + data.length + 1 + size.length);
  unixfs.set([0x08, 0x02]);
  unixfs.set(data, 2);
  unixfs.set([0x18, ...size], 2 + data.length);
  return sha256(field(0x0a, unixfs));
}

/** The metadata digest solc appended to the bytecode, or null when there is none. */
export function metadataDigestInCode(code: Hex): Hex | null {
  const bytes = hexToBytes(code);
  if (bytes.length < 2) return null;
  const cborLength = ((bytes[bytes.length - 2] ?? 0) << 8) | (bytes[bytes.length - 1] ?? 0);
  if (cborLength + 2 > bytes.length) return null;
  const cbor = bytes.subarray(bytes.length - 2 - cborLength, bytes.length - 2);
  for (let i = 0; i + IPFS_KEY.length + 32 <= cbor.length; i++) {
    if (IPFS_KEY.every((b, j) => cbor[i + j] === b)) {
      return bytesToHex(cbor.subarray(i + IPFS_KEY.length, i + IPFS_KEY.length + 32));
    }
  }
  return null;
}

function parseMetadata(raw: string): CompilerMetadata {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new SourceBundleError("The compiler metadata is not valid JSON.");
  }
  if (!isRecord(parsed) || !isRecord(parsed.sources) || !isRecord(parsed.output) || !Array.isArray(parsed.output.abi)) {
    throw new SourceBundleError("The compiler metadata has no source list or ABI.");
  }
  const sources = new Map<string, Hex>();
  for (const [path, entry] of Object.entries(parsed.sources)) {
    const hash = isRecord(entry) && typeof entry.keccak256 === "string" ? entry.keccak256.toLowerCase() : "";
    if (!KECCAK.test(hash)) throw new SourceBundleError(`The compiler metadata has no hash for ${path}.`);
    sources.set(path, hash as Hex);
  }
  const targets = isRecord(parsed.settings) && isRecord(parsed.settings.compilationTarget) ? Object.keys(parsed.settings.compilationTarget) : [];
  const target = targets.length === 1 && targets[0] !== undefined && sources.has(targets[0]) ? targets[0] : null;
  return { sources, abi: parsed.output.abi as Abi, target };
}

/** Checks that `metadata` is what `creationCode` was compiled with, and returns it parsed. */
export function checkMetadata(creationCode: Hex, metadata: string): CompilerMetadata {
  const inCode = metadataDigestInCode(creationCode);
  if (inCode === null) {
    throw new SourceBundleError(
      "The bytecode carries no metadata hash, so its source code cannot be checked. Build with the default bytecode_hash.",
    );
  }
  if (ipfsDigest(stringToBytes(metadata)) !== inCode) {
    throw new SourceBundleError("The compiler metadata in this file does not match its bytecode. Rebuild and choose the new file.");
  }
  return parseMetadata(metadata);
}

/**
 * A source file read from disk, keyed by the hashes the compiler metadata may list for it: its bytes
 * as they are, and with CRLF line ends turned into LF, which Foundry does before compiling on Windows.
 */
export function indexSourceFile(bytes: Uint8Array): { readonly hash: Hex; readonly content: string }[] {
  if (bytes.length > MAX_SOURCE_FILE_BYTES) return [];
  let content: string;
  try {
    // keep a byte order mark: it is part of what the compiler hashed
    content = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return [];
  }
  const entries = [{ hash: keccak256(bytes), content }];
  if (content.includes("\r\n")) {
    const lf = content.replaceAll("\r\n", "\n");
    entries.push({ hash: keccak256(stringToBytes(lf)), content: lf });
  }
  return entries;
}

export interface BundleContract {
  readonly name: string;
  readonly creationCode: Hex;
  readonly metadata: string;
}

export interface MissingSources {
  readonly name: string;
  readonly paths: readonly string[];
}

/** Source paths that no chosen file matches, per contract; empty lists when everything is there. */
export function missingSources(contracts: readonly BundleContract[], files: ReadonlyMap<Hex, string>): MissingSources[] {
  return contracts.map((contract) => ({
    name: contract.name,
    paths: [...checkMetadata(contract.creationCode, contract.metadata).sources]
      .filter(([, hash]) => !files.has(hash))
      .map(([path]) => path),
  }));
}

/** The bundle of `contracts`, in spec order. Throws when a listed file is missing. */
export function buildSourceBundle(specHash: Hex, contracts: readonly BundleContract[], files: ReadonlyMap<Hex, string>): string {
  const sources = new Map<Hex, string>();
  for (const contract of contracts) {
    for (const [path, hash] of checkMetadata(contract.creationCode, contract.metadata).sources) {
      const content = files.get(hash);
      if (content === undefined) throw new SourceBundleError(`${path} of ${contract.name} is missing.`);
      sources.set(hash, content);
    }
  }
  return JSON.stringify({
    kind: SOURCE_BUNDLE_KIND,
    version: SOURCE_BUNDLE_VERSION,
    specHash: specHash.toLowerCase(),
    contracts: contracts.map((c) => ({ name: c.name, metadata: c.metadata })),
    sources: Object.fromEntries([...sources].sort(([a], [b]) => (a < b ? -1 : 1))),
  });
}

/** The spec hash a bundle claims to belong to, or null when the text is not a bundle. */
export function bundleSpecHash(text: string): Hex | null {
  try {
    const raw: unknown = JSON.parse(text);
    if (isRecord(raw) && raw.kind === SOURCE_BUNDLE_KIND && typeof raw.specHash === "string" && KECCAK.test(raw.specHash)) {
      return raw.specHash as Hex;
    }
  } catch {
    // not a bundle
  }
  return null;
}

/**
 * Checks a bundle against the spec it claims and returns each contract's ABI and files.
 * Throws `SourceBundleError` unless every file of every contract matches the bytecode.
 */
export function verifySourceBundle(text: string, spec: RunSpec, specHash: Hex): ContractSource[] {
  if (stringToBytes(text).length > MAX_SOURCE_BUNDLE_BYTES) throw new SourceBundleError("The source code is larger than 2 MiB.");
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new SourceBundleError("The source code file is not valid JSON.");
  }
  if (!isRecord(raw) || raw.kind !== SOURCE_BUNDLE_KIND || raw.version !== SOURCE_BUNDLE_VERSION) {
    throw new SourceBundleError("The file is not a BlindPoC source code file.");
  }
  if (Object.keys(raw).some((key) => !["kind", "version", "specHash", "contracts", "sources"].includes(key))) {
    throw new SourceBundleError("The source code file has unknown fields.");
  }
  if (typeof raw.specHash !== "string" || raw.specHash.toLowerCase() !== specHash.toLowerCase()) {
    throw new SourceBundleError("The source code belongs to other rules.");
  }
  const { contracts, sources } = raw;
  if (!Array.isArray(contracts) || contracts.length !== spec.contracts.length || !isRecord(sources)) {
    throw new SourceBundleError("The source code does not list the same contracts as the rules.");
  }
  const used = new Set<string>();
  const out = spec.contracts.map((specContract, i): ContractSource => {
    const entry: unknown = contracts[i];
    if (!isRecord(entry) || entry.name !== specContract.name || typeof entry.metadata !== "string") {
      throw new SourceBundleError(`Contract ${String(i + 1)} of the source code is not ${specContract.name}.`);
    }
    const metadata = checkMetadata(specContract.creationCode, entry.metadata);
    const files: SourceFile[] = [];
    for (const [path, hash] of metadata.sources) {
      const content = sources[hash];
      if (typeof content !== "string" || keccak256(stringToBytes(content)) !== hash) {
        throw new SourceBundleError(`${path} is missing or does not match the bytecode.`);
      }
      used.add(hash);
      files.push({ path, content });
    }
    files.sort((a, b) => Number(b.path === metadata.target) - Number(a.path === metadata.target));
    return { name: specContract.name, abi: metadata.abi, files };
  });
  if (Object.keys(sources).some((hash) => !used.has(hash))) {
    throw new SourceBundleError("The source code holds files no contract was compiled from.");
  }
  return out;
}
