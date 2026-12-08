import {
  bytesToHex,
  hashDomain,
  hashStruct,
  hashTypedData,
  keccak256,
  recoverTypedDataAddress,
  stringToBytes,
  toBytes,
  type Hex,
} from "viem";
import type {
  Eip712DomainConfig,
  PublicVerdict,
  SignedVerdictBundle,
  VerificationReport,
} from "./types.ts";

export const BLIND_EVALUATOR_DOMAIN_DEFAULTS = {
  name: "BlindEvaluator",
  version: "2",
  chainId: 5042002,
} as const;

export const VERDICT_TYPES = {
  Verdict: [
    { name: "jobId", type: "uint256" },
    { name: "deliverable", type: "bytes32" },
    { name: "descriptionHash", type: "bytes32" },
    { name: "pass", type: "bool" },
    { name: "verdictHash", type: "bytes32" },
  ],
} as const;

export const VERDICT_TYPEHASH_SIGNATURE =
  "Verdict(uint256 jobId,bytes32 deliverable,bytes32 descriptionHash,bool pass,bytes32 verdictHash)";

export function canonicalizeVerdict(verdict: PublicVerdict): string {
  const ordered = {
    jobId: verdict.jobId,
    specHash: verdict.specHash,
    deliverable: verdict.deliverable,
    pass: verdict.pass,
    targetBalance: verdict.targetBalance,
    totalClaims: verdict.totalClaims,
    attackerProfit: verdict.attackerProfit,
    trace: verdict.trace.map((step) => ({
      index: step.index,
      phase: step.phase,
      ok: step.ok,
      gasUsed: step.gasUsed,
    })),
    enclaveAddress: verdict.enclaveAddress,
  };
  return JSON.stringify(ordered);
}

export function computeVerdictHash(verdictJson: string): Hex {
  return keccak256(stringToBytes(verdictJson));
}

export function computeDescriptionHash(description: string): Hex {
  return keccak256(stringToBytes(description));
}

export function computeVerdictTypehash(): Hex {
  return keccak256(stringToBytes(VERDICT_TYPEHASH_SIGNATURE));
}

export function computeDomainSeparator(domain: Eip712DomainConfig): Hex {
  return hashDomain({
    domain: {
      name: domain.name,
      version: domain.version,
      chainId: BigInt(domain.chainId),
      verifyingContract: domain.verifyingContract,
    },
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
    },
  });
}

export function computeVerdictStructHash(message: {
  jobId: bigint;
  deliverable: Hex;
  descriptionHash: Hex;
  pass: boolean;
  verdictHash: Hex;
}): Hex {
  return hashStruct({
    data: message,
    primaryType: "Verdict",
    types: VERDICT_TYPES,
  });
}

export function computeVerdictDigest(bundle: SignedVerdictBundle): Hex {
  return hashTypedData({
    domain: {
      name: bundle.domain.name,
      version: bundle.domain.version,
      chainId: bundle.domain.chainId,
      verifyingContract: bundle.domain.verifyingContract,
    },
    types: VERDICT_TYPES,
    primaryType: "Verdict",
    message: {
      jobId: BigInt(bundle.verdict.jobId),
      deliverable: bundle.verdict.deliverable,
      descriptionHash: bundle.descriptionHash,
      pass: bundle.verdict.pass,
      verdictHash: bundle.verdictHash,
    },
  });
}

export async function verifyVerdictBundle(
  bundle: SignedVerdictBundle,
): Promise<VerificationReport> {
  const computedVerdictHash = computeVerdictHash(bundle.verdictJson);
  const computedDescriptionHash = computeDescriptionHash(bundle.description);
  const verdictHashMatches =
    computedVerdictHash.toLowerCase() === bundle.verdictHash.toLowerCase();
  const descriptionHashMatches =
    computedDescriptionHash.toLowerCase() ===
    bundle.descriptionHash.toLowerCase();

  let digest: Hex;
  try {
    digest = computeVerdictDigest(bundle);
  } catch (err) {
    return {
      valid: false,
      verdictHashMatches,
      computedVerdictHash,
      expectedVerdictHash: bundle.verdictHash,
      computedDescriptionHash,
      expectedDescriptionHash: bundle.descriptionHash,
      descriptionHashMatches,
      digest: "0x",
      recoveredAddress: null,
      expectedEnclaveAddress: bundle.verdict.enclaveAddress,
      signerMatches: false,
      error: err instanceof Error ? err.message : "Failed to compute EIP-712 digest",
    };
  }

  let recoveredAddress: Hex | null = null;
  let error: string | null = null;
  try {
    recoveredAddress = await recoverTypedDataAddress({
      domain: {
        name: bundle.domain.name,
        version: bundle.domain.version,
        chainId: bundle.domain.chainId,
        verifyingContract: bundle.domain.verifyingContract,
      },
      types: VERDICT_TYPES,
      primaryType: "Verdict",
      message: {
        jobId: BigInt(bundle.verdict.jobId),
        deliverable: bundle.verdict.deliverable,
        descriptionHash: computedDescriptionHash,
        pass: bundle.verdict.pass,
        verdictHash: computedVerdictHash,
      },
      signature: bundle.signature,
    });
  } catch (err) {
    error = err instanceof Error ? err.message : "Invalid ECDSA signature";
  }

  const signerMatches =
    recoveredAddress !== null &&
    recoveredAddress.toLowerCase() ===
      bundle.verdict.enclaveAddress.toLowerCase();

  const valid =
    verdictHashMatches &&
    descriptionHashMatches &&
    signerMatches &&
    error === null;

  return {
    valid,
    verdictHashMatches,
    computedVerdictHash,
    expectedVerdictHash: bundle.verdictHash,
    computedDescriptionHash,
    expectedDescriptionHash: bundle.descriptionHash,
    descriptionHashMatches,
    digest,
    recoveredAddress,
    expectedEnclaveAddress: bundle.verdict.enclaveAddress,
    signerMatches,
    error,
  };
}

export function tamperOneByte(
  bundle: SignedVerdictBundle,
  target: "verdictJson" | "signature" = "verdictJson",
): {
  tampered: SignedVerdictBundle;
  byteIndex: number;
  originalByte: string;
  mutatedByte: string;
} {
  if (target === "signature") {
    const raw = toBytes(bundle.signature);
    const idx = Math.min(10, raw.length - 1);
    const orig = raw[idx] ?? 0;
    const mutated = orig ^ 0x01;
    raw[idx] = mutated;
    return {
      tampered: {
        ...bundle,
        signature: bytesToHex(raw),
      },
      byteIndex: idx,
      originalByte: `0x${orig.toString(16).padStart(2, "0")}`,
      mutatedByte: `0x${mutated.toString(16).padStart(2, "0")}`,
    };
  }

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const bytes = encoder.encode(bundle.verdictJson);
  const idx = Math.max(0, Math.min(bytes.length - 2, 12));
  const orig = bytes[idx] ?? 0x30;
  // Flip one ASCII character safely within printable ASCII
  const mutated = orig === 0x30 ? 0x31 : orig ^ 0x01;
  bytes[idx] = mutated;

  return {
    tampered: {
      ...bundle,
      verdictJson: decoder.decode(bytes),
    },
    byteIndex: idx,
    originalByte: `0x${orig.toString(16).padStart(2, "0")}`,
    mutatedByte: `0x${mutated.toString(16).padStart(2, "0")}`,
  };
}
