import {
  domainSeparator,
  hashStruct,
  hashTypedData,
  hexToBytes,
  isAddress,
  keccak256,
  recoverTypedDataAddress,
  stringToBytes,
  type Hex,
} from "viem";

export const EIP712_DOMAIN_NAME = "BlindEvaluator";
export const EIP712_DOMAIN_VERSION = "2";

export const VERDICT_TYPEHASH = keccak256(
  stringToBytes(
    "Verdict(uint256 jobId,bytes32 deliverable,bytes32 descriptionHash,bool pass,bytes32 verdictHash)",
  ),
);

export const HANDOVER_TYPEHASH = keccak256(
  stringToBytes("Handover(uint256 jobId,bytes32 suiDigest)"),
);

/** Half of secp256k1 group order n (floor(n / 2)), enforced to match OpenZeppelin ECDSA. */
const SECP256K1_HALF_ORDER =
  0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

const HEX_32 = /^0x[0-9a-fA-F]{64}$/;
const HEX_SIG = /^0x[0-9a-fA-F]{130}$/;

export const BLIND_EVALUATOR_VERDICT_TYPES = {
  Verdict: [
    { name: "jobId", type: "uint256" },
    { name: "deliverable", type: "bytes32" },
    { name: "descriptionHash", type: "bytes32" },
    { name: "pass", type: "bool" },
    { name: "verdictHash", type: "bytes32" },
  ],
} as const;

export const BLIND_EVALUATOR_HANDOVER_TYPES = {
  Handover: [
    { name: "jobId", type: "uint256" },
    { name: "suiDigest", type: "bytes32" },
  ],
} as const;

export interface BlindEvaluatorDomainParams {
  readonly chainId: number | bigint;
  readonly verifyingContract: Hex;
}

export interface SignedVerdictPayload {
  readonly jobId: bigint;
  readonly deliverable: Hex;
  readonly descriptionHash: Hex;
  readonly pass: boolean;
  readonly verdictHash: Hex;
}

export interface SignedHandoverPayload {
  readonly jobId: bigint;
  readonly suiDigest: Hex;
}

export class Eip712SignatureError extends Error {
  override readonly name = "Eip712SignatureError";
}

function toViemDomain(params: BlindEvaluatorDomainParams) {
  if (BigInt(params.chainId) <= 0n) {
    throw new Eip712SignatureError("chainId must be positive");
  }
  if (!isAddress(params.verifyingContract, { strict: false })) {
    throw new Eip712SignatureError("verifyingContract must be a valid EVM address");
  }
  return {
    name: EIP712_DOMAIN_NAME,
    version: EIP712_DOMAIN_VERSION,
    chainId: Number(params.chainId),
    verifyingContract: params.verifyingContract,
  } as const;
}

function assertHex32(value: Hex, label: string): Hex {
  if (!HEX_32.test(value)) {
    throw new Eip712SignatureError(`${label} must be 32-byte hex`);
  }
  return value;
}

/** Validates 65-byte `r || s || v` signature with `v in {27, 28}` and low `s`. */
export function assertValidLowSSignature(signature: Hex): Hex {
  if (!HEX_SIG.test(signature)) {
    throw new Eip712SignatureError("signature must be 65 bytes");
  }
  const bytes = hexToBytes(signature);
  const v = bytes[64];
  if (v !== 27 && v !== 28) {
    throw new Eip712SignatureError("signature v must be 27 or 28");
  }
  const sHex = `0x${signature.slice(66, 130)}`;
  const s = BigInt(sHex);
  if (s === 0n || s > SECP256K1_HALF_ORDER) {
    throw new Eip712SignatureError("signature s must be in lower half order");
  }
  return signature;
}

export function computeDomainSeparator(domain: BlindEvaluatorDomainParams): Hex {
  return domainSeparator({ domain: toViemDomain(domain) });
}

export function computeVerdictStructHash(verdict: SignedVerdictPayload): Hex {
  assertHex32(verdict.deliverable, "deliverable");
  assertHex32(verdict.descriptionHash, "descriptionHash");
  assertHex32(verdict.verdictHash, "verdictHash");
  return hashStruct({
    data: verdict,
    primaryType: "Verdict",
    types: BLIND_EVALUATOR_VERDICT_TYPES,
  });
}

export function computeVerdictDigest(
  domain: BlindEvaluatorDomainParams,
  verdict: SignedVerdictPayload,
): Hex {
  assertHex32(verdict.deliverable, "deliverable");
  assertHex32(verdict.descriptionHash, "descriptionHash");
  assertHex32(verdict.verdictHash, "verdictHash");
  return hashTypedData({
    domain: toViemDomain(domain),
    types: BLIND_EVALUATOR_VERDICT_TYPES,
    primaryType: "Verdict",
    message: verdict,
  });
}

export async function recoverVerdictSigner(
  domain: BlindEvaluatorDomainParams,
  verdict: SignedVerdictPayload,
  signature: Hex,
): Promise<Hex> {
  assertValidLowSSignature(signature);
  assertHex32(verdict.deliverable, "deliverable");
  assertHex32(verdict.descriptionHash, "descriptionHash");
  assertHex32(verdict.verdictHash, "verdictHash");
  const recovered = await recoverTypedDataAddress({
    domain: toViemDomain(domain),
    types: BLIND_EVALUATOR_VERDICT_TYPES,
    primaryType: "Verdict",
    message: verdict,
    signature,
  });
  return recovered.toLowerCase() as Hex;
}

export function computeHandoverDigest(
  domain: BlindEvaluatorDomainParams,
  handover: SignedHandoverPayload,
): Hex {
  assertHex32(handover.suiDigest, "suiDigest");
  return hashTypedData({
    domain: toViemDomain(domain),
    types: BLIND_EVALUATOR_HANDOVER_TYPES,
    primaryType: "Handover",
    message: handover,
  });
}

export async function recoverHandoverSigner(
  domain: BlindEvaluatorDomainParams,
  handover: SignedHandoverPayload,
  signature: Hex,
): Promise<Hex> {
  assertValidLowSSignature(signature);
  assertHex32(handover.suiDigest, "suiDigest");
  const recovered = await recoverTypedDataAddress({
    domain: toViemDomain(domain),
    types: BLIND_EVALUATOR_HANDOVER_TYPES,
    primaryType: "Handover",
    message: handover,
    signature,
  });
  return recovered.toLowerCase() as Hex;
}
