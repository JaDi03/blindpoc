import { encodeAbiParameters, keccak256, stringToBytes, type Hex } from "viem";
import { recoverVerdictSigner } from "./eip712.ts";
import { serializeCanonicalVerdict, type PublicStepTrace, type PublicVerdict } from "./verdict.ts";

/** The public, verifiable record of one verdict, as stored on Walrus. */
export interface VerdictArtifact {
  readonly version: 1;
  readonly chainId: number;
  readonly verifyingContract: Hex;
  readonly jobId: string;
  readonly deliverable: Hex;
  readonly descriptionHash: Hex;
  readonly verdictJson: string;
  readonly verdictHash: Hex;
  readonly signature: Hex;
}

/** Every field an artifact may carry; anything else is refused. */
export const VERDICT_ARTIFACT_FIELDS = [
  "version",
  "chainId",
  "verifyingContract",
  "jobId",
  "deliverable",
  "descriptionHash",
  "verdictJson",
  "verdictHash",
  "signature",
] as const;

export class VerdictArtifactError extends Error {
  override readonly name = "VerdictArtifactError";
}

const HEX_32 = /^0x[0-9a-f]{64}$/;
const HEX_20 = /^0x[0-9a-f]{40}$/;
const HEX_SIG = /^0x[0-9a-f]{130}$/;
const MAX_ARTIFACT_BYTES = 64 * 1024;

/** The key `BlindEvaluator.settledKey(jobId)` holds for this verdict. */
export function settledKeyFor(pass: boolean, verdictHash: Hex): Hex {
  return keccak256(encodeAbiParameters([{ type: "bool" }, { type: "bytes32" }], [pass, verdictHash]));
}

/** Builds the artifact field by field, so nothing outside the public list can slip in. */
export function buildVerdictArtifact(params: {
  readonly chainId: number;
  readonly verifyingContract: Hex;
  readonly verdict: PublicVerdict;
  readonly descriptionHash: Hex;
  readonly signature: Hex;
}): VerdictArtifact {
  const serialized = serializeCanonicalVerdict(params.verdict);
  return {
    version: 1,
    chainId: params.chainId,
    verifyingContract: params.verifyingContract.toLowerCase() as Hex,
    jobId: serialized.verdict.jobId,
    deliverable: serialized.verdict.deliverable,
    descriptionHash: params.descriptionHash.toLowerCase() as Hex,
    verdictJson: serialized.verdictJson,
    verdictHash: serialized.verdictHash,
    signature: params.signature.toLowerCase() as Hex,
  };
}

export function serializeVerdictArtifact(artifact: VerdictArtifact): Uint8Array {
  const ordered = Object.fromEntries(VERDICT_ARTIFACT_FIELDS.map((k) => [k, artifact[k]]));
  return stringToBytes(JSON.stringify(ordered));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseVerdictJson(verdictJson: string): PublicVerdict {
  let raw: unknown;
  try {
    raw = JSON.parse(verdictJson);
  } catch {
    throw new VerdictArtifactError("verdictJson is not JSON");
  }
  if (
    !isRecord(raw) ||
    typeof raw.jobId !== "string" ||
    typeof raw.specHash !== "string" ||
    typeof raw.deliverable !== "string" ||
    typeof raw.pass !== "boolean" ||
    typeof raw.targetBalance !== "string" ||
    typeof raw.totalClaims !== "string" ||
    typeof raw.attackerProfit !== "string" ||
    !Array.isArray(raw.trace) ||
    typeof raw.enclaveEvmAddress !== "string"
  ) {
    throw new VerdictArtifactError("verdictJson has the wrong shape");
  }
  const trace = raw.trace.map((step: unknown): PublicStepTrace => {
    if (
      !isRecord(step) ||
      typeof step.index !== "number" ||
      (step.phase !== "setup" && step.phase !== "poc") ||
      typeof step.ok !== "boolean" ||
      typeof step.gasUsed !== "string"
    ) {
      throw new VerdictArtifactError("verdictJson has an invalid trace step");
    }
    return { index: step.index, phase: step.phase, ok: step.ok, gasUsed: step.gasUsed };
  });
  return {
    jobId: raw.jobId,
    specHash: raw.specHash as Hex,
    deliverable: raw.deliverable as Hex,
    pass: raw.pass,
    targetBalance: raw.targetBalance,
    totalClaims: raw.totalClaims,
    attackerProfit: raw.attackerProfit,
    trace,
    enclaveEvmAddress: raw.enclaveEvmAddress as Hex,
  };
}

/**
 * Checks an artifact read from Walrus against Arc: the verdict JSON is canonical and hashes to
 * `verdictHash`, the pair (pass, verdictHash) is the job's `settledKey` on Arc, and the EIP-712
 * signature was made by the enclave named in the verdict. Throws on any mismatch.
 */
export async function verifyVerdictArtifact(
  bytes: Uint8Array,
  expected: { readonly settledKey: Hex; readonly chainId: number; readonly verifyingContract: Hex },
): Promise<{ readonly artifact: VerdictArtifact; readonly verdict: PublicVerdict }> {
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_ARTIFACT_BYTES) {
    throw new VerdictArtifactError("artifact size is out of range");
  }
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new VerdictArtifactError("artifact is not UTF-8 JSON");
  }
  if (!isRecord(raw)) throw new VerdictArtifactError("artifact is not an object");
  const allowed: readonly string[] = VERDICT_ARTIFACT_FIELDS;
  for (const key of Object.keys(raw)) {
    if (!allowed.includes(key)) throw new VerdictArtifactError(`artifact has an unknown field: ${key}`);
  }
  if (
    raw.version !== 1 ||
    typeof raw.chainId !== "number" ||
    typeof raw.verifyingContract !== "string" ||
    !HEX_20.test(raw.verifyingContract) ||
    typeof raw.jobId !== "string" ||
    typeof raw.deliverable !== "string" ||
    !HEX_32.test(raw.deliverable) ||
    typeof raw.descriptionHash !== "string" ||
    !HEX_32.test(raw.descriptionHash) ||
    typeof raw.verdictJson !== "string" ||
    typeof raw.verdictHash !== "string" ||
    !HEX_32.test(raw.verdictHash) ||
    typeof raw.signature !== "string" ||
    !HEX_SIG.test(raw.signature)
  ) {
    throw new VerdictArtifactError("artifact has the wrong shape");
  }
  const artifact: VerdictArtifact = {
    version: 1,
    chainId: raw.chainId,
    verifyingContract: raw.verifyingContract as Hex,
    jobId: raw.jobId,
    deliverable: raw.deliverable as Hex,
    descriptionHash: raw.descriptionHash as Hex,
    verdictJson: raw.verdictJson,
    verdictHash: raw.verdictHash as Hex,
    signature: raw.signature as Hex,
  };

  if (
    artifact.chainId !== expected.chainId ||
    artifact.verifyingContract !== expected.verifyingContract.toLowerCase()
  ) {
    throw new VerdictArtifactError("artifact is for another chain or contract");
  }
  const verdict = parseVerdictJson(artifact.verdictJson);
  const canonical = serializeCanonicalVerdict(verdict);
  if (canonical.verdictJson !== artifact.verdictJson || canonical.verdictHash !== artifact.verdictHash) {
    throw new VerdictArtifactError("verdictJson is not canonical or does not match verdictHash");
  }
  if (canonical.verdict.jobId !== artifact.jobId || canonical.verdict.deliverable !== artifact.deliverable) {
    throw new VerdictArtifactError("verdict does not match the artifact's job");
  }
  if (settledKeyFor(canonical.verdict.pass, artifact.verdictHash) !== expected.settledKey.toLowerCase()) {
    throw new VerdictArtifactError("verdict is not the one settled on Arc");
  }
  const signer = await recoverVerdictSigner(
    { chainId: artifact.chainId, verifyingContract: artifact.verifyingContract },
    {
      jobId: BigInt(artifact.jobId),
      deliverable: artifact.deliverable,
      descriptionHash: artifact.descriptionHash,
      pass: canonical.verdict.pass,
      verdictHash: artifact.verdictHash,
    },
    artifact.signature,
  );
  if (signer !== canonical.verdict.enclaveEvmAddress) {
    throw new VerdictArtifactError("signature is not from the enclave named in the verdict");
  }
  return { artifact, verdict: canonical.verdict };
}

