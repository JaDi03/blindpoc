import {
  assertLoopbackEnclaveUrl,
  parseDescription,
  parsePublicAssets,
  recoverVerdictSigner,
  serializeCanonicalVerdict,
  type PublicVerdict,
} from "@blindpoc/core";
import { keccak256, stringToBytes, type Hex } from "viem";

export interface EnclaveHealthResponse {
  readonly pk: string;
}

export interface InitSealFetchPayload {
  readonly fileId: string;
  readonly initialSharedVersion: number;
  readonly sealId: string;
}

export interface InitSealFetchResult {
  readonly requestId: string;
  readonly encodedRequest: string;
  readonly enclaveSuiAddress: string;
}

export interface EvaluatePayload {
  readonly jobId: string;
  readonly description: string;
  readonly deliverable: Hex;
  readonly specJson: string;
  readonly sealRequestId: string;
  readonly encryptedPoc: string;
  readonly sealResponses: string;
  readonly chainId: number;
  readonly verifyingContract: Hex;
}

export interface EvaluateResult {
  readonly verdict: PublicVerdict;
  readonly verdictJson: string;
  readonly verdictHash: Hex;
  readonly descriptionHash: Hex;
  readonly digest: Hex;
  readonly signature: Hex;
  readonly evmAddress: Hex;
}

export interface HandoverPayload {
  readonly jobId: string;
  readonly description: string;
  readonly specJson: string;
  readonly fileId: string;
  readonly initialSharedVersion: number;
  readonly sealRequestId: string;
  readonly encryptedPoc: string;
  readonly sealResponses: string;
  readonly gasSponsor: string;
  readonly gasObjects: readonly { readonly objectId: string; readonly version: number; readonly digest: string }[];
  readonly gasPrice: number;
  readonly gasBudget: number;
  readonly expirationEpoch: number;
}

export interface HandoverResult {
  readonly txBytes: string;
  readonly enclaveSignature: string;
  readonly transactionDigest: string;
  readonly clientSuiAddress: string;
}

export interface SealedSeed {
  readonly sealedSeed: string;
  readonly publicKey: string;
}

export interface SharedObjectRef {
  readonly objectId: string;
  readonly initialSharedVersion: number;
}

export interface RestoreSeedInitPayload {
  readonly owner: SharedObjectRef;
  readonly requester: SharedObjectRef;
}

/** Transient network or 5xx error contacting the local enclave. */
export class EnclaveNetworkError extends Error {
  override readonly name = "EnclaveNetworkError";
}

/** Enclave rejected the request (4xx) or returned an invalid/unverifiable verdict; never retried. */
export class EnclaveRejectedError extends Error {
  override readonly name = "EnclaveRejectedError";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Loopback-only HTTP client for the colocated Nitro Enclave (`http://127.0.0.1:<port>`). */
export class EnclaveHttpClient {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  readonly fetchFn: typeof fetch;

  constructor(
    rawBaseUrl: string,
    timeoutMs = 30_000,
    fetchFn: typeof fetch = globalThis.fetch,
  ) {
    this.baseUrl = assertLoopbackEnclaveUrl(rawBaseUrl);
    this.timeoutMs = timeoutMs;
    this.fetchFn = fetchFn;
  }

  async healthCheck(): Promise<EnclaveHealthResponse> {
    const json = await this.requestJson("GET", "/health_check");
    if (!isRecord(json) || typeof json.pk !== "string" || !/^[0-9a-fA-F]{64}$/.test(json.pk)) {
      throw new EnclaveRejectedError("Invalid /health_check response");
    }
    return { pk: json.pk.toLowerCase() };
  }

  /** "restoring" while the enclave waits for its sealed seed, "ready" once it serves evaluations. */
  async seedStatus(): Promise<"ready" | "restoring"> {
    const json = await this.requestJson("GET", "/seed_status");
    if (!isRecord(json) || (json.state !== "ready" && json.state !== "restoring")) {
      throw new EnclaveRejectedError("Invalid /seed_status response");
    }
    return json.state;
  }

  /** The fresh key a restoring enclave attests to ask the key servers for its seed. */
  async bootPublicKey(): Promise<string> {
    const json = await this.requestJson("GET", "/seed_status");
    if (!isRecord(json) || json.state !== "restoring" || typeof json.bootPublicKey !== "string" || !/^[0-9a-fA-F]{64}$/.test(json.bootPublicKey)) {
      throw new EnclaveRejectedError("Invalid /seed_status response for a restoring enclave");
    }
    return json.bootPublicKey.toLowerCase();
  }

  /** The enclave's key seed sealed with Seal (opaque to the host) and the ed25519 key it opens. */
  async sealedSeed(): Promise<SealedSeed> {
    const json = await this.requestJson("GET", "/sealed_seed");
    if (
      !isRecord(json) ||
      typeof json.sealedSeed !== "string" ||
      !/^[0-9a-fA-F]+$/.test(json.sealedSeed) ||
      typeof json.publicKey !== "string" ||
      !/^[0-9a-fA-F]{64}$/.test(json.publicKey)
    ) {
      throw new EnclaveRejectedError("Invalid /sealed_seed response");
    }
    return { sealedSeed: json.sealedSeed.toLowerCase(), publicKey: json.publicKey.toLowerCase() };
  }

  /** A Nitro attestation document, hex, carrying the enclave's current ed25519 key. */
  async attestation(): Promise<string> {
    const json = await this.requestJson("GET", "/get_attestation");
    if (!isRecord(json) || typeof json.attestation !== "string" || !/^[0-9a-fA-F]+$/.test(json.attestation)) {
      throw new EnclaveRejectedError("Invalid /get_attestation response");
    }
    return json.attestation;
  }

  async restoreSeedInit(payload: RestoreSeedInitPayload): Promise<string> {
    const json = await this.requestJson("POST", "/restore_seed/init", payload);
    if (!isRecord(json) || typeof json.encodedRequest !== "string") {
      throw new EnclaveRejectedError("Invalid /restore_seed/init response");
    }
    return json.encodedRequest;
  }

  /** Hands the key servers' answers to the enclave; returns the Sui address it recovered. */
  async restoreSeedComplete(sealResponses: string): Promise<string> {
    const json = await this.requestJson("POST", "/restore_seed/complete", { sealResponses });
    if (!isRecord(json) || json.state !== "ready" || typeof json.suiAddress !== "string") {
      throw new EnclaveRejectedError("Invalid /restore_seed/complete response");
    }
    return json.suiAddress.toLowerCase();
  }

  async initSealFetch(
    payload: InitSealFetchPayload,
    expectedEnclaveSuiAddress: string,
  ): Promise<InitSealFetchResult> {
    const json = await this.requestJson("POST", "/init_seal_fetch", payload);
    if (
      !isRecord(json) ||
      typeof json.requestId !== "string" ||
      typeof json.encodedRequest !== "string" ||
      typeof json.enclaveSuiAddress !== "string"
    ) {
      throw new EnclaveRejectedError("Invalid /init_seal_fetch response shape");
    }
    if (json.enclaveSuiAddress.toLowerCase() !== expectedEnclaveSuiAddress.toLowerCase()) {
      throw new EnclaveRejectedError("Enclave /init_seal_fetch Sui address mismatch");
    }
    return {
      requestId: json.requestId,
      encodedRequest: json.encodedRequest,
      enclaveSuiAddress: json.enclaveSuiAddress.toLowerCase(),
    };
  }

  async evaluate(
    payload: EvaluatePayload,
    expectedEnclaveEvmAddress: Hex,
  ): Promise<EvaluateResult> {
    const json = await this.requestJson("POST", "/evaluate", payload);
    if (
      !isRecord(json) ||
      !isRecord(json.verdict) ||
      typeof json.verdictJson !== "string" ||
      typeof json.verdictHash !== "string" ||
      typeof json.descriptionHash !== "string" ||
      typeof json.digest !== "string" ||
      typeof json.signature !== "string" ||
      typeof json.evmAddress !== "string"
    ) {
      throw new EnclaveRejectedError("Invalid /evaluate response shape");
    }

    const evmAddress = json.evmAddress.toLowerCase() as Hex;
    if (evmAddress !== expectedEnclaveEvmAddress.toLowerCase()) {
      throw new EnclaveRejectedError("Enclave /evaluate evmAddress mismatch");
    }

    const rawVerdict = json.verdict;
    if (
      typeof rawVerdict.jobId !== "string" ||
      typeof rawVerdict.specHash !== "string" ||
      typeof rawVerdict.deliverable !== "string" ||
      typeof rawVerdict.pass !== "boolean" ||
      parsePublicAssets(rawVerdict.assets) === null ||
      !Array.isArray(rawVerdict.trace) ||
      typeof rawVerdict.enclaveEvmAddress !== "string"
    ) {
      throw new EnclaveRejectedError("Invalid /evaluate verdict object");
    }

    const parsedDesc = parseDescription(payload.description);
    const verdict: PublicVerdict = {
      jobId: rawVerdict.jobId,
      specHash: rawVerdict.specHash.toLowerCase() as Hex,
      deliverable: rawVerdict.deliverable.toLowerCase() as Hex,
      pass: rawVerdict.pass,
      assets: parsePublicAssets(rawVerdict.assets) ?? [],
      trace: rawVerdict.trace.map((step: unknown) => {
        if (
          !isRecord(step) ||
          typeof step.index !== "number" ||
          (step.phase !== "setup" && step.phase !== "poc") ||
          typeof step.ok !== "boolean" ||
          typeof step.gasUsed !== "string"
        ) {
          throw new EnclaveRejectedError("Invalid /evaluate trace step");
        }
        return {
          index: step.index,
          phase: step.phase,
          ok: step.ok,
          gasUsed: step.gasUsed,
        };
      }),
      enclaveEvmAddress: rawVerdict.enclaveEvmAddress.toLowerCase() as Hex,
    };

    if (
      verdict.jobId !== payload.jobId ||
      verdict.deliverable !== payload.deliverable.toLowerCase() ||
      verdict.specHash !== parsedDesc.specHash.toLowerCase() ||
      verdict.enclaveEvmAddress !== evmAddress
    ) {
      throw new EnclaveRejectedError("Enclave verdict bindings do not match job request");
    }

    const localSerialized = serializeCanonicalVerdict(verdict);
    const verdictHash = json.verdictHash.toLowerCase() as Hex;
    if (localSerialized.verdictJson !== json.verdictJson || localSerialized.verdictHash !== verdictHash) {
      throw new EnclaveRejectedError("Enclave verdictHash mismatch against canonical verdictJson");
    }

    const expectedDescHash = keccak256(stringToBytes(payload.description)).toLowerCase() as Hex;
    const descriptionHash = json.descriptionHash.toLowerCase() as Hex;
    if (descriptionHash !== expectedDescHash) {
      throw new EnclaveRejectedError("Enclave descriptionHash mismatch");
    }

    const signature = json.signature as Hex;
    let recovered: Hex;
    try {
      recovered = await recoverVerdictSigner(
        {
          chainId: payload.chainId,
          verifyingContract: payload.verifyingContract,
        },
        {
          jobId: BigInt(payload.jobId),
          deliverable: payload.deliverable,
          descriptionHash,
          pass: verdict.pass,
          verdictHash,
        },
        signature,
      );
    } catch (err) {
      throw new EnclaveRejectedError(
        err instanceof Error ? `Invalid enclave EIP-712 signature: ${err.message}` : "Invalid enclave signature",
      );
    }

    if (recovered !== expectedEnclaveEvmAddress.toLowerCase()) {
      throw new EnclaveRejectedError("Enclave EIP-712 signer does not match attested EVM address");
    }

    return {
      verdict,
      verdictJson: json.verdictJson,
      verdictHash,
      descriptionHash,
      digest: json.digest.toLowerCase() as Hex,
      signature,
      evmAddress,
    };
  }

  /** Asks the enclave to build and sign `poc_box::add_client` for a paid job; never returns the PoC. */
  async handover(payload: HandoverPayload, expectedEnclaveSuiAddress: string): Promise<HandoverResult> {
    const json = await this.requestJson("POST", "/handover", payload);
    if (
      !isRecord(json) ||
      typeof json.txBytes !== "string" ||
      typeof json.enclaveSignature !== "string" ||
      typeof json.transactionDigest !== "string" ||
      typeof json.enclaveSuiAddress !== "string" ||
      typeof json.clientSuiAddress !== "string" ||
      typeof json.fileId !== "string"
    ) {
      throw new EnclaveRejectedError("Invalid /handover response shape");
    }
    if (json.enclaveSuiAddress.toLowerCase() !== expectedEnclaveSuiAddress.toLowerCase()) {
      throw new EnclaveRejectedError("Enclave /handover Sui address mismatch");
    }
    if (json.fileId.toLowerCase() !== payload.fileId.toLowerCase()) {
      throw new EnclaveRejectedError("Enclave /handover fileId mismatch");
    }
    return {
      txBytes: json.txBytes,
      enclaveSignature: json.enclaveSignature,
      transactionDigest: json.transactionDigest,
      clientSuiAddress: json.clientSuiAddress.toLowerCase(),
    };
  }

  private async requestJson(
    method: "GET" | "POST",
    path: string,
    body?: unknown,
  ): Promise<unknown> {
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, this.timeoutMs);
    let response: Response;
    try {
      response = await this.fetchFn(`${this.baseUrl}${path}`, {
        method,
        ...(body === undefined
          ? {}
          : {
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(body),
            }),
        signal: controller.signal,
      });
    } catch (err) {
      throw new EnclaveNetworkError(
        err instanceof Error ? `Enclave request failed: ${err.message}` : "Enclave network error",
      );
    } finally {
      clearTimeout(timer);
    }

    if (response.status >= 500) {
      throw new EnclaveNetworkError(`Enclave HTTP ${String(response.status)}`);
    }
    if (!response.ok) {
      let msg = `Enclave HTTP ${String(response.status)}`;
      try {
        const errBody: unknown = await response.json();
        if (isRecord(errBody) && typeof errBody.error === "string") {
          msg = `${msg}: ${errBody.error}`;
        }
      } catch {
        // Ignore non-JSON error bodies.
      }
      throw new EnclaveRejectedError(msg);
    }

    try {
      return await response.json();
    } catch {
      throw new EnclaveRejectedError("Enclave returned invalid JSON");
    }
  }
}
