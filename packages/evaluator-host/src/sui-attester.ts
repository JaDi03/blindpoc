import { Transaction } from "@mysten/sui/transactions";
import { normalizeSuiAddress } from "@mysten/sui/utils";
import type { SharedObjectRef } from "./enclave-client.ts";
import type { KeyAttester } from "./seed.ts";

const MAX_ATTESTATION_HEX = 64 * 1024;

/** The Sui calls the attester needs; the CLI wires the gRPC client and the sponsor's signer. */
export interface AttesterSui {
  /** Executes `tx` and returns the ids of the objects it created with their Move types. */
  execute(tx: Transaction): Promise<{ readonly success: boolean; readonly created: readonly { id: string; type: string }[] }>;
  /** A shared object's initial version and its JSON fields, or null when it cannot be read. */
  readShared(objectId: string): Promise<{ readonly initialSharedVersion: number; readonly json: Record<string, unknown> } | null>;
}

export class AttestError extends Error {
  override readonly name = "AttestError";
}

function bytesFromMoveJson(raw: unknown): Uint8Array | null {
  if (typeof raw === "string") {
    try {
      return Uint8Array.from(atob(raw), (c) => c.charCodeAt(0));
    } catch {
      return null;
    }
  }
  if (Array.isArray(raw) && raw.every((n) => Number.isInteger(n) && (n as number) >= 0 && (n as number) <= 255)) {
    return Uint8Array.from(raw as number[]);
  }
  return null;
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function normalizeType(raw: string): string {
  return raw.replace(/0x[0-9a-fA-F]+/g, (addr) => normalizeSuiAddress(addr));
}

/** Records an enclave's attestation as `enclave_seed::AttestedKey`; Sui checks the document itself. */
export class SuiKeyAttester implements KeyAttester {
  readonly attestedKeyType: string;
  private readonly sui: AttesterSui;
  private readonly pocBoxPackageId: string;

  constructor(sui: AttesterSui, pocBoxPackageId: string) {
    this.sui = sui;
    this.pocBoxPackageId = pocBoxPackageId;
    this.attestedKeyType = `${normalizeSuiAddress(pocBoxPackageId)}::enclave_seed::AttestedKey`;
  }

  async attest(attestationHex: string): Promise<SharedObjectRef & { readonly publicKey: string }> {
    if (attestationHex.length > MAX_ATTESTATION_HEX || !/^(?:[0-9a-fA-F]{2})+$/.test(attestationHex)) {
      throw new AttestError("The attestation is not a hex document");
    }
    const tx = new Transaction();
    const document = tx.moveCall({
      target: "0x2::nitro_attestation::load_nitro_attestation",
      arguments: [tx.pure.vector("u8", Array.from(Buffer.from(attestationHex, "hex"))), tx.object.clock()],
    });
    tx.moveCall({ target: `${this.pocBoxPackageId}::enclave_seed::attest`, arguments: [document] });

    const result = await this.sui.execute(tx);
    if (!result.success) throw new AttestError("Sui refused the attestation");
    const created = result.created.find((o) => normalizeType(o.type) === this.attestedKeyType);
    if (created === undefined) throw new AttestError("The attestation created no AttestedKey");

    const object = await this.sui.readShared(created.id);
    if (object === null) throw new AttestError("The new AttestedKey cannot be read");
    const pk = bytesFromMoveJson(object.json.pk);
    if (pk?.length !== 32) throw new AttestError("The AttestedKey holds no ed25519 key");
    return { objectId: normalizeSuiAddress(created.id), initialSharedVersion: object.initialSharedVersion, publicKey: hex(pk) };
  }
}
