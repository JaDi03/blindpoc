import { bcs } from "@mysten/sui/bcs";
import type { Signer } from "@mysten/sui/cryptography";
import { fromBase64, normalizeSuiAddress } from "@mysten/sui/utils";

/** Gas budget for one `poc_box::add_client` call, in MIST; inside the enclave's accepted range. */
export const HANDOVER_GAS_BUDGET = 50_000_000n;
const MAX_GAS_COINS = 8;

export class HandoverSponsorError extends Error {
  override readonly name = "HandoverSponsorError";
  /** False when the same handover can succeed later (e.g. after the sponsor is topped up). */
  readonly permanent: boolean;

  constructor(message: string, permanent = true) {
    super(message);
    this.permanent = permanent;
  }
}

export interface GasObjectRef {
  readonly objectId: string;
  readonly version: number;
  readonly digest: string;
}

export interface PreparedGas {
  readonly gasSponsor: string;
  readonly gasObjects: readonly GasObjectRef[];
  readonly gasPrice: number;
  readonly gasBudget: number;
}

export interface ExpectedHandoverTx {
  readonly enclaveSuiAddress: string;
  readonly pocBoxPackageId: string;
  readonly gas: PreparedGas;
}

/** Pays the gas of the enclave's `add_client` transaction after checking it is exactly that call. */
export interface HandoverSponsor {
  readonly address: string;
  prepareGas(): Promise<PreparedGas>;
  cosignAndExecute(txBytesB64: string, enclaveSignature: string, expected: ExpectedHandoverTx): Promise<string>;
}

export interface SponsorSuiClientLike {
  listCoins(options: { owner: string; limit?: number }): Promise<{
    objects: readonly { objectId: string; version: string; digest: string; balance: string }[];
  }>;
  getReferenceGasPrice(): Promise<{ referenceGasPrice: string }>;
  executeTransaction(options: { transaction: Uint8Array; signatures: string[] }): Promise<
    | { $kind: "Transaction"; Transaction: { digest: string; status: { success: boolean } } }
    | { $kind: "FailedTransaction"; FailedTransaction: { digest: string } }
  >;
}

/**
 * Decodes the enclave-built transaction and refuses anything other than one
 * `<pocBoxPackageId>::poc_box::add_client` call paid with exactly the prepared gas.
 */
export function assertExpectedHandoverTx(txBytes: Uint8Array, expected: ExpectedHandoverTx): void {
  let data: ReturnType<typeof bcs.TransactionData.parse>;
  try {
    data = bcs.TransactionData.parse(txBytes);
  } catch {
    throw new HandoverSponsorError("handover txBytes are not valid TransactionData");
  }
  const fail = (reason: string): never => {
    throw new HandoverSponsorError(`handover tx rejected: ${reason}`);
  };
  const v1 = data.V1;

  if (normalizeSuiAddress(v1.sender) !== normalizeSuiAddress(expected.enclaveSuiAddress)) fail("sender");
  if (v1.expiration.$kind !== "None") fail("expiration");

  const gas = v1.gasData;
  if (normalizeSuiAddress(gas.owner) !== normalizeSuiAddress(expected.gas.gasSponsor)) fail("gas owner");
  if (BigInt(gas.budget) !== BigInt(expected.gas.gasBudget)) fail("gas budget");
  if (BigInt(gas.price) !== BigInt(expected.gas.gasPrice)) fail("gas price");
  const paid = gas.payment.map((ref) => normalizeSuiAddress(ref.objectId)).sort();
  const prepared = expected.gas.gasObjects.map((ref) => normalizeSuiAddress(ref.objectId)).sort();
  if (paid.length !== prepared.length || paid.some((id, i) => id !== prepared[i])) fail("gas payment");

  if (v1.kind.$kind !== "ProgrammableTransaction") fail("kind");
  const commands = v1.kind.ProgrammableTransaction?.commands ?? [];
  const call = commands.length === 1 ? commands[0]?.MoveCall : undefined;
  if (
    call === undefined ||
    normalizeSuiAddress(call.package) !== normalizeSuiAddress(expected.pocBoxPackageId) ||
    call.module !== "poc_box" ||
    call.function !== "add_client"
  ) {
    fail("move call target");
  }
}

/** Sponsor backed by a Sui keypair: picks SUI coins for gas and co-signs the checked transaction. */
export class SuiGasSponsor implements HandoverSponsor {
  readonly address: string;
  private readonly signer: Signer;
  private readonly client: SponsorSuiClientLike;

  constructor(signer: Signer, client: SponsorSuiClientLike) {
    this.signer = signer;
    this.client = client;
    this.address = normalizeSuiAddress(signer.toSuiAddress());
  }

  async prepareGas(): Promise<PreparedGas> {
    const { referenceGasPrice } = await this.client.getReferenceGasPrice();
    const { objects } = await this.client.listCoins({ owner: this.address, limit: 50 });
    const byBalance = [...objects].sort((a, b) => {
      const diff = BigInt(b.balance) - BigInt(a.balance);
      return diff > 0n ? 1 : diff < 0n ? -1 : 0;
    });
    const gasObjects: GasObjectRef[] = [];
    let total = 0n;
    for (const coin of byBalance) {
      if (gasObjects.length >= MAX_GAS_COINS || total >= HANDOVER_GAS_BUDGET) break;
      gasObjects.push({ objectId: coin.objectId, version: Number(coin.version), digest: coin.digest });
      total += BigInt(coin.balance);
    }
    if (total < HANDOVER_GAS_BUDGET) {
      throw new HandoverSponsorError("gas sponsor balance is below the handover gas budget", false);
    }
    return {
      gasSponsor: this.address,
      gasObjects,
      gasPrice: Number(referenceGasPrice),
      gasBudget: Number(HANDOVER_GAS_BUDGET),
    };
  }

  async cosignAndExecute(
    txBytesB64: string,
    enclaveSignature: string,
    expected: ExpectedHandoverTx,
  ): Promise<string> {
    const txBytes = fromBase64(txBytesB64);
    assertExpectedHandoverTx(txBytes, expected);
    const { signature } = await this.signer.signTransaction(txBytes);
    const result = await this.client.executeTransaction({
      transaction: txBytes,
      signatures: [enclaveSignature, signature],
    });
    if (result.$kind !== "Transaction") {
      throw new HandoverSponsorError(
        `handover transaction failed on chain: ${result.FailedTransaction.digest}`,
      );
    }
    if (!result.Transaction.status.success) {
      throw new HandoverSponsorError(
        `handover transaction failed on chain: ${result.Transaction.digest}`,
      );
    }
    return result.Transaction.digest;
  }
}
