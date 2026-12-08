import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Hex } from "viem";
import {
  EnclaveIdentityError,
  verifyEnclaveIdentity,
  type EnclaveIdentityConfig,
  type SuiGrpcTransactionResponse,
  type SuiIdentityReader,
} from "../src/index.ts";

const ENCLAVE_PKG: Hex = `0x${"6a".repeat(32)}`;
const APP_PKG: Hex = `0x${"f6".repeat(32)}`;
const CONFIG_ID: Hex = `0x${"74".repeat(32)}`;
const OTHER_CONFIG_ID: Hex = `0x${"85".repeat(32)}`;
const ENCLAVE_ID: Hex = `0x${"002a".padEnd(64, "b")}`;
const OTHER_ENCLAVE_ID: Hex = `0x${"002b".padEnd(64, "c")}`;
const CREATION_DIGEST = "Gen2BY3TTFwEbKiPFoNm1GFtwuaKiQN6C2CpaSx6iNYS";

const PCR0 =
  "c2cde8cb64965ad1a08c285e4f8232d0ad775147fb568f4a7ed985b23ab60945c981edd052a72fd73c827ed0a7bd0d31";
const PCR1 = PCR0;
const PCR2 =
  "21b9efbc184807662e966d34f390821309eeac6802309798826296bf3e8bec7c10edb30948c90ba67310f7b964fc500a";

// Matches real Ed25519 pk from E2/E3 -> derives 0xa0b4b373ba5916d65bcf9aa172bdc90088062fa4347eedf8ce02b755723ac2f3
const PK_BASE64 = "jEGcHUExzgeLmAlVWkuyX8+swlKn4X/lmSXmbtM/h6s=";
const EXPECTED_SUI_ADDR = "0xa0b4b373ba5916d65bcf9aa172bdc90088062fa4347eedf8ce02b755723ac2f3";
const EXPECTED_EVM_ADDR = "0x68527873a6f8ccb7285894fbb6b4de1272cf1ca2";

const BASE_CONFIG: EnclaveIdentityConfig = {
  enclavePackageId: ENCLAVE_PKG,
  appPackageId: APP_PKG,
  enclaveModuleName: "enclave",
  appModuleName: "blindpoc_spike",
  appTypeName: "BLINDPOC_SPIKE",
  enclaveConfigId: CONFIG_ID,
  enclaveId: ENCLAVE_ID,
  expectedPcrs: { pcr0: PCR0, pcr1: PCR1, pcr2: PCR2 },
};

function makeCreationTx(overrides?: {
  readonly statusSuccess?: boolean;
  readonly kind?: string;
  readonly configObjectId?: string;
  readonly registerModule?: string;
  readonly registerFn?: string;
  readonly extraCreatedEnclave?: boolean;
  readonly extraRegisterCall?: boolean;
}): SuiGrpcTransactionResponse {
  const appTag = `${APP_PKG}::blindpoc_spike::BLINDPOC_SPIKE`;
  const enclaveType = `${ENCLAVE_PKG}::enclave::Enclave<${appTag}>`;
  const commands: Record<string, unknown>[] = [
    {
      $kind: "MoveCall",
      MoveCall: {
        package: "0x2",
        module: "nitro_attestation",
        function: "load_nitro_attestation",
        typeArguments: [],
        arguments: [{ $kind: "Input", Input: 0 }, { $kind: "Input", Input: 1 }],
      },
    },
    {
      $kind: "MoveCall",
      MoveCall: {
        package: ENCLAVE_PKG,
        module: overrides?.registerModule ?? "enclave",
        function: overrides?.registerFn ?? "register_enclave",
        typeArguments: [appTag],
        arguments: [{ $kind: "Input", Input: 2 }, { $kind: "Result", Result: 0 }],
      },
    },
  ];
  if (overrides?.extraRegisterCall) {
    commands.push({
      $kind: "MoveCall",
      MoveCall: {
        package: ENCLAVE_PKG,
        module: "enclave",
        function: "register_enclave",
        typeArguments: [appTag],
        arguments: [{ $kind: "Input", Input: 2 }, { $kind: "Result", Result: 0 }],
      },
    });
  }

  const changedObjects = [
    { objectId: ENCLAVE_ID, idOperation: "Created" },
    ...(overrides?.extraCreatedEnclave
      ? [{ objectId: OTHER_ENCLAVE_ID, idOperation: "Created" }]
      : []),
  ];
  const objectTypes: Record<string, string> = {
    [ENCLAVE_ID]: enclaveType,
    ...(overrides?.extraCreatedEnclave ? { [OTHER_ENCLAVE_ID]: enclaveType } : {}),
  };

  return {
    $kind: overrides?.kind ?? "Transaction",
    Transaction: {
      status: { success: overrides?.statusSuccess ?? true, error: null },
      transaction: {
        inputs: [
          { $kind: "Pure", Pure: { bytes: "" } },
          {
            $kind: "Object",
            Object: { $kind: "SharedObject", SharedObject: { objectId: "0x6" } },
          },
          {
            $kind: "Object",
            Object: {
              $kind: "SharedObject",
              SharedObject: { objectId: overrides?.configObjectId ?? CONFIG_ID },
            },
          },
        ],
        commands,
      },
      effects: { changedObjects },
      objectTypes,
    },
  };
}

function makeMockSui(overrides?: {
  pcr0Base64?: string;
  configVersion?: string;
  enclaveVersion?: string;
  configType?: string;
  previousTransaction?: string | null;
  creationTx?: SuiGrpcTransactionResponse;
  throwGetTx?: boolean;
  events?: readonly { readonly eventType: string; readonly json: Record<string, unknown> | null }[];
}): SuiIdentityReader {
  const pcr0B64 = overrides?.pcr0Base64 ?? Buffer.from(PCR0, "hex").toString("base64");
  const pcr1B64 = Buffer.from(PCR1, "hex").toString("base64");
  const pcr2B64 = Buffer.from(PCR2, "hex").toString("base64");
  const appTag = `${APP_PKG}::blindpoc_spike::BLINDPOC_SPIKE`;

  return {
    async getObject({ objectId }) {
      await Promise.resolve();
      if (objectId === CONFIG_ID) {
        return {
          object: {
            objectId: CONFIG_ID,
            type: overrides?.configType ?? `${ENCLAVE_PKG}::enclave::EnclaveConfig<${appTag}>`,
            json: {
              id: CONFIG_ID,
              version: overrides?.configVersion ?? "2",
              pcrs: { pos0: pcr0B64, pos1: pcr1B64, pos2: pcr2B64 },
            },
          },
        };
      }
      if (objectId === ENCLAVE_ID) {
        return {
          object: {
            objectId: ENCLAVE_ID,
            type: `${ENCLAVE_PKG}::enclave::Enclave<${appTag}>`,
            previousTransaction:
              overrides && "previousTransaction" in overrides
                ? overrides.previousTransaction
                : CREATION_DIGEST,
            json: {
              id: ENCLAVE_ID,
              config_version: overrides?.enclaveVersion ?? "2",
              pk: PK_BASE64,
            },
          },
        };
      }
      return { object: null };
    },
    async getTransaction() {
      await Promise.resolve();
      if (overrides?.throwGetTx) {
        throw new Error("RPC unavailable");
      }
      return overrides?.creationTx ?? makeCreationTx();
    },
    async listEvents() {
      await Promise.resolve();
      return {
        events: overrides?.events ?? [
          {
            eventType: `${APP_PKG}::blindpoc_spike::EvmIdentityVerified`,
            json: {
              enclave_id: `0x${"99".repeat(32)}`,
              evm_address: "0x000000000000000000000000000000000000dead",
              timestamp_ms: "100",
            },
          },
          {
            eventType: `${APP_PKG}::blindpoc_spike::EvmIdentityVerified`,
            json: {
              enclave_id: ENCLAVE_ID,
              evm_address: "0x68527873A6F8Ccb7285894fBB6b4de1272CF1ca2",
              timestamp_ms: "1796686477806",
            },
          },
        ],
        hasNextPage: false,
        endCursor: null,
      };
    },
  };
}

void describe("verifyEnclaveIdentity (T-06 + R2-02)", () => {
  void it("verifies PCRs, config version, creation tx binding, Sui address, and EVM address", async () => {
    const id = await verifyEnclaveIdentity(makeMockSui(), BASE_CONFIG);
    assert.equal(id.enclaveSuiAddress, EXPECTED_SUI_ADDR);
    assert.equal(id.enclaveEvmAddress, EXPECTED_EVM_ADDR);
    assert.equal(id.configVersion, 2n);
    assert.equal(id.attestedTimestampMs, 1796686477806n);
  });

  void it("rejects PCR mismatch, stale config_version, wrong type, and missing/conflicting EVM event", async () => {
    await assert.rejects(
      () => verifyEnclaveIdentity(makeMockSui({ pcr0Base64: Buffer.alloc(48, 0).toString("base64") }), BASE_CONFIG),
      EnclaveIdentityError,
    );
    await assert.rejects(
      () => verifyEnclaveIdentity(makeMockSui({ configVersion: "3", enclaveVersion: "2" }), BASE_CONFIG),
      EnclaveIdentityError,
    );
    await assert.rejects(
      () => verifyEnclaveIdentity(makeMockSui({ configType: `${ENCLAVE_PKG}::other::Config` }), BASE_CONFIG),
      EnclaveIdentityError,
    );
    await assert.rejects(
      () => verifyEnclaveIdentity(makeMockSui({ events: [] }), BASE_CONFIG),
      EnclaveIdentityError,
    );
    await assert.rejects(
      () =>
        verifyEnclaveIdentity(
          makeMockSui({
            events: [
              {
                eventType: `${APP_PKG}::blindpoc_spike::EvmIdentityVerified`,
                json: { enclave_id: ENCLAVE_ID, evm_address: EXPECTED_EVM_ADDR, timestamp_ms: "1" },
              },
              {
                eventType: `${APP_PKG}::blindpoc_spike::EvmIdentityVerified`,
                json: {
                  enclave_id: ENCLAVE_ID,
                  evm_address: "0x000000000000000000000000000000000000beef",
                  timestamp_ms: "2",
                },
              },
            ],
          }),
          BASE_CONFIG,
        ),
      EnclaveIdentityError,
    );
  });

  void it("rejects Enclave registered against another EnclaveConfig or invalid creation tx (R2-02)", async () => {
    await assert.rejects(
      () =>
        verifyEnclaveIdentity(
          makeMockSui({ creationTx: makeCreationTx({ configObjectId: OTHER_CONFIG_ID }) }),
          BASE_CONFIG,
        ),
      EnclaveIdentityError,
    );
    await assert.rejects(
      () => verifyEnclaveIdentity(makeMockSui({ previousTransaction: null }), BASE_CONFIG),
      EnclaveIdentityError,
    );
    await assert.rejects(
      () => verifyEnclaveIdentity(makeMockSui({ throwGetTx: true }), BASE_CONFIG),
      EnclaveIdentityError,
    );
    await assert.rejects(
      () =>
        verifyEnclaveIdentity(
          makeMockSui({ creationTx: makeCreationTx({ statusSuccess: false }) }),
          BASE_CONFIG,
        ),
      EnclaveIdentityError,
    );
    await assert.rejects(
      () =>
        verifyEnclaveIdentity(
          makeMockSui({ creationTx: makeCreationTx({ registerFn: "other_fn" }) }),
          BASE_CONFIG,
        ),
      EnclaveIdentityError,
    );
    await assert.rejects(
      () =>
        verifyEnclaveIdentity(
          makeMockSui({ creationTx: makeCreationTx({ extraCreatedEnclave: true }) }),
          BASE_CONFIG,
        ),
      EnclaveIdentityError,
    );
    await assert.rejects(
      () =>
        verifyEnclaveIdentity(
          makeMockSui({ creationTx: makeCreationTx({ extraRegisterCall: true }) }),
          BASE_CONFIG,
        ),
      EnclaveIdentityError,
    );
  });
});
