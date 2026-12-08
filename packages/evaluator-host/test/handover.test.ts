import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SUI_TESTNET_DEFAULTS } from "@blindpoc/core";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { Transaction } from "@mysten/sui/transactions";
import { toBase64 } from "@mysten/sui/utils";
import {
  HANDOVER_GAS_BUDGET,
  HandoverSponsorError,
  SPONSOR_COIN_TOP_UP,
  SuiGasSponsor,
  assertExpectedHandoverTx,
  type ExpectedHandoverTx,
  type PreparedGas,
  type SponsorSuiClientLike,
} from "../src/index.ts";

const PKG = SUI_TESTNET_DEFAULTS.pocBoxPackageId;
const ENCLAVE = `0x${"aa".repeat(32)}`;
const CLIENT = `0x${"cc".repeat(32)}`;
const BOX = `0x${"b0".repeat(32)}`;
const GAS_DIGEST = "11111111111111111111111111111111";

function gasFor(sponsor: string): PreparedGas {
  return {
    gasSponsor: sponsor,
    gasObjects: [{ objectId: `0x${"9a".repeat(32)}`, version: 7, digest: GAS_DIGEST }],
    gasPrice: 1000,
    gasBudget: Number(HANDOVER_GAS_BUDGET),
    expirationEpoch: 812,
  };
}

interface TxOverrides {
  sender?: string;
  target?: string;
  budget?: number;
  owner?: string;
  extraCommand?: boolean;
  /** `null` builds a transaction without expiration. */
  expiration?: number | null;
}

async function buildTx(gas: PreparedGas, o: TxOverrides = {}): Promise<Uint8Array> {
  const tx = new Transaction();
  tx.setSender(o.sender ?? ENCLAVE);
  tx.setGasOwner(o.owner ?? gas.gasSponsor);
  tx.setGasBudget(o.budget ?? gas.gasBudget);
  tx.setGasPrice(gas.gasPrice);
  tx.setGasPayment(gas.gasObjects.map((g) => ({ ...g })));
  tx.setExpiration(o.expiration === null ? { None: true } : { Epoch: o.expiration ?? gas.expirationEpoch });
  tx.moveCall({
    target: o.target ?? `${PKG}::poc_box::add_client`,
    arguments: [
      tx.sharedObjectRef({ objectId: BOX, initialSharedVersion: 5, mutable: true }),
      tx.pure.address(CLIENT),
    ],
  });
  if (o.extraCommand === true) {
    tx.transferObjects([tx.gas], CLIENT);
  }
  return tx.build();
}

function expectedFor(gas: PreparedGas): ExpectedHandoverTx {
  return { enclaveSuiAddress: ENCLAVE, pocBoxPackageId: PKG, gas };
}

void describe("assertExpectedHandoverTx", () => {
  const gas = gasFor(`0x${"5a".repeat(32)}`);

  void it("accepts exactly one add_client call paid with the prepared gas", async () => {
    assertExpectedHandoverTx(await buildTx(gas), expectedFor(gas));
  });

  const rejects: [string, TxOverrides, RegExp][] = [
    ["another sender", { sender: CLIENT }, /sender/],
    ["another Move call", { target: "0x2::coin::zero" }, /move call target/],
    ["another package", { target: `0x${"de".repeat(32)}::poc_box::add_client` }, /move call target/],
    ["a larger gas budget", { budget: gas.gasBudget * 2 }, /gas budget/],
    ["another gas owner", { owner: CLIENT }, /gas owner/],
    ["an extra command that moves the gas coin", { extraCommand: true }, /move call target/],
    ["no expiration", { expiration: null }, /expiration/],
    ["a later expiration epoch", { expiration: gas.expirationEpoch + 5 }, /expiration/],
  ];
  for (const [name, overrides, reason] of rejects) {
    void it(`refuses a transaction with ${name}`, async () => {
      const bytes = await buildTx(gas, overrides);
      assert.throws(() => {
        assertExpectedHandoverTx(bytes, expectedFor(gas));
      }, reason);
    });
  }

  void it("refuses bytes that are not a transaction", () => {
    assert.throws(() => {
      assertExpectedHandoverTx(new Uint8Array([1, 2, 3]), expectedFor(gas));
    }, HandoverSponsorError);
  });
});

void describe("SuiGasSponsor", () => {
  interface FakeClient extends SponsorSuiClientLike {
    executed: { signatures: string[] }[];
    conversions: bigint[];
  }

  function fakeClient(balances: string[], addressBalance = "0"): FakeClient {
    const coins = [...balances];
    const executed: { signatures: string[] }[] = [];
    const conversions: bigint[] = [];
    return {
      executed,
      conversions,
      listCoins: async () =>
        Promise.resolve({
          objects: coins.map((balance, i) => ({
            objectId: `0x${(i + 1).toString(16).padStart(64, "0")}`,
            version: String(10 + i),
            digest: GAS_DIGEST,
            balance,
          })),
        }),
      getCurrentSystemState: async () =>
        Promise.resolve({ systemState: { epoch: "900", referenceGasPrice: "1000" } }),
      getBalance: async () =>
        Promise.resolve({ balance: { coinBalance: "0", addressBalance } }),
      createCoinFromBalance: async (_signer, amount) => {
        conversions.push(amount);
        coins.push(amount.toString());
        return Promise.resolve();
      },
      executeTransaction: async ({ signatures }) => {
        executed.push({ signatures });
        return Promise.resolve({
          $kind: "Transaction" as const,
          Transaction: { digest: "SuiDigest", status: { success: true } },
        });
      },
    };
  }

  void it("picks the largest coin that covers the budget", async () => {
    const sponsor = new SuiGasSponsor(Ed25519Keypair.generate(), fakeClient(["10", "900000000", "5"]));
    const gas = await sponsor.prepareGas();
    assert.equal(gas.gasObjects.length, 1);
    assert.equal(gas.gasObjects[0]?.version, 11);
    assert.equal(gas.gasPrice, 1000);
    assert.equal(gas.gasSponsor, sponsor.address);
    assert.equal(gas.expirationEpoch, 901);
  });

  void it("turns address balance into a coin when coins cannot pay", async () => {
    const client = fakeClient([], "454905692");
    const sponsor = new SuiGasSponsor(Ed25519Keypair.generate(), client);
    const gas = await sponsor.prepareGas();
    assert.deepEqual(client.conversions, [SPONSOR_COIN_TOP_UP]);
    assert.equal(gas.gasObjects.length, 1);
  });

  void it("does not convert when the whole balance cannot pay either", async () => {
    const client = fakeClient(["10"], "20000000");
    const sponsor = new SuiGasSponsor(Ed25519Keypair.generate(), client);
    await assert.rejects(sponsor.prepareGas(), (err: unknown) => {
      assert.ok(err instanceof HandoverSponsorError);
      assert.equal(err.permanent, false);
      return true;
    });
    assert.equal(client.conversions.length, 0);
  });

  void it("reports a low balance as a retryable error", async () => {
    const sponsor = new SuiGasSponsor(Ed25519Keypair.generate(), fakeClient(["10"]));
    await assert.rejects(sponsor.prepareGas(), (err: unknown) => {
      assert.ok(err instanceof HandoverSponsorError);
      assert.equal(err.permanent, false);
      return true;
    });
  });

  void it("co-signs and sends a checked transaction with both signatures", async () => {
    const client = fakeClient(["900000000"]);
    const sponsor = new SuiGasSponsor(Ed25519Keypair.generate(), client);
    const gas = await sponsor.prepareGas();
    const bytes = await buildTx(gas);
    const digest = await sponsor.cosignAndExecute(toBase64(bytes), "enclave-sig", expectedFor(gas));
    assert.equal(digest, "SuiDigest");
    assert.equal(client.executed.length, 1);
    assert.equal(client.executed[0]?.signatures[0], "enclave-sig");
    assert.equal(client.executed[0].signatures.length, 2);
  });

  void it("never signs a transaction that fails the check", async () => {
    const client = fakeClient(["900000000"]);
    const sponsor = new SuiGasSponsor(Ed25519Keypair.generate(), client);
    const gas = await sponsor.prepareGas();
    const bytes = await buildTx(gas, { extraCommand: true });
    await assert.rejects(sponsor.cosignAndExecute(toBase64(bytes), "enclave-sig", expectedFor(gas)), /rejected/);
    assert.equal(client.executed.length, 0);
  });
});
