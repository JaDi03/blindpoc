import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { PINNED_CHAIN_KEYS, pinnedChainValues } from "../src/config/pinned-chain-keys.mjs";
import { pinnedChain } from "../src/config/pinned-chain.ts";

const id = (byte: string) => `0x${byte.repeat(32)}`;
const pcr = (byte: string) => byte.repeat(48);

const PUBLIC_ENV = {
  ESCROW_ADDRESS: "0x0000000000000000000000000000000000000002",
  BLIND_EVALUATOR_ADDRESS: "0x0000000000000000000000000000000000000004",
  BOUNTY_POOL_ADDRESS: "0x0000000000000000000000000000000000000001",
  SUI_ENCLAVE_PACKAGE_ID: id("a1"),
  SUI_APP_PACKAGE_ID: id("a2"),
  SUI_ENCLAVE_CONFIG_ID: id("a3"),
  ENCLAVE_PCR0: pcr("01"),
  ENCLAVE_PCR1: pcr("02"),
  ENCLAVE_PCR2: pcr("03"),
};

void describe("chain values pinned in the browser bundle", () => {
  void it("copies only allowlisted keys, never a secret", () => {
    const values = pinnedChainValues({
      ...PUBLIC_ENV,
      ARC_RELAYER_PRIVATE_KEY: "secret",
      WEB_SUI_SPONSOR_SECRET_KEY: "secret",
      SUI_GAS_SPONSOR_SECRET_KEY: "secret",
      ARC_RPC_URL: "https://rpc.example.com/with-key",
      SUI_ENCLAVE_ID: id("ee"),
    });
    for (const key of Object.keys(values)) assert.ok(PINNED_CHAIN_KEYS.includes(key), key);
    assert.ok(!JSON.stringify(values).includes("secret"));
    assert.ok(!JSON.stringify(values).includes("rpc.example.com"));
    for (const key of PINNED_CHAIN_KEYS) assert.doesNotMatch(key, /PRIVATE|SECRET|RPC_URL|SUI_ENCLAVE_ID/);
  });

  void it("defaults the Seal key servers to the SDK list, as the server does", () => {
    const servers = (pinnedChainValues(PUBLIC_ENV).SEAL_KEY_SERVER_IDS ?? "").split(",");
    assert.ok(servers.length >= 2);
    for (const server of servers) assert.match(server, /^0x[0-9a-f]{64}$/);
  });

  void it("builds the submit config with the bundled PCRs and the server's enclave hint", () => {
    const config = pinnedChain(id("ee"), pinnedChainValues(PUBLIC_ENV));
    assert.equal(config.enclave.enclaveId, id("ee"));
    assert.equal(config.enclave.expectedPcrs.pcr0, pcr("01"));
    assert.equal(config.arc.escrowAddress, PUBLIC_ENV.ESCROW_ADDRESS);
    assert.ok(config.sealKeyServerIds.length >= 2);
  });

  void it("refuses a page built without the enclave values", () => {
    const rest: Record<string, string> = { ...PUBLIC_ENV };
    delete rest.ENCLAVE_PCR0;
    assert.throws(() => pinnedChain(id("ee"), pinnedChainValues(rest)));
    assert.throws(() => pinnedChain(id("ee"), {}));
  });
});
