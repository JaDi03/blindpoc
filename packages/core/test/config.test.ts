import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  ARC_TESTNET_DEFAULTS,
  ConfigError,
  SUI_TESTNET_DEFAULTS,
  assertLoopbackEnclaveUrl,
  formatWalrusSpecUri,
  loadEnvironmentConfig,
  parseWalrusSpecUri,
} from "../src/index.ts";

const VALID_ENV: Record<string, string> = {
  ARC_RPC_URL: "https://rpc.example.invalid",
  ESCROW_ADDRESS: "0x0000000000000000000000000000000000000001",
  BLIND_EVALUATOR_ADDRESS: "0x0000000000000000000000000000000000000002",
  BOUNTY_POOL_ADDRESS: "0x0000000000000000000000000000000000000003",
  SUI_ENCLAVE_PACKAGE_ID: `0x${"11".repeat(32)}`,
  SUI_APP_PACKAGE_ID: `0x${"22".repeat(32)}`,
  SUI_ENCLAVE_CONFIG_ID: `0x${"33".repeat(32)}`,
  SUI_ENCLAVE_ID: `0x${"44".repeat(32)}`,
  ENCLAVE_PCR0: "aa".repeat(48),
  ENCLAVE_PCR1: "bb".repeat(48),
  ENCLAVE_PCR2: "cc".repeat(48),
};

void describe("environment config and specUri validation", () => {
  void it("loads valid environment config with Arc Testnet defaults", () => {
    const cfg = loadEnvironmentConfig(VALID_ENV);
    assert.equal(cfg.arc.chainId, ARC_TESTNET_DEFAULTS.chainId);
    assert.equal(cfg.arc.usdcAddress, ARC_TESTNET_DEFAULTS.usdcAddress);
    assert.equal(cfg.arc.maxLogBlockRange, 10_000n);
    assert.equal(cfg.host.enclaveBaseUrl, "http://127.0.0.1:3000");
    assert.equal(cfg.enclaveIdentity.expectedPcrs.pcr0, "aa".repeat(48));
    assert.equal(cfg.sui.pocBoxPackageId, SUI_TESTNET_DEFAULTS.pocBoxPackageId);
    assert.equal(cfg.host.pocBlobMinEpochsLeft, 2);
    assert.equal(cfg.host.verdictBlobEpochs, 30);
    assert.equal(cfg.host.maxDailyVerdicts, 50);
    for (const key of ["VERDICT_BLOB_EPOCHS", "HOST_MAX_DAILY_VERDICTS"]) {
      assert.throws(() => loadEnvironmentConfig({ ...VALID_ENV, [key]: "0" }), ConfigError);
    }
    assert.equal(
      loadEnvironmentConfig({ ...VALID_ENV, POC_BLOB_MIN_EPOCHS_LEFT: "5" }).host.pocBlobMinEpochsLeft,
      5,
    );
    for (const bad of ["0", "-1", "1.5", "two"]) {
      assert.throws(
        () => loadEnvironmentConfig({ ...VALID_ENV, POC_BLOB_MIN_EPOCHS_LEFT: bad }),
        ConfigError,
      );
    }

    const customPkg = `0x${"77".repeat(32)}`;
    const overridden = loadEnvironmentConfig({ ...VALID_ENV, SUI_POC_BOX_PACKAGE_ID: customPkg });
    assert.equal(overridden.sui.pocBoxPackageId, customPkg);
    assert.throws(
      () => loadEnvironmentConfig({ ...VALID_ENV, SUI_NETWORK: "mainnet" }),
      ConfigError,
    );
  });

  void it("rejects missing required fields, bad addresses, and non-loopback enclave URLs", () => {
    const noRpc = { ...VALID_ENV };
    delete noRpc.ARC_RPC_URL;
    assert.throws(() => loadEnvironmentConfig(noRpc), ConfigError);
    assert.throws(
      () => loadEnvironmentConfig({ ...VALID_ENV, ESCROW_ADDRESS: "0xbad" }),
      ConfigError,
    );
    assert.throws(
      () => loadEnvironmentConfig({ ...VALID_ENV, ENCLAVE_PCR0: "aa" }),
      ConfigError,
    );
    assert.throws(() => assertLoopbackEnclaveUrl("http://192.0.2.1:3000"), ConfigError);
    assert.throws(() => assertLoopbackEnclaveUrl("http://localhost:3000"), ConfigError);
    assert.throws(() => assertLoopbackEnclaveUrl("https://127.0.0.1:3000"), ConfigError);
    assert.throws(() => assertLoopbackEnclaveUrl("http://127.0.0.1:3000/extra"), ConfigError);
  });

  void it("accepts walrus:// specUri and blocks SSRF HTTP/HTTPS URIs", () => {
    const blobId = "6v3wQZcfMsjYtCR7JpcdRfnW6QRplFVdCRcEGAUdhkw";
    const uri = formatWalrusSpecUri(blobId);
    assert.equal(uri, `walrus://${blobId}`);
    assert.equal(parseWalrusSpecUri(uri), blobId);

    for (const bad of [
      "http://127.0.0.1:3000/spec.json",
      "https://example.com/spec.json",
      "walrus://too-short",
      `walrus://${blobId}/../other`,
      `walrus://${blobId}?foo=bar`,
    ]) {
      assert.throws(() => parseWalrusSpecUri(bad), ConfigError);
    }
  });
});
