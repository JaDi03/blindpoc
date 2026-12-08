import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";
import { decodeEd25519SuiKey } from "../src/sui-key.ts";

void describe("decodeEd25519SuiKey", () => {
  void it("returns the same Ed25519 keypair", () => {
    const kp = Ed25519Keypair.generate();
    const decoded = decodeEd25519SuiKey(kp.getSecretKey(), "TEST_KEY");
    assert.equal(decoded.toSuiAddress(), kp.toSuiAddress());
  });

  void it("never echoes a mistyped key in the error", () => {
    const real = Ed25519Keypair.generate().getSecretKey();
    const typo = `${real.slice(0, -1)}${real.endsWith("q") ? "p" : "q"}`;
    assert.throws(
      () => decodeEd25519SuiKey(typo, "TEST_KEY"),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal(err.message, "TEST_KEY is not a valid suiprivkey value");
        assert.ok(!err.message.includes(typo.slice(10, 40)));
        return true;
      },
    );
  });

  void it("refuses a key of another scheme", () => {
    const secp = Secp256k1Keypair.generate().getSecretKey();
    assert.throws(() => decodeEd25519SuiKey(secp, "TEST_KEY"), /must be an Ed25519 key/);
  });
});
