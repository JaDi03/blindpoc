import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { Hex } from "viem";
import {
  OWNER_KEY_MESSAGE,
  OwnerKeyError,
  ownerKeyForNewPool,
  ownerKeyFromSignature,
} from "../src/lib/owner-sui-key.ts";

const freshAccount = () => privateKeyToAccount(generatePrivateKey());

void describe("owner Sui key", () => {
  void it("K1: the same account always gets the same Sui address", async () => {
    const account = freshAccount();
    const sign = (message: string) => account.signMessage({ message });
    const a = ownerKeyFromSignature(await sign(OWNER_KEY_MESSAGE)).toSuiAddress();
    const b = (await ownerKeyForNewPool(sign)).toSuiAddress();
    assert.equal(a, b);
    assert.match(a, /^0x[0-9a-f]{64}$/);
  });

  void it("K1: different accounts get different Sui addresses", async () => {
    const one = await freshAccount().signMessage({ message: OWNER_KEY_MESSAGE });
    const two = await freshAccount().signMessage({ message: OWNER_KEY_MESSAGE });
    assert.notEqual(ownerKeyFromSignature(one).toSuiAddress(), ownerKeyFromSignature(two).toSuiAddress());
  });

  void it("K2: a wallet that signs differently each time is refused", async () => {
    const first = await freshAccount().signMessage({ message: OWNER_KEY_MESSAGE });
    const second = await freshAccount().signMessage({ message: OWNER_KEY_MESSAGE });
    let call = 0;
    const flaky = (): Promise<Hex> => Promise.resolve(call++ === 0 ? first : second);
    await assert.rejects(ownerKeyForNewPool(flaky), OwnerKeyError);
  });

  void it("refuses a signature that is not 65 bytes of hex", () => {
    assert.throws(() => ownerKeyFromSignature("0x1234"), OwnerKeyError);
    assert.throws(() => ownerKeyFromSignature(`0x${"zz".repeat(65)}`), OwnerKeyError);
  });
});
