import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { sha256, stringToBytes } from "viem";
import { OwnerReadError, canAskForKey, checkCiphertext, checkDeliverable, type ParsedCiphertext } from "../src/lib/owner-read.ts";

const PKG = `0x${"0a".repeat(32)}`;
const BOX = `0x${"0b".repeat(32)}`;
const S1 = `0x${"01".repeat(32)}`;
const S2 = `0x${"02".repeat(32)}`;
const SETTINGS = { pocBoxPackageId: PKG, sealKeyServerIds: [S1, S2], sealThreshold: 2 };
const GOOD: ParsedCiphertext = {
  packageId: PKG,
  id: `${"0b".repeat(32)}${"ff".repeat(8)}`,
  threshold: 2,
  services: [
    [S1, 0],
    [S2, 1],
  ],
};

void describe("checkCiphertext", () => {
  void it("accepts a file bound to this box and the configured servers", () => {
    assert.equal(checkCiphertext(GOOD, BOX, SETTINGS), GOOD.id);
  });

  void it("refuses another policy, another box, a bare box id, another threshold or a foreign server", () => {
    const bad: ParsedCiphertext[] = [
      { ...GOOD, packageId: `0x${"0c".repeat(32)}` },
      { ...GOOD, id: `${"0c".repeat(32)}${"ff".repeat(8)}` },
      { ...GOOD, id: "0b".repeat(32) },
      { ...GOOD, threshold: 1 },
      { ...GOOD, services: [[S1, 0], [`0x${"03".repeat(32)}`, 1]] },
    ];
    for (const parsed of bad) assert.throws(() => checkCiphertext(parsed, BOX, SETTINGS), OwnerReadError);
  });
});

void describe("checkDeliverable", () => {
  void it("returns the text only when its sha256 is the deliverable", () => {
    const bytes = stringToBytes('{"steps":[]}');
    assert.equal(checkDeliverable(bytes, sha256(bytes)), '{"steps":[]}');
    assert.throws(() => checkDeliverable(stringToBytes("other"), sha256(bytes)), OwnerReadError);
  });
});

void describe("canAskForKey", () => {
  void it("lets only the box client ask, whatever the address form", () => {
    assert.equal(canAskForKey("0x" + "0d".repeat(32), `0x${"0D".repeat(32)}`), true);
    assert.equal(canAskForKey("0x" + "0e".repeat(32), `0x${"0d".repeat(32)}`), false);
    assert.equal(canAskForKey(undefined, `0x${"0d".repeat(32)}`), false);
    assert.equal(canAskForKey("0x" + "0d".repeat(32), null), false);
  });
});
