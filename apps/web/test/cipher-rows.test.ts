import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cipherRows } from "../src/lib/cipher-rows.ts";

void describe("cipherRows", () => {
  void it("gives the asked number of rows of hex in groups of 8", () => {
    const rows = cipherRows(5, 32);
    assert.equal(rows.length, 5);
    for (const row of rows) assert.match(row, /^([0-9a-f]{8} ){3}[0-9a-f]{8}$/);
  });

  void it("uses the random source it is given", () => {
    const zero = () => 0;
    assert.deepEqual(cipherRows(1, 16, zero), ["00000000 00000000"]);
  });

  void it("returns nothing for zero rows", () => {
    assert.deepEqual(cipherRows(0, 16), []);
  });
});
