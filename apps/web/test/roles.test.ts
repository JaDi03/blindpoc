import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isPoolOwner, poolsOwnedBy } from "../src/lib/roles.ts";

const OWNER = "0x00000000000000000000000000000000000000aA";
const OTHER = "0x00000000000000000000000000000000000000bb";

void describe("isPoolOwner", () => {
  void it("matches the owner whatever the letter case", () => {
    assert.equal(isPoolOwner(OWNER, OWNER.toLowerCase()), true);
    assert.equal(isPoolOwner(OWNER.toLowerCase(), OWNER), true);
  });

  void it("is false for another wallet and with no wallet", () => {
    assert.equal(isPoolOwner(OWNER, OTHER), false);
    assert.equal(isPoolOwner(OWNER, undefined), false);
  });
});

void describe("poolsOwnedBy", () => {
  const pools = [
    { poolId: "1", owner: OWNER },
    { poolId: "2", owner: OTHER },
    { poolId: "3", owner: OWNER.toLowerCase() },
  ];

  void it("keeps only the connected wallet's pools in order", () => {
    assert.deepEqual(
      poolsOwnedBy(pools, OWNER).map((pool) => pool.poolId),
      ["1", "3"],
    );
  });

  void it("returns nothing with no wallet", () => {
    assert.deepEqual(poolsOwnedBy(pools, undefined), []);
  });
});
