import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { resetWalrusOnFailure } from "../src/server/walrus-reset.ts";

function fakeWalrus() {
  const client = { resets: 0, reset() { client.resets += 1; } };
  return client;
}

void describe("resetWalrusOnFailure", () => {
  void it("keeps the cache when the write works", async () => {
    const walrus = fakeWalrus();
    assert.equal(await resetWalrusOnFailure(walrus, () => Promise.resolve("blob")), "blob");
    assert.equal(walrus.resets, 0);
  });

  void it("drops the cache and passes the same error on when the write fails", async () => {
    const walrus = fakeWalrus();
    const error = new Error("Insufficient balance of WAL");
    await assert.rejects(resetWalrusOnFailure(walrus, () => Promise.reject(error)), (err) => err === error);
    assert.equal(walrus.resets, 1);
  });

  void it("lets the next attempt work after a failure without a restart", async () => {
    const walrus = fakeWalrus();
    let funded = false;
    const write = () => (funded ? Promise.resolve("blob") : Promise.reject(new Error("no WAL")));
    await assert.rejects(resetWalrusOnFailure(walrus, write));
    funded = true;
    assert.equal(await resetWalrusOnFailure(walrus, write), "blob");
    assert.equal(walrus.resets, 1);
  });
});
