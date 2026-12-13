import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { walrusNotStoringReason } from "../src/lib/walrus-status.ts";

const answer = (body: unknown, status = 200) => (() => Promise.resolve(new Response(JSON.stringify(body), { status }))) as unknown as typeof fetch;

void describe("walrusNotStoringReason", () => {
  void it("returns the server's reason when Walrus is not storing", async () => {
    assert.equal(await walrusNotStoringReason(answer({ storing: false, message: "Walrus testnet is down" })), "Walrus testnet is down");
  });

  void it("lets the flow go on when Walrus stores, or nobody can tell", async () => {
    assert.equal(await walrusNotStoringReason(answer({ storing: true })), null);
    assert.equal(await walrusNotStoringReason(answer({ storing: null })), null);
    assert.equal(await walrusNotStoringReason(answer({}, 500)), null);
    assert.equal(await walrusNotStoringReason(() => Promise.reject(new Error("offline"))), null);
  });
});
