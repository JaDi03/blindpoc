import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createWalrusVerdictPublisher } from "../src/index.ts";

void describe("Walrus verdict publisher", () => {
  void it("stores a non-deletable blob and abandons an upload that takes too long", async () => {
    const seen: { epochs: number; deletable: boolean; hasSignal: boolean }[] = [];
    const writer = {
      async uploadBlob(_data: Uint8Array, options: { epochs: number; deletable: boolean; signal?: AbortSignal }) {
        seen.push({ epochs: options.epochs, deletable: options.deletable, hasSignal: options.signal !== undefined });
        // a stuck relay: only the abort signal ends the upload
        return new Promise<never>((_resolve, reject) => {
          options.signal?.addEventListener("abort", () => {
            reject(new Error("upload aborted"));
          });
        });
      },
    };
    const publisher = createWalrusVerdictPublisher(writer, 30, 20);
    await assert.rejects(publisher.publish(new Uint8Array([1])), /upload aborted/);
    assert.deepEqual(seen, [{ epochs: 30, deletable: false, hasSignal: true }]);
  });
});
