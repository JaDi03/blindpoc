import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { pocBoxProblem, type ExpectedBox } from "../src/app/submit/box-check.ts";

const id = (byte: string) => `0x${byte.repeat(32)}`;

const EXPECTED: ExpectedBox = { packageId: id("b0"), creator: id("c1"), enclaveSuiAddress: id("e1") };

function box(json: Record<string, unknown>, type = `${id("b0")}::poc_box::PocBox`) {
  return { type, json: { creator: id("c1"), enclave: id("e1"), job_id: null, blob_id: null, client: null, ...json } };
}

void describe("the browser checks the PocBox before sealing the PoC to it", () => {
  void it("accepts a fresh box of ours, bound to the attested enclave", () => {
    assert.equal(pocBoxProblem(box({}), EXPECTED), null);
    assert.equal(pocBoxProblem(box({ client: { vec: [] } }), EXPECTED), null);
  });

  void it("refuses a box bound to another enclave", () => {
    assert.match(pocBoxProblem(box({ enclave: id("66") }), EXPECTED) ?? "", /another enclave/);
  });

  void it("refuses a box of another package that copies the fields", () => {
    assert.match(pocBoxProblem(box({}, `${id("66")}::poc_box::PocBox`), EXPECTED) ?? "", /not a BlindPoC box/);
  });

  void it("refuses a box created by another key", () => {
    assert.match(pocBoxProblem(box({ creator: id("66") }), EXPECTED) ?? "", /another submission/);
  });

  void it("refuses a box already finalized or with a reader", () => {
    assert.match(pocBoxProblem(box({ job_id: "7" }), EXPECTED) ?? "", /already used/);
    assert.match(pocBoxProblem(box({ blob_id: { vec: ["AAAA"] } }), EXPECTED) ?? "", /already used/);
    assert.match(pocBoxProblem(box({ client: id("66") }), EXPECTED) ?? "", /already used/);
  });

  void it("refuses a missing or malformed object", () => {
    assert.ok(pocBoxProblem(null, EXPECTED) !== null);
    assert.ok(pocBoxProblem({ type: `${id("b0")}::poc_box::PocBox`, json: null }, EXPECTED) !== null);
  });

  void it("compares addresses in their normalized form", () => {
    assert.equal(pocBoxProblem(box({ enclave: id("e1").toUpperCase().replace("0X", "0x") }), EXPECTED), null);
  });
});
