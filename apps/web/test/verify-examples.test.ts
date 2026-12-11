import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MAX_VERIFY_EXAMPLES, parseExampleJobs } from "../src/lib/verify-examples.ts";

void describe("parseExampleJobs", () => {
  void it("keeps whole job numbers in the given order", () => {
    assert.deepEqual(parseExampleJobs("10,9"), ["10", "9"]);
    assert.deepEqual(parseExampleJobs(" 10 , 9 "), ["10", "9"]);
  });

  void it("shows nothing when unset or empty", () => {
    assert.deepEqual(parseExampleJobs(undefined), []);
    assert.deepEqual(parseExampleJobs(""), []);
    assert.deepEqual(parseExampleJobs(" , "), []);
  });

  void it("drops anything that is not a job number, and repeats", () => {
    assert.deepEqual(parseExampleJobs("0,-1,abc,1.5,07,<b>,10,10"), ["10"]);
  });

  void it("keeps at most the limit", () => {
    const many = Array.from({ length: MAX_VERIFY_EXAMPLES + 3 }, (_, i) => String(i + 1)).join(",");
    assert.equal(parseExampleJobs(many).length, MAX_VERIFY_EXAMPLES);
  });
});
