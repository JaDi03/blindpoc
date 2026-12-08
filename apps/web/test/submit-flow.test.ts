import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildPoc } from "@blindpoc/core/browser";
import { SubmitFlowError, parseStepsJson } from "../src/app/submit/submit-flow.ts";

const SPEC = `0x${"11".repeat(32)}` as const;

void describe("exploit input", () => {
  void it("reads steps and builds the same PoC bytes as the evaluator format", () => {
    const steps = parseStepsJson('{ "steps": [{ "caller": "attacker", "data": "0x1234", "value": "5" }] }');
    assert.deepEqual(steps, [{ caller: "attacker", data: "0x1234", value: 5n }]);
    const built = buildPoc(SPEC, steps);
    assert.equal(
      built.pocJson,
      `{"specHash":"${SPEC}","steps":[{"caller":"attacker","data":"0x1234","value":"5"}]}`,
    );
  });

  void it("refuses malformed input before anything is signed", () => {
    const bad = [
      "not json",
      "{}",
      '{ "steps": [] }',
      '{ "steps": [{ "caller": "attacker", "data": "0x12", "value": 5 }] }',
      '{ "steps": [{ "caller": "attacker", "data": "0x12", "value": "-1" }] }',
    ];
    for (const text of bad) {
      assert.throws(() => parseStepsJson(text), SubmitFlowError);
    }
    // the format check of the PoC itself rejects a bad caller or odd hex
    assert.throws(() => buildPoc(SPEC, parseStepsJson('{ "steps": [{ "caller": "Bad Caller", "data": "0x12", "value": "0" }] }')));
    assert.throws(() => buildPoc(SPEC, parseStepsJson('{ "steps": [{ "caller": "attacker", "data": "0x123", "value": "0" }] }')));
  });
});
