import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildPoc } from "@blindpoc/core/browser";
import { SubmitFlowError, parseStepsJson } from "../src/app/submit/submit-flow.ts";

const SPEC = `0x${"11".repeat(32)}` as const;

void describe("exploit input", () => {
  void it("reads steps and builds the same PoC bytes as the evaluator format", () => {
    const steps = parseStepsJson('{ "steps": [{ "caller": "attacker", "to": "vault", "data": "0x1234", "value": "5" }] }');
    assert.deepEqual(steps, [{ caller: "attacker", to: "vault", data: "0x1234", value: 5n }]);
    const built = buildPoc(SPEC, steps);
    assert.equal(
      built.pocJson,
      `{"specHash":"${SPEC}","salt":"${built.poc.salt}","steps":[{"caller":"attacker","to":"vault","data":"0x1234","value":"5"}]}`,
    );
  });

  void it("ignores a salt pasted with the steps, so every PoC gets a fresh one", () => {
    const pasted = `0x${"00".repeat(32)}`;
    const steps = parseStepsJson(
      `{ "salt": "${pasted}", "steps": [{ "caller": "attacker", "to": "vault", "data": "0x", "value": "0" }] }`,
    );
    assert.notEqual(buildPoc(SPEC, steps).poc.salt, pasted);
  });

  void it("refuses malformed input before anything is signed", () => {
    const bad = [
      "not json",
      "{}",
      '{ "steps": [] }',
      '{ "steps": [{ "caller": "attacker", "data": "0x12", "value": "0" }] }',
      '{ "steps": [{ "caller": "attacker", "to": "vault", "data": "0x12", "value": 5 }] }',
      '{ "steps": [{ "caller": "attacker", "to": "vault", "data": "0x12", "value": "-1" }] }',
    ];
    for (const text of bad) {
      assert.throws(() => parseStepsJson(text), SubmitFlowError);
    }
    // the format check of the PoC itself rejects a bad caller, a bad target or odd hex
    const check = (step: string) => () => buildPoc(SPEC, parseStepsJson(`{ "steps": [${step}] }`));
    assert.throws(check('{ "caller": "Bad Caller", "to": "vault", "data": "0x12", "value": "0" }'));
    assert.throws(check('{ "caller": "attacker", "to": "Bad Target", "data": "0x12", "value": "0" }'));
    assert.throws(check('{ "caller": "attacker", "to": "vault", "data": "0x123", "value": "0" }'));
  });
});
