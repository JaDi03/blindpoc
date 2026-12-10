import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { RunResult } from "@blindpoc/core/runner";
import { summarizeResult } from "../src/app/submit/try-poc.ts";

const base: RunResult = {
  broken: false,
  assets: [{ asset: "native", scopeLoss: 0n, attackerGain: 0n }],
  trace: [
    { index: 0, phase: "setup", caller: "honest", ok: true, gasUsed: 50_000n },
    { index: 0, phase: "poc", caller: "attacker", ok: true, gasUsed: 21_000n },
  ],
};

void describe("try in the browser", () => {
  void it("says a broken PoC would be paid and shows what moved", () => {
    const s = summarizeResult({ ...base, broken: true, assets: [{ asset: "native", scopeLoss: 5n * 10n ** 18n, attackerGain: 5n * 10n ** 18n }] });
    assert.equal(s.broken, true);
    assert.match(s.headline, /would pay/);
    assert.equal(s.assets[0]?.scopeLoss, "5 native");
    assert.deepEqual(s.steps, [{ label: "Step 1", ok: true, gasUsed: "21000" }]);
  });

  void it("warns the bond would be lost and names the step that reverts", () => {
    const s = summarizeResult({ ...base, trace: [...base.trace, { index: 1, phase: "poc", caller: "attacker", ok: false, gasUsed: 30_000n }] });
    assert.match(s.headline, /PoC step 2 reverts.*lose your bond/);
    assert.match(summarizeResult(base).headline, /no listed asset moves/);
  });

  void it("shows token amounts in base units", () => {
    const s = summarizeResult({ ...base, assets: [{ asset: "usdc", scopeLoss: 1_000_000n, attackerGain: -1n }] });
    assert.deepEqual(s.assets, [{ asset: "usdc", scopeLoss: "1000000 token units", attackerGain: "-1 token units" }]);
  });
});
