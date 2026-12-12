// Runner entry for browsers: lets a researcher run a PoC locally with the evaluator's own runner.
export { runPoc } from "./runner/run-poc.ts";
export type { Poc, PocStep } from "./runner/poc-format.ts";
export type { AssetOutcome, RunResult, RunSpec, StepTrace } from "./runner/spec-format.ts";
