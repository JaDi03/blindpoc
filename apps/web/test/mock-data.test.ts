import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { dataSource, tamperOneByte } from "../src/data/index.ts";
import type { ScenarioId } from "../src/data/types.ts";

void describe("mockDataSource", () => {
  void it("lists both seeded demo jobs and resolves by decimal ID", async () => {
    const jobs = await dataSource.listJobs();
    assert.equal(jobs.length, 2);
    assert.equal(jobs[0]?.id, "101");
    assert.equal(jobs[1]?.id, "102");

    const j101 = await dataSource.getJob("101");
    assert.ok(j101);
    assert.equal(j101.scenario, "exploit");
    assert.equal(j101.decryption.allowed, true);

    const j102 = await dataSource.getJob("102");
    assert.ok(j102);
    assert.equal(j102.scenario, "reject");
    assert.equal(j102.decryption.allowed, false);

    assert.equal(await dataSource.getJob("999"), null);
    assert.equal(await dataSource.getJob("abc"), null);
  });

  void it("verifies both seeded mock jobs and rejects 1-byte tamper", async () => {
    for (const id of ["101", "102"]) {
      const job = await dataSource.getJob(id);
      assert.ok(job);
      const report = await dataSource.verifyVerdict(job.bundle);
      assert.equal(report.valid, true);

      const { tampered } = tamperOneByte(job.bundle, "verdictJson");
      const tamperedReport = await dataSource.verifyVerdict(tampered);
      assert.equal(tamperedReport.valid, false);
      assert.equal(tamperedReport.verdictHashMatches, false);
    }
  });

  void it("handles exploit, reject, invalid scenario, 409, 503, and 500 modes", async () => {
    const exploitRes = await dataSource.runScenario("exploit", "normal");
    assert.equal(exploitRes.kind, "ok");

    const rejectRes = await dataSource.runScenario("reject", "normal");
    assert.equal(rejectRes.kind, "ok");

    const invalidRes = await dataSource.runScenario(
      "Exploit" as ScenarioId,
      "normal",
    );
    assert.equal(invalidRes.kind, "error");
    assert.equal(invalidRes.status, 400);

    const busyRes = await dataSource.runScenario("exploit", "busy");
    assert.equal(busyRes.kind, "busy");
    assert.equal(busyRes.status, 409);
    assert.equal(busyRes.activeJobId, "101");

    const pausedRes = await dataSource.runScenario("exploit", "paused");
    assert.equal(pausedRes.kind, "paused");
    assert.equal(pausedRes.status, 503);

    const errRes = await dataSource.runScenario("exploit", "error");
    assert.equal(errRes.kind, "error");
    assert.equal(errRes.status, 500);
  });
});
