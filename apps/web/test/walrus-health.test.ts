import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createWalrusHealth, judgeWalrusWrites } from "../src/server/walrus-health.ts";

const NOW = Date.parse("2026-12-13T01:30:00Z");
const MIN = 60_000;
// `count` event times spread evenly over the `spanMin` minutes before NOW
const times = (count: number, spanMin: number) => Array.from({ length: count }, (_, i) => NOW - Math.round((i * spanMin * MIN) / count));

void describe("judgeWalrusWrites", () => {
  void it("says storing when most registered blobs get certified", () => {
    assert.equal(judgeWalrusWrites(times(50, 15), times(50, 12), NOW), "storing");
  });

  void it("says not storing when blobs keep being registered and almost none certified (testnet, 2026-12-12)", () => {
    // measured: 50 registrations in 17 min, last certification 80 min earlier
    assert.equal(judgeWalrusWrites(times(50, 17), [NOW - 80 * MIN, NOW - 300 * MIN], NOW), "not_storing");
  });

  void it("counts only certifications since the oldest registration", () => {
    const old = Array.from({ length: 50 }, () => NOW - 60 * MIN);
    assert.equal(judgeWalrusWrites(times(50, 10), old, NOW), "not_storing");
  });

  void it("never blocks on a burst of registrations in a few minutes", () => {
    assert.equal(judgeWalrusWrites(times(50, 3), [], NOW), "unknown");
  });

  void it("never blocks on too little traffic", () => {
    assert.equal(judgeWalrusWrites(times(19, 10), [], NOW), "unknown");
    assert.equal(judgeWalrusWrites(times(50, 180), [], NOW), "unknown");
  });
});

const PKG = `0x${"d8".repeat(32)}`;

function fakeGraphql(registered: number[], certified: number[], fail = false) {
  const calls: string[] = [];
  const doFetch = ((_url: unknown, init?: RequestInit) => {
    const query = (JSON.parse(typeof init?.body === "string" ? init.body : "{}") as { query: string }).query;
    calls.push(query);
    if (fail) return Promise.reject(new Error("network down"));
    const iso = (t: number) => ({ timestamp: new Date(t).toISOString() });
    let data: unknown;
    if (query.includes("asMoveObject")) data = { object: { asMoveObject: { contents: { type: { repr: `${PKG}::system::System` } } } } };
    else if (query.includes("::events::BlobRegistered")) data = { events: { nodes: registered.map(iso) } };
    else data = { events: { nodes: certified.map(iso) } };
    return Promise.resolve(new Response(JSON.stringify({ data }), { status: 200, headers: { "content-type": "application/json" } }));
  }) as typeof fetch;
  return { doFetch, calls };
}

void describe("createWalrusHealth", () => {
  void it("reads the events of the package named by the system object", async () => {
    const gql = fakeGraphql(times(50, 17), []);
    let now = NOW;
    const health = createWalrusHealth({ graphqlUrl: "https://g", systemObjectId: "0x6c", fetch: gql.doFetch, now: () => now });
    assert.equal(await health.check(), "not_storing");
    assert.ok(gql.calls.some((q) => q.includes(`${PKG}::events::BlobCertified`)));
    now += 30_000;
    await health.check();
    assert.equal(gql.calls.length, 3, "one read a minute");
  });

  void it("reads as unknown when Sui GraphQL fails, so nothing is blocked", async () => {
    const gql = fakeGraphql([], [], true);
    const health = createWalrusHealth({ graphqlUrl: "https://g", systemObjectId: "0x6c", fetch: gql.doFetch, now: () => NOW });
    assert.equal(await health.check(), "unknown");
  });

  void it("sees the network come back after the cache minute", async () => {
    const registered = times(50, 17);
    let certified: number[] = [];
    const gql = { doFetch: ((url: string, init?: RequestInit) => fakeGraphql(registered, certified).doFetch(url, init)) as typeof fetch };
    let now = NOW;
    const health = createWalrusHealth({ graphqlUrl: "https://g", systemObjectId: "0x6c", fetch: gql.doFetch, now: () => now });
    assert.equal(await health.check(), "not_storing");
    certified = times(50, 12);
    now += 60_000;
    assert.equal(await health.check(), "storing");
  });
});
