import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { contentSecurityPolicy, newNonce, nonceRequest } from "../src/lib/csp.ts";

function directive(csp: string, name: string): string {
  const found = csp.split("; ").find((part) => part.startsWith(`${name} `));
  assert.ok(found, `missing ${name}`);
  return found;
}

void describe("content security policy", () => {
  void it("runs only own and nonced scripts in production", () => {
    const scripts = directive(contentSecurityPolicy("abc", false), "script-src");
    assert.equal(scripts, "script-src 'self' 'nonce-abc'");
  });

  void it("allows eval only in development", () => {
    assert.match(directive(contentSecurityPolicy("abc", true), "script-src"), /'unsafe-eval'/);
    assert.doesNotMatch(contentSecurityPolicy("abc", false), /unsafe-eval/);
  });

  void it("keeps framing, plugins and other origins out", () => {
    const csp = contentSecurityPolicy("abc", false);
    assert.equal(directive(csp, "frame-ancestors"), "frame-ancestors 'none'");
    assert.equal(directive(csp, "object-src"), "object-src 'none'");
    assert.equal(directive(csp, "default-src"), "default-src 'self'");
  });

  void it("never repeats a nonce", () => {
    const nonces = new Set(Array.from({ length: 50 }, () => newNonce()));
    assert.equal(nonces.size, 50);
  });

  void it("gives each request its own nonce and hands it to the renderer", () => {
    const incoming = new Headers({ "x-nonce": "from-the-browser", accept: "text/html" });
    const first = nonceRequest(incoming, false);
    const second = nonceRequest(incoming, false);
    const nonceOf = (csp: string) => /'nonce-([^']+)'/.exec(csp)?.[1];
    assert.ok(nonceOf(first.csp));
    assert.notEqual(nonceOf(first.csp), nonceOf(second.csp));
    assert.equal(first.headers.get("x-nonce"), nonceOf(first.csp));
    assert.equal(first.headers.get("Content-Security-Policy"), first.csp);
    assert.equal(first.headers.get("accept"), "text/html");
    assert.equal(incoming.get("x-nonce"), "from-the-browser");
  });
});
