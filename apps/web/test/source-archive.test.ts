import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { strFromU8, unzipSync } from "fflate";
import { sourceArchive } from "../src/app/submit/source-archive.ts";

void describe("source code download", () => {
  void it("holds only the verified sources and a README", () => {
    const zip = unzipSync(
      sourceArchive("9", [
        { path: "src/Vault.sol", content: "contract Vault {}" },
        { path: "lib/oz/Token.sol", content: "contract Token {}" },
      ]),
    );
    assert.deepEqual(Object.keys(zip).sort(), [
      "blindpoc-bounty-9-source/README.md",
      "blindpoc-bounty-9-source/src/lib/oz/Token.sol",
      "blindpoc-bounty-9-source/src/src/Vault.sol",
    ]);
    assert.equal(strFromU8(zip["blindpoc-bounty-9-source/src/src/Vault.sol"] ?? new Uint8Array()), "contract Vault {}");
    for (const name of Object.keys(zip)) {
      assert.doesNotMatch(name, /poc\.json|rules\.json|\/test\/|foundry\.toml/);
    }
  });

  void it("keeps every path inside its folder", () => {
    const zip = unzipSync(
      sourceArchive("3", [
        { path: "../../etc/passwd", content: "x" },
        { path: "/abs/./A.sol", content: "y" },
        { path: "..", content: "z" },
      ]),
    );
    assert.deepEqual(Object.keys(zip).sort(), [
      "blindpoc-bounty-3-source/README.md",
      "blindpoc-bounty-3-source/src/abs/A.sol",
      "blindpoc-bounty-3-source/src/etc/passwd",
    ]);
  });
});
