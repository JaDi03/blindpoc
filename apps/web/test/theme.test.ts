import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { runInNewContext } from "node:vm";
import { THEME_BOOT_SCRIPT, THEME_STORAGE_KEY, resolveTheme } from "../src/lib/theme.ts";

function boot(saved: string | null, storageThrows = false): Record<string, string> {
  const dataset: Record<string, string> = {};
  runInNewContext(THEME_BOOT_SCRIPT, {
    localStorage: {
      getItem(key: string) {
        if (storageThrows) throw new Error("blocked");
        return key === THEME_STORAGE_KEY ? saved : null;
      },
    },
    document: { documentElement: { dataset } },
  });
  return dataset;
}

void describe("theme", () => {
  void it("follows the system when nothing is saved", () => {
    assert.equal(resolveTheme(null, true), "dark");
    assert.equal(resolveTheme(null, false), "light");
  });

  void it("keeps the saved choice over the system", () => {
    assert.equal(resolveTheme("light", true), "light");
    assert.equal(resolveTheme("dark", false), "dark");
  });

  void it("ignores a saved value that is not a theme", () => {
    assert.equal(resolveTheme("<script>", true), "dark");
  });

  void it("applies only light or dark before the first paint", () => {
    assert.deepEqual(boot("dark"), { theme: "dark" });
    assert.deepEqual(boot("light"), { theme: "light" });
    assert.deepEqual(boot("red"), {});
    assert.deepEqual(boot(null), {});
  });

  void it("falls back to the system when storage is blocked", () => {
    assert.deepEqual(boot(null, true), {});
  });
});
