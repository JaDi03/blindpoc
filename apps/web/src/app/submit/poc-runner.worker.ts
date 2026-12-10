/// <reference lib="webworker" />
import { parseSpecJson } from "@blindpoc/core/browser";
import { runPoc } from "@blindpoc/core/runner";
import type { TryRequest, TryResponse } from "./try-poc.ts";

// runs in its own thread with no network access of its own: the PoC never leaves this browser
self.onmessage = (event: MessageEvent<TryRequest>) => {
  const { specJson, specHash, steps } = event.data;
  runPoc(parseSpecJson(specJson), { specHash, steps }).then(
    (result) => {
      self.postMessage({ ok: true, result } satisfies TryResponse);
    },
    (err: unknown) => {
      self.postMessage({ ok: false, error: err instanceof Error ? err.message : "the PoC could not run" } satisfies TryResponse);
    },
  );
};
