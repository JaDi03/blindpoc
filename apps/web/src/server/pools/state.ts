import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { emptySpecPublishState, type SpecPublishState, type SpecPublishStateStore } from "./spec-service.ts";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseState(raw: unknown): SpecPublishState {
  if (
    !isRecord(raw) ||
    typeof raw.day !== "string" ||
    typeof raw.total !== "number" ||
    !isRecord(raw.perClient) ||
    !isRecord(raw.published)
  ) {
    throw new Error("pool spec state file is not valid");
  }
  // files written before source code was published have no `sources`
  if (!isRecord(raw.sources)) raw.sources = {};
  return raw as unknown as SpecPublishState;
}

/** Keeps the state in one JSON file, written to a temporary file first and then renamed over it. */
export class FileSpecPublishStateStore implements SpecPublishStateStore {
  private readonly path: string;

  constructor(path: string) {
    this.path = path;
  }

  load(): SpecPublishState {
    if (!existsSync(this.path)) return emptySpecPublishState("");
    return parseState(JSON.parse(readFileSync(this.path, "utf8")));
  }

  save(state: SpecPublishState): void {
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
    renameSync(tmp, this.path);
  }
}

export class MemorySpecPublishStateStore implements SpecPublishStateStore {
  private state: SpecPublishState = emptySpecPublishState("");

  load(): SpecPublishState {
    return structuredClone(this.state);
  }

  save(state: SpecPublishState): void {
    this.state = structuredClone(state);
  }
}
