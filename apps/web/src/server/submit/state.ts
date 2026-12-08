import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

/** The Walrus upload of a job's PoC as far as it got: registered, or uploaded with its certificate. */
export type StoredBlobStep =
  | {
      readonly step: "registered";
      readonly blobId: string;
      readonly blobObjectId: string;
      readonly txDigest: string;
      readonly nonce?: string;
    }
  | {
      readonly step: "uploaded";
      readonly blobId: string;
      readonly blobObjectId: string;
      readonly txDigest?: string;
      readonly certificate: string;
    };

export interface JobBlobRecord {
  readonly boxId: string;
  readonly sender: string;
  step?: StoredBlobStep;
  finalized: boolean;
}

export interface SubmitState {
  /** UTC day (YYYY-MM-DD) the counters below belong to. */
  day: string;
  total: number;
  perClient: Record<string, number>;
  jobs: Record<string, JobBlobRecord>;
}

export interface SubmitStateStore {
  load(): SubmitState;
  save(state: SubmitState): void;
}

export function emptyState(day: string): SubmitState {
  return { day, total: 0, perClient: {}, jobs: {} };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseState(raw: unknown): SubmitState {
  if (
    !isRecord(raw) ||
    typeof raw.day !== "string" ||
    typeof raw.total !== "number" ||
    !isRecord(raw.perClient) ||
    !isRecord(raw.jobs)
  ) {
    throw new Error("submit state file is not valid");
  }
  return raw as unknown as SubmitState;
}

/** Keeps the state in one JSON file, written to a temporary file first and then renamed over it. */
export class FileSubmitStateStore implements SubmitStateStore {
  private readonly path: string;

  constructor(path: string) {
    this.path = path;
  }

  load(): SubmitState {
    if (!existsSync(this.path)) return emptyState("");
    return parseState(JSON.parse(readFileSync(this.path, "utf8")));
  }

  save(state: SubmitState): void {
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
    renameSync(tmp, this.path);
  }
}

export class MemorySubmitStateStore implements SubmitStateStore {
  saved: SubmitState | null = null;

  load(): SubmitState {
    return this.saved === null ? emptyState("") : structuredClone(this.saved);
  }

  save(state: SubmitState): void {
    this.saved = structuredClone(state);
  }
}
