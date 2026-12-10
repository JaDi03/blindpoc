import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { ArcIndexStore } from "./arc-index.ts";

/** Keeps the Arc index in one JSON file, written to a temporary file first and then renamed over it. */
export class FileArcIndexStore implements ArcIndexStore {
  private readonly path: string;

  constructor(path: string) {
    this.path = path;
  }

  load(): string | null {
    return existsSync(this.path) ? readFileSync(this.path, "utf8") : null;
  }

  save(text: string): void {
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, text, { mode: 0o600 });
    renameSync(tmp, this.path);
  }
}
