import { normalizeSuiAddress } from "@mysten/sui/utils";

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Move `Option<T>` in JSON is either the value, null, or `{ vec: [value] }`. */
export function unwrapMoveOption(raw: unknown): unknown {
  if (raw === null || raw === undefined) return null;
  if (isRecord(raw) && Array.isArray(raw.vec)) return raw.vec.length === 1 ? raw.vec[0] : null;
  return raw;
}

export function normalizeMoveType(rawType: string): string {
  return rawType.replace(/0x[0-9a-fA-F]+/g, (addr) => normalizeSuiAddress(addr));
}

/** A Move `vector<u8>` from JSON (base64 string or number list), or null when malformed. */
export function moveBytes(raw: unknown): Uint8Array | null {
  const inner = unwrapMoveOption(raw);
  if (typeof inner === "string") {
    try {
      return Uint8Array.from(atob(inner), (c) => c.charCodeAt(0));
    } catch {
      return null;
    }
  }
  if (Array.isArray(inner)) {
    const out = new Uint8Array(inner.length);
    for (const [i, item] of (inner as unknown[]).entries()) {
      const n = typeof item === "string" ? Number(item) : item;
      if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > 255) return null;
      out[i] = n;
    }
    return out;
  }
  return null;
}

/** Walrus blob ids are the 32 raw bytes in unpadded base64url. */
export function walrusBlobIdFromBytes(bytes: Uint8Array): string | null {
  if (bytes.length !== 32) return null;
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}
