import type { SubmitErrorResponse } from "../../lib/submit-protocol.ts";
import { SubmitError } from "./errors.ts";

/** Largest JSON body accepted: a 256 KiB ciphertext in base64 plus the other fields. */
export const MAX_BODY_CHARS = 360_000;
const MAX_CLIENT_KEY_CHARS = 64;

/** The key every request gets when no proxy header is configured; only daily totals apply to it. */
export const SHARED_CLIENT = "shared";

/**
 * The client address for the per-client daily limit. It is read only from the header our own proxy
 * sets (`SUBMIT_CLIENT_IP_HEADER`); without that header configured every request shares one bucket.
 */
export function clientKey(headers: Headers, headerName: string | undefined): string {
  if (headerName === undefined || headerName.trim() === "") return SHARED_CLIENT;
  const value = headers.get(headerName.trim())?.trim();
  if (value === undefined || value === "" || value.length > MAX_CLIENT_KEY_CHARS) return "unknown";
  return value;
}

export async function readJsonBody(request: Request, maxChars: number = MAX_BODY_CHARS): Promise<Record<string, unknown>> {
  if (!(request.headers.get("content-type") ?? "").toLowerCase().startsWith("application/json")) {
    throw new SubmitError(415, "bad_request", "send JSON");
  }
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > maxChars) throw new SubmitError(413, "too_large", "request body is too large");
  const text = await request.text();
  if (text.length > maxChars) throw new SubmitError(413, "too_large", "request body is too large");
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new SubmitError(400, "bad_request", "body is not valid JSON");
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new SubmitError(400, "bad_request", "body must be a JSON object");
  }
  return body as Record<string, unknown>;
}

export function errorResponse(err: unknown): Response {
  const known = err instanceof SubmitError ? err : new SubmitError(500, "internal", "unexpected server error");
  if (!(err instanceof SubmitError)) console.error("submit api error", err instanceof Error ? err.name : "unknown");
  const body: SubmitErrorResponse = { error: known.code, message: known.message };
  return Response.json(body, { status: known.status, headers: { "Cache-Control": "no-store" } });
}

export function jsonResponse(body: unknown): Response {
  return Response.json(body, { headers: { "Cache-Control": "no-store" } });
}
