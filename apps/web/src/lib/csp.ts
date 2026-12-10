import { connectSources } from "../config/public-network.mjs";

/** A fresh, unguessable nonce for one response. */
export function newNonce(): string {
  return Buffer.from(crypto.randomUUID()).toString("base64");
}

/** Copies the request headers and adds this request's nonce and CSP for the renderer to read. */
export function nonceRequest(incoming: Headers, isDev: boolean): { headers: Headers; csp: string } {
  const nonce = newNonce();
  const csp = contentSecurityPolicy(nonce, isDev);
  const headers = new Headers(incoming);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", csp);
  return { headers, csp };
}

/**
 * The page CSP: only scripts from this origin or carrying this response's nonce run.
 * `'unsafe-eval'` is added in development only, where React needs it for its error overlay.
 */
export function contentSecurityPolicy(nonce: string, isDev: boolean): string {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'${isDev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    `connect-src 'self' ${connectSources().join(" ")}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}
