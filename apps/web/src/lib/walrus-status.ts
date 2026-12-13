/**
 * Asks the server whether Walrus is storing new files. Returns the reason to show when it is not,
 * or null when it is, or when it cannot be told: then the flow goes on as usual.
 */
export async function walrusNotStoringReason(doFetch: typeof fetch = fetch): Promise<string | null> {
  try {
    const res = await doFetch("/api/walrus/status", { cache: "no-store" });
    if (!res.ok) return null;
    const body = (await res.json()) as { storing?: unknown; message?: unknown };
    if (body.storing !== false) return null;
    return typeof body.message === "string" && body.message !== "" ? body.message : "Walrus is not storing new files right now";
  } catch {
    return null;
  }
}
