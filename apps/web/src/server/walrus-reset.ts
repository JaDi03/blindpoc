/** The part of `WalrusClient` that drops its cached chain data (system, staking, committee). */
export interface ResettableWalrus {
  reset(): void;
}

/**
 * Runs a Walrus write; if it fails, the client forgets its cached chain data before the error goes
 * out, so the next attempt reads fresh state instead of repeating a stale or cached failure
 * (the reset-and-retry pattern of the `@mysten/walrus` docs).
 */
export async function resetWalrusOnFailure<T>(walrus: ResettableWalrus, write: () => Promise<T>): Promise<T> {
  try {
    return await write();
  } catch (err) {
    walrus.reset();
    throw err;
  }
}
