import { Mutex } from "./submit/mutex.ts";

interface SponsorLockHolder {
  blindpocSponsorWalrusLock?: Mutex;
}

/**
 * The one lock for every Walrus write the web sponsor signs: those writes pick the sponsor's WAL and
 * gas coins when they are built, so two at once could pick the same coin. Kept on `globalThis` so
 * every route of the process shares it.
 */
export function sponsorWalrusLock(): Mutex {
  const holder = globalThis as SponsorLockHolder;
  holder.blindpocSponsorWalrusLock ??= new Mutex();
  return holder.blindpocSponsorWalrusLock;
}
