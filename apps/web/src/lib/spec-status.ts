import type { SpecView } from "../server/chain/views.ts";

/** What each state of a bounty's rules means to the person about to submit to it. */
export const SPEC_STATUS: Record<SpecView["status"], string> = {
  verified: "The rules on Walrus match the hash the bounty committed to on Arc and stay stored until its last job ends.",
  mismatch: "The file on Walrus does not match the hash on Arc. Do not submit to this bounty.",
  unavailable: "Walrus could not be reached right now. Reload to check the rules again.",
  "invalid-uri": "This bounty does not point to a Walrus file, so its rules cannot be checked.",
  "short-lived":
    "Walrus may drop or delete these rules before this bounty's last job ends, and then no PoC could be judged or paid. Do not submit to this bounty.",
};
