import "server-only";
import { parseSpecJson, type RunSpec } from "@blindpoc/core";
import type { Hex } from "viem";
import type { ContractSource } from "../../lib/source-bundle.ts";
import { sourceBundles } from "./instance.ts";

export type BountyCode =
  | { readonly status: "verified"; readonly spec: RunSpec; readonly contracts: readonly ContractSource[] }
  | { readonly status: "missing" | "unavailable"; readonly spec: RunSpec }
  | { readonly status: "no-rules" }
  | { readonly status: "old-rules" };

/** A bounty's source code, found on Walrus and checked against the bytecode of its verified rules. */
export async function readBountyCode(specText: string | null, specHash: Hex): Promise<BountyCode> {
  if (specText === null) return { status: "no-rules" };
  let spec: RunSpec;
  try {
    spec = parseSpecJson(specText);
  } catch {
    // the rules matched their hash on Arc but are not in the current format
    return { status: "old-rules" };
  }
  const finder = sourceBundles();
  if (finder === null) return { status: "unavailable", spec };
  try {
    const contracts = await finder.forSpec(spec, specHash);
    return contracts === null ? { status: "missing", spec } : { status: "verified", spec, contracts };
  } catch {
    return { status: "unavailable", spec };
  }
}
