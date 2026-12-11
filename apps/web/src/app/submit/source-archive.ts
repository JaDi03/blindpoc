import { strToU8, zipSync } from "fflate";

export interface ProjectSourceFile {
  readonly path: string;
  readonly content: string;
}

function readme(poolId: string): string {
  return `# Source code of BlindPoC bounty #${poolId}

Every file here matches the bytecode in the bounty rules on Arc: the compiler wrote the hash of
each one into it.

This code was written by the bounty owner. If you compile or run it, do it in an isolated
environment without network access or secrets. Write and test your PoC on the submit page.
`;
}

/**
 * Only the bounty's verified source files and a README: never the rules or a PoC, so nothing the
 * researcher writes travels next to code the owner wrote.
 */
export function sourceArchive(poolId: string, files: readonly ProjectSourceFile[]): Uint8Array {
  const folder = `blindpoc-bounty-${poolId}-source`;
  const entries: Record<string, Uint8Array> = { [`${folder}/README.md`]: strToU8(readme(poolId)) };
  for (const file of files) {
    // paths come from the compiler metadata; keep them inside the folder
    const clean = file.path.split("/").filter((part) => part !== "" && part !== "." && part !== "..").join("/");
    if (clean !== "") entries[`${folder}/src/${clean}`] = strToU8(file.content);
  }
  return zipSync(entries);
}
