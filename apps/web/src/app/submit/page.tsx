import type { Metadata } from "next";
import { readBountyCode } from "../../server/chain/bounty-code.ts";
import { chainViews } from "../../server/chain/instance.ts";
import type { PocFormCode } from "./PocForm.tsx";
import { SubmitClient } from "./SubmitClient.tsx";

export const metadata: Metadata = {
  title: "Submit a PoC · BlindPoC",
};

export const dynamic = "force-dynamic";

interface SubmitPageProps {
  searchParams: Promise<{ pool?: string }>;
}

/**
 * The bounty's verified rules, so the PoC can be tried here, and the ABIs of its verified source
 * code, so the form can offer its contracts and functions.
 */
async function bountyFiles(poolId: string | null): Promise<{ rules: string | null; code: PocFormCode | null }> {
  if (poolId === null) return { rules: null, code: null };
  try {
    const views = chainViews();
    const found = await views.getPool(BigInt(poolId));
    if (found === null) return { rules: null, code: null };
    const spec = await views.getSpec(found.pool.specUri, found.pool.specHash);
    if (spec.text === null) return { rules: null, code: null };
    const code = await readBountyCode(spec.text, found.pool.specHash);
    return {
      rules: spec.text,
      code:
        code.status === "verified"
          ? {
              specJson: spec.text,
              contracts: code.contracts.map((c) => ({ name: c.name, abi: c.abi })),
              files: [...new Map(code.contracts.flatMap((c) => c.files).map((f) => [f.path, f])).values()],
            }
          : null,
    };
  } catch {
    // without them the page still offers pasting the PoC as JSON
    return { rules: null, code: null };
  }
}

export default async function SubmitPage({ searchParams }: SubmitPageProps) {
  const params = await searchParams;
  const pool = params.pool !== undefined && /^[1-9][0-9]{0,18}$/.test(params.pool) ? params.pool : null;
  const { rules, code } = await bountyFiles(pool);
  return <SubmitClient key={pool ?? "latest"} initialPoolId={pool} rules={rules} code={code} />;
}
