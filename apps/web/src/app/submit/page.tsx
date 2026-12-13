import type { Metadata } from "next";
import { readBountyCode } from "../../server/chain/bounty-code.ts";
import { SPEC_STATUS } from "../../lib/spec-status.ts";
import { chainViews } from "../../server/chain/instance.ts";
import type { PocFormCode } from "./PocForm.tsx";
import { SubmitClient } from "./SubmitClient.tsx";
import { WalrusNotice } from "../../components/WalrusNotice.tsx";

export const metadata: Metadata = {
  title: "Submit a PoC · BlindPoC",
};

export const dynamic = "force-dynamic";

interface SubmitPageProps {
  searchParams: Promise<{ pool?: string }>;
}

interface BountyFiles {
  readonly rules: string | null;
  readonly code: PocFormCode | null;
  /** Why this bounty must not get a PoC now; null when its rules are verified and last long enough. */
  readonly rulesProblem: string | null;
}

const NO_POOL: BountyFiles = { rules: null, code: null, rulesProblem: "Choose a bounty that is open." };

/**
 * The bounty's verified rules, so the PoC can be tried here, and the ABIs of its verified source
 * code, so the form can offer its contracts and functions.
 */
async function bountyFiles(poolId: string | null): Promise<BountyFiles> {
  if (poolId === null) return NO_POOL;
  try {
    const views = chainViews();
    const found = await views.getPool(BigInt(poolId));
    if (found === null) return NO_POOL;
    const spec = await views.getSpec(found.pool);
    const rulesProblem = spec.status === "verified" ? null : SPEC_STATUS[spec.status];
    if (spec.text === null) return { rules: null, code: null, rulesProblem };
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
      rulesProblem,
    };
  } catch {
    return { rules: null, code: null, rulesProblem: "We could not check this bounty's rules. Reload to try again." };
  }
}

export default async function SubmitPage({ searchParams }: SubmitPageProps) {
  const params = await searchParams;
  const pool = params.pool !== undefined && /^[1-9][0-9]{0,18}$/.test(params.pool) ? params.pool : null;
  const { rules, code, rulesProblem } = await bountyFiles(pool);
  return (
    <div className="pageStack">
      <WalrusNotice />
      <SubmitClient key={pool ?? "latest"} initialPoolId={pool} rules={rules} code={code} rulesProblem={rulesProblem} />
    </div>
  );
}
