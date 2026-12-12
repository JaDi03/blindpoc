import type { Metadata } from "next";
import Link from "next/link";
import { ChainError } from "../../components/ChainError.tsx";
import { PoolList } from "../../components/PoolList.tsx";
import { chainViews } from "../../server/chain/instance.ts";

export const metadata: Metadata = { title: "Bounties · BlindPoC" };
export const dynamic = "force-dynamic";

export default async function PoolsPage() {
  let content;
  try {
    const views = chainViews();
    const [pools, decimals] = await Promise.all([views.listPools(), views.usdcDecimals()]);
    content = (
      <PoolList
        pools={pools}
        decimals={decimals}
        empty={
          <>
            No bounty exists yet. <Link href="/pools/new">Create a bounty</Link>.
          </>
        }
      />
    );
  } catch (err) {
    content = <ChainError error={err} />;
  }
  return (
    <div className="pageStack">
      <div className="pageHead">
        <h1>Bounties</h1>
        <Link href="/pools/new" className="buttonLink">
          Create a bounty
        </Link>
      </div>
      {content}
    </div>
  );
}
