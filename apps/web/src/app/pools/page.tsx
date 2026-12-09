import type { Metadata } from "next";
import Link from "next/link";
import { ChainError } from "../../components/ChainError.tsx";
import { PoolList } from "../../components/PoolList.tsx";
import { chainViews } from "../../server/chain/instance.ts";

export const metadata: Metadata = { title: "Bounty pools · BlindPoC" };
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
            No bounty pool exists yet. <Link href="/pools/new">Create a pool</Link>.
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
        <h1>Bounty pools</h1>
        <Link href="/pools/new" className="buttonLink">
          Create a pool
        </Link>
      </div>
      {content}
    </div>
  );
}
