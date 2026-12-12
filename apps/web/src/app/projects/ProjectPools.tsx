"use client";

import Link from "next/link";
import { useConnection } from "wagmi";
import { PoolList } from "../../components/PoolList.tsx";
import { ConnectWallet } from "../../components/wallet/ConnectWallet.tsx";
import { WalletProviders } from "../../components/wallet/WalletProviders.tsx";
import { poolsOwnedBy } from "../../lib/roles.ts";
import type { PoolSummary } from "../../server/chain/views.ts";

interface ProjectPoolsProps {
  readonly pools: readonly PoolSummary[];
  readonly decimals: number;
}

export function ProjectPools(props: ProjectPoolsProps) {
  return (
    <WalletProviders>
      <Owned {...props} />
    </WalletProviders>
  );
}

function Owned({ pools, decimals }: ProjectPoolsProps) {
  const account = useConnection().address;
  if (account === undefined) {
    return <ConnectWallet purpose="see the bounties you created" />;
  }
  return (
    <PoolList
      pools={poolsOwnedBy(pools, account)}
      decimals={decimals}
      showSubmit={false}
      empty={
        <>
          This wallet has not created a bounty yet. <Link href="/pools/new">Create one</Link>.
        </>
      }
    />
  );
}
