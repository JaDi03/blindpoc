"use client";

import Link from "next/link";
import { useConnection } from "wagmi";
import { isPoolOwner } from "../lib/roles.ts";
import { WalletProviders } from "./wallet/WalletProviders.tsx";

interface SubmitLinkProps {
  readonly poolId: string;
  readonly owner: string;
  readonly className: string | undefined;
}

/** "Submit a PoC", hidden from the bounty's own owner; Arc refuses that submission anyway. */
export function SubmitLink(props: SubmitLinkProps) {
  return (
    <WalletProviders>
      <Inner {...props} />
    </WalletProviders>
  );
}

function Inner({ poolId, owner, className }: SubmitLinkProps) {
  const account = useConnection().address;
  if (isPoolOwner(owner, account)) return null;
  return (
    <Link href={`/submit?pool=${poolId}`} className={className}>
      Submit a PoC
    </Link>
  );
}
