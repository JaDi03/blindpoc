import type { Metadata } from "next";
import { ChainError } from "../../../components/ChainError.tsx";
import { chainViews, publicArcAddresses } from "../../../server/chain/instance.ts";
import { NewPool } from "./NewPool.tsx";

export const metadata: Metadata = { title: "Create a pool · BlindPoC" };
export const dynamic = "force-dynamic";

export default async function NewPoolPage() {
  let decimals: number;
  try {
    decimals = await chainViews().usdcDecimals();
  } catch (err) {
    return (
      <div className="pageStack">
        <h1>Create a pool</h1>
        <ChainError error={err} />
      </div>
    );
  }
  return (
    <div className="pageStack">
      <h1>Create a pool</h1>
      <p className="proseMeasure">
        Describe how your contracts are deployed and set up, the way your test fixture does. Whitehats send an
        exploit against that setup; the evaluator runs it and pays the payout only when the contracts lose funds and
        the attacker gains them. You never see an exploit before it is judged.
      </p>
      <NewPool arc={publicArcAddresses()} decimals={decimals} />
    </div>
  );
}
