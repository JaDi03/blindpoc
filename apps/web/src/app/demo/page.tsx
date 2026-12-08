import { DemoConsole } from "./DemoConsole.tsx";
import type { ScenarioId } from "../../data/types.ts";

interface DemoPageProps {
  searchParams: Promise<{ scenario?: string }>;
}

export default async function DemoPage({ searchParams }: DemoPageProps) {
  const params = await searchParams;
  const initialScenario: ScenarioId =
    params.scenario === "reject" ? "reject" : "exploit";

  return <DemoConsole initialScenario={initialScenario} />;
}
