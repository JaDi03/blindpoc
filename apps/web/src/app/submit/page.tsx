import type { Metadata } from "next";
import { SubmitClient } from "./SubmitClient.tsx";

export const metadata: Metadata = {
  title: "Submit an exploit · BlindPoC",
};

interface SubmitPageProps {
  searchParams: Promise<{ pool?: string }>;
}

export default async function SubmitPage({ searchParams }: SubmitPageProps) {
  const params = await searchParams;
  const pool = params.pool !== undefined && /^[1-9][0-9]{0,18}$/.test(params.pool) ? params.pool : null;
  return <SubmitClient initialPoolId={pool} />;
}
