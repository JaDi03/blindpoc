import { dataSource } from "../../data/index.ts";
import { VerifierClient } from "./VerifierClient.tsx";

interface VerifyPageProps {
  searchParams: Promise<{ job?: string }>;
}

export default async function VerifyPage({ searchParams }: VerifyPageProps) {
  const params = await searchParams;
  const rawJob = params.job?.trim() ?? null;

  if (rawJob === null || rawJob === "") {
    return (
      <VerifierClient
        jobIdParam={null}
        initialJob={null}
        initialReport={null}
        initialError={null}
      />
    );
  }

  if (!/^\d+$/.test(rawJob)) {
    return (
      <VerifierClient
        jobIdParam={rawJob}
        initialJob={null}
        initialReport={null}
        initialError={`Invalid job ID "${rawJob}". Job IDs must be decimal integers.`}
      />
    );
  }

  const job = await dataSource.getJob(rawJob);
  if (job === null) {
    return (
      <VerifierClient
        jobIdParam={rawJob}
        initialJob={null}
        initialReport={null}
        initialError={null}
      />
    );
  }

  const report = await dataSource.verifyVerdict(job.bundle);
  return (
    <VerifierClient
      jobIdParam={rawJob}
      initialJob={job}
      initialReport={report}
      initialError={null}
    />
  );
}
