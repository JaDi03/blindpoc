"use client";

import { BOUNTY_POOL_ABI, MAX_ACCOUNTS, MAX_CONTRACTS, MAX_SETUP_STEPS } from "@blindpoc/core/browser";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useRef, useState } from "react";
import { erc20Abi, parseEther, toFunctionSignature, type AbiParameter, type Hex } from "viem";
import { useConnection, useSignMessage } from "wagmi";
import { getBlock, getConnection, readContract, writeContract } from "wagmi/actions";
import { ConnectWallet } from "../../../components/wallet/ConnectWallet.tsx";
import { WalletProviders } from "../../../components/wallet/WalletProviders.tsx";
import { ActionError, describeTxError, sendArcTx, sendArcTxReceipt } from "../../../lib/arc-tx.ts";
import { formatUsdc } from "../../../lib/format.ts";
import { OwnerKeyError, ownerKeyForNewPool } from "../../../lib/owner-sui-key.ts";
import { approvalNeeded } from "../../../lib/pool-actions.ts";
import {
  MAX_SOURCE_FILE_BYTES,
  SourceBundleError,
  buildSourceBundle,
  indexSourceFile,
  missingSources,
  type BundleContract,
} from "../../../lib/source-bundle.ts";
import type { SubmitErrorResponse } from "../../../lib/submit-protocol.ts";
import { ARC_CHAIN, wagmiConfig } from "../../../lib/wagmi-config.ts";
import { walrusNotStoringReason } from "../../../lib/walrus-status.ts";
import type { PublicArcAddresses } from "../../../server/chain/instance.ts";
import { MAX_JOB_HOURS, MAX_POOL_DAYS, checkTerms, createdPoolId, type TermsField, type TermsInput } from "./pool-terms.ts";
import {
  SpecDraftError,
  buildSpecFromDraft,
  hasTokenBalances,
  nameFromFile,
  readArtifact,
  type Artifact,
  type SpecDraft,
} from "./spec-builder.ts";
import styles from "./NewPool.module.css";

interface NewPoolProps {
  readonly arc: PublicArcAddresses;
  readonly decimals: number;
}

export function NewPool(props: NewPoolProps) {
  return (
    <WalletProviders>
      <Form {...props} />
    </WalletProviders>
  );
}

interface ContractRow {
  readonly id: number;
  readonly name: string;
  readonly artifact: Artifact;
  readonly args: readonly string[];
  readonly inScope: boolean;
  readonly isAsset: boolean;
}

interface AccountRow {
  readonly id: number;
  readonly name: string;
  /** Native balance in whole units with 18 decimals, as typed. */
  readonly balance: string;
}

interface StepRow {
  readonly id: number;
  readonly callerId: number;
  readonly contractId: number;
  readonly signature: string;
  readonly args: readonly string[];
  readonly value: string;
}

interface Published {
  readonly specUri: string;
  readonly specHash: Hex;
}

// only used to check the draft while typing; the real address comes from the owner's signature
const PREVIEW_SUI_ADDRESS: Hex = `0x${"00".repeat(31)}01`;
const NATIVE_UNITS = /^\d+(\.\d{1,18})?$/;

function toWei(text: string, label: string): string {
  const value = text.trim() === "" ? "0" : text.trim();
  if (!NATIVE_UNITS.test(value)) throw new SpecDraftError(`${label} must be a plain number with at most 18 decimals.`);
  return parseEther(value).toString();
}

function inputLabel(input: AbiParameter, index: number): string {
  const name = input.name !== undefined && input.name !== "" ? input.name : `value ${String(index + 1)}`;
  return `${name} (${input.type})`;
}

function inputHint(input: AbiParameter): string {
  if (input.type === "address") return "0x… or @name";
  if (input.type.endsWith("]") || input.type === "tuple") return 'JSON list, like ["1","2"]';
  if (input.type === "bool") return "true or false";
  return "";
}

/** The server no longer holds the rules as published today, so they are published again on retry. */
class RulesExpiredError extends ActionError {}

/** Reads the chosen `.sol` files and keys them by the hashes the compiler metadata lists. */
async function readSourceFiles(files: FileList): Promise<Map<Hex, string>> {
  const out = new Map<Hex, string>();
  for (const file of Array.from(files)) {
    if (!file.name.toLowerCase().endsWith(".sol") || file.size > MAX_SOURCE_FILE_BYTES) continue;
    for (const entry of indexSourceFile(new Uint8Array(await file.arrayBuffer()))) out.set(entry.hash, entry.content);
  }
  return out;
}

async function publishSources(specJson: string, sourcesJson: string): Promise<void> {
  let res: Response;
  try {
    res = await fetch("/api/pools/sources", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ specJson, sourcesJson }),
    });
  } catch {
    throw new ActionError("The site could not be reached. Nothing was signed on Arc. Try again.");
  }
  if (res.ok) return;
  const body = (await res.json().catch(() => null)) as Partial<SubmitErrorResponse> | null;
  const reason = body?.message ?? "the server did not answer";
  if (res.status === 409) throw new RulesExpiredError(`The source code was not published: ${reason}. Press the button again.`);
  throw new ActionError(`The source code was not published: ${reason}. Nothing was signed on Arc.`);
}

async function publishSpec(specJson: string): Promise<Published> {
  let res: Response;
  try {
    res = await fetch("/api/pools/spec", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ specJson }),
    });
  } catch {
    throw new ActionError("The site could not be reached. Nothing was signed on Arc. Try again.");
  }
  const body = (await res.json().catch(() => null)) as (Published & Partial<SubmitErrorResponse>) | null;
  if (!res.ok || body === null) {
    const reason = body?.message ?? "the server did not answer";
    if (res.status === 422) throw new ActionError(`The rules did not pass the dry run: ${reason}. Fix it and try again.`);
    if (res.status === 400) throw new ActionError(`The rules are not valid: ${reason}.`);
    throw new ActionError(`The rules were not published: ${reason}. Nothing was signed on Arc.`);
  }
  return { specUri: body.specUri, specHash: body.specHash };
}

/** Whether a contract's source files are all chosen, or why its code cannot be checked. */
function SourceStatus({ check }: { readonly check: { readonly missing: readonly string[] } | { readonly error: string } | undefined }) {
  if (check === undefined) return null;
  if ("error" in check) return <p className={styles.errorText}>{check.error}</p>;
  if (check.missing.length === 0) return <p className={styles.muted}>Source code: every file found and checked.</p>;
  return (
    <div className={styles.errorText}>
      <p>Source code: these files are missing.</p>
      <ul className={styles.missing}>
        {check.missing.map((path) => (
          <li key={path} className="mono">
            {path}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Form({ arc, decimals }: NewPoolProps) {
  const router = useRouter();
  const connection = useConnection();
  const account = connection.address;
  const signMessage = useSignMessage();

  const nextId = useRef(1);
  const newId = () => nextId.current++;
  const [contracts, setContracts] = useState<ContractRow[]>([]);
  const [fileError, setFileError] = useState<string | null>(null);
  // the owner's .sol files, keyed by the keccak256 the compiler metadata lists for each
  const [sourceFiles, setSourceFiles] = useState<ReadonlyMap<Hex, string>>(new Map());
  const [readingSources, setReadingSources] = useState(false);
  const [accounts, setAccounts] = useState<AccountRow[]>([{ id: 0, name: "attacker", balance: "10" }]);
  const [attackerId, setAttackerId] = useState(0);
  const [steps, setSteps] = useState<StepRow[]>([]);
  const [native, setNative] = useState(true);
  const [termsInput, setTermsInput] = useState<TermsInput>({
    payout: "",
    winners: "1",
    days: "14",
    jobHours: "24",
    evaluationFee: "0",
    bond: "0",
  });
  const [balance, setBalance] = useState<bigint | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // the Sui address of each Arc account that signed the owner key message, and the rules already published
  const suiAddresses = useRef(new Map<string, Hex>());
  const published = useRef(new Map<string, Published>());
  const sourcesStored = useRef(new Set<string>());

  useEffect(() => {
    let cancelled = false;
    setBalance(null);
    if (account === undefined) return;
    readContract(wagmiConfig, { address: arc.usdcAddress, abi: erc20Abi, functionName: "balanceOf", args: [account] }).then(
      (value) => {
        if (!cancelled) setBalance(value);
      },
      () => {
        // the check falls back to the live read right before signing
      },
    );
    return () => {
      cancelled = true;
    };
  }, [account, arc.usdcAddress]);

  const draftResult = useMemo((): { draft: SpecDraft; error: null } | { draft: null; error: string } => {
    try {
      const names = new Map(accounts.map((a) => [a.id, a.name]));
      const contractNames = new Map(contracts.map((c) => [c.id, c.name]));
      const draft: SpecDraft = {
        contracts: contracts.map((c) => ({ name: c.name, artifact: c.artifact, args: c.args })),
        accounts: accounts.map((a) => ({ name: a.name, balance: toWei(a.balance, `${a.name} balance`) })),
        attacker: names.get(attackerId) ?? "",
        setup: steps.map((s, i) => ({
          caller: names.get(s.callerId) ?? "",
          contract: contractNames.get(s.contractId) ?? "",
          signature: s.signature,
          args: s.args,
          value: toWei(s.value, `Setup step ${String(i + 1)} value`),
        })),
        scope: contracts.filter((c) => c.inScope).map((c) => c.name),
        assets: { native, erc20: contracts.filter((c) => c.isAsset).map((c) => c.name) },
      };
      buildSpecFromDraft(draft, PREVIEW_SUI_ADDRESS);
      return { draft, error: null };
    } catch (err) {
      return { draft: null, error: err instanceof Error ? err.message : "The rules are not complete." };
    }
  }, [contracts, accounts, attackerId, steps, native]);

  const sourceCheck = useMemo(() => {
    const perContract = new Map<number, { readonly missing: readonly string[] } | { readonly error: string }>();
    for (const c of contracts) {
      if (c.artifact.metadata === null) {
        perContract.set(c.id, { error: "This file has no compiler metadata, so its source code cannot be checked. Choose the JSON forge build wrote." });
        continue;
      }
      try {
        const [result] = missingSources([{ name: c.name, creationCode: c.artifact.creationCode, metadata: c.artifact.metadata }], sourceFiles);
        perContract.set(c.id, { missing: result?.paths ?? [] });
      } catch (err) {
        perContract.set(c.id, { error: err instanceof Error ? err.message : "The source code of this contract cannot be checked." });
      }
    }
    const ok = contracts.length > 0 && [...perContract.values()].every((v) => "missing" in v && v.missing.length === 0);
    return { perContract, ok };
  }, [contracts, sourceFiles]);

  async function addSourceFiles(files: FileList | null) {
    if (files === null) return;
    setReadingSources(true);
    try {
      const read = await readSourceFiles(files);
      setSourceFiles((prev) => new Map([...prev, ...read]));
    } finally {
      setReadingSources(false);
    }
  }

  const terms = checkTerms(termsInput, decimals, balance);
  const locked = busy !== null;

  async function addFiles(files: FileList | null) {
    if (files === null) return;
    setFileError(null);
    const added: ContractRow[] = [];
    const taken = [...contracts.map((c) => c.name), ...accounts.map((a) => a.name)];
    for (const file of Array.from(files)) {
      if (contracts.length + added.length >= MAX_CONTRACTS) {
        setFileError(`A bounty can deploy at most ${String(MAX_CONTRACTS)} contracts.`);
        break;
      }
      try {
        const artifact = readArtifact(await file.text());
        const name = nameFromFile(file.name, taken);
        taken.push(name);
        added.push({
          id: newId(),
          name,
          artifact,
          args: artifact.constructorInputs.map(() => ""),
          inScope: true,
          isAsset: hasTokenBalances(artifact),
        });
      } catch (err) {
        setFileError(`${file.name}: ${err instanceof Error ? err.message : "could not be read."}`);
      }
    }
    setContracts((rows) => [...rows, ...added]);
  }

  const updateContract = (id: number, change: Partial<ContractRow>) => {
    setContracts((rows) => rows.map((row) => (row.id === id ? { ...row, ...change } : row)));
  };
  const updateAccount = (id: number, change: Partial<AccountRow>) => {
    setAccounts((rows) => rows.map((row) => (row.id === id ? { ...row, ...change } : row)));
  };
  const updateStep = (id: number, change: Partial<StepRow>) => {
    setSteps((rows) => rows.map((row) => (row.id === id ? { ...row, ...change } : row)));
  };

  function addStep() {
    const first = contracts[0];
    const fn = first?.artifact.functions[0];
    const caller = accounts[0];
    if (first === undefined || caller === undefined) return;
    setSteps((rows) => [
      ...rows,
      {
        id: newId(),
        callerId: caller.id,
        contractId: first.id,
        signature: fn === undefined ? "" : toFunctionSignature(fn),
        args: fn?.inputs.map(() => "") ?? [],
        value: "0",
      },
    ]);
  }

  async function create(draft: SpecDraft) {
    const signer = account;
    if (signer === undefined || !terms.ok) return;
    const t = terms.terms;
    setError(null);
    try {
      const notStoring = await walrusNotStoringReason();
      if (notStoring !== null) throw new ActionError(`${notStoring}. Try again later.`);
      let sui = suiAddresses.current.get(signer.toLowerCase());
      if (sui === undefined) {
        setBusy("key");
        const key = await ownerKeyForNewPool((message) => signMessage.mutateAsync({ message }));
        sui = key.toSuiAddress() as Hex;
        suiAddresses.current.set(signer.toLowerCase(), sui);
      }
      const built = buildSpecFromDraft(draft, sui);

      let rules = published.current.get(built.specHash);
      if (rules === undefined) {
        setBusy("publish");
        rules = await publishSpec(built.specJson);
        if (rules.specHash.toLowerCase() !== built.specHash.toLowerCase()) {
          throw new ActionError("The server stored different rules than this page built. Nothing was signed on Arc.");
        }
        published.current.set(built.specHash, rules);
      }

      if (!sourcesStored.current.has(built.specHash)) {
        setBusy("sources");
        const bundleContracts: BundleContract[] = draft.contracts.map((c) => ({
          name: c.name,
          creationCode: c.artifact.creationCode,
          metadata: c.artifact.metadata ?? "",
        }));
        try {
          await publishSources(built.specJson, buildSourceBundle(built.specHash, bundleContracts, sourceFiles));
        } catch (err) {
          if (err instanceof RulesExpiredError) published.current.delete(built.specHash);
          throw err;
        }
        sourcesStored.current.add(built.specHash);
      }

      if (getConnection(wagmiConfig).address?.toLowerCase() !== signer.toLowerCase()) {
        throw new ActionError("Your wallet switched accounts. Switch back to the account that signed, or start again.");
      }
      setBusy("approve");
      const [held, allowance] = await Promise.all([
        readContract(wagmiConfig, { address: arc.usdcAddress, abi: erc20Abi, functionName: "balanceOf", args: [signer] }),
        readContract(wagmiConfig, { address: arc.usdcAddress, abi: erc20Abi, functionName: "allowance", args: [signer, arc.bountyPoolAddress] }),
      ]);
      setBalance(held);
      if (held < t.total) throw new ActionError(`Your wallet holds ${formatUsdc(held, decimals)}, less than ${formatUsdc(t.total, decimals)}.`);
      const approve = approvalNeeded(allowance, t.total);
      if (approve !== null) {
        await sendArcTx(
          () => writeContract(wagmiConfig, { address: arc.usdcAddress, abi: erc20Abi, functionName: "approve", args: [arc.bountyPoolAddress, approve] }),
          "The approval failed on Arc. No bounty was created.",
        );
      }

      setBusy("create");
      // the end time counts from Arc's latest block, not from this computer's clock
      const block = await getBlock(wagmiConfig, { chainId: ARC_CHAIN.id });
      const receipt = await sendArcTxReceipt(
        () =>
          writeContract(wagmiConfig, {
            address: arc.bountyPoolAddress,
            abi: BOUNTY_POOL_ABI,
            functionName: "createPool",
            args: [rules.specHash, rules.specUri, t.payout, t.maxWinners, block.timestamp + t.openFor, t.jobDuration, t.bond, t.evaluationFee, t.feeBudget],
          }),
        "Arc refused to create the bounty. No USDC left your wallet.",
      );
      const poolId = createdPoolId(receipt.logs, arc.bountyPoolAddress, BOUNTY_POOL_ABI);
      if (poolId === null) {
        throw new ActionError(`The transaction ${receipt.transactionHash} went through but created no bounty. Check it on the explorer.`);
      }
      setBusy("done");
      router.push(`/pools/${poolId.toString()}`);
    } catch (err) {
      setBusy(null);
      setError(
        err instanceof OwnerKeyError || err instanceof SpecDraftError || err instanceof SourceBundleError ? err.message : describeTxError(err),
      );
    }
  }

  const fieldError = (field: TermsField) => (!terms.ok && terms.field === field && termsInput.payout !== "" ? terms.reason : null);
  const termsField = (field: keyof TermsInput, label: string, help: string, inputMode: "decimal" | "numeric") => {
    const problem = fieldError(field);
    return (
      <div className={styles.field}>
        <label htmlFor={`terms-${field}`}>{label}</label>
        <input
          id={`terms-${field}`}
          className={styles.short}
          inputMode={inputMode}
          autoComplete="off"
          value={termsInput[field]}
          disabled={locked}
          aria-invalid={problem !== null}
          aria-describedby={`terms-${field}-help`}
          onChange={(event) => {
            setTermsInput((prev) => ({ ...prev, [field]: event.target.value }));
          }}
        />
        <p id={`terms-${field}-help`} className={problem !== null ? styles.errorText : styles.muted}>
          {problem ?? help}
        </p>
      </div>
    );
  };

  const busyText: Record<string, string> = {
    key: "Sign the BlindPoC owner key message twice in your wallet. It moves no funds.",
    publish: "Checking the rules with a dry run and storing them on Walrus…",
    sources: "Checking your source code against the bytecode and storing it on Walrus…",
    approve: "Approve exactly the bounty total in your wallet.",
    create: "Confirm the bounty in your wallet…",
    done: "Bounty created. Opening it…",
  };

  return (
    <div className={styles.stack}>
      <section aria-labelledby="s-contracts" className={styles.section}>
        <h2 id="s-contracts">1. Contracts</h2>
        <p className="proseMeasure">
          Choose the JSON files your compiler wrote, such as <code>out/Vault.sol/Vault.json</code> from{" "}
          <code>forge build</code>. They are read in this browser. Contracts deploy in this order; refer to one in
          another field as <code>@name</code>.
        </p>
        <div className={styles.field}>
          <label htmlFor="artifacts">Add compiled contracts</label>
          <input
            id="artifacts"
            type="file"
            accept=".json,application/json"
            multiple
            disabled={locked || contracts.length >= MAX_CONTRACTS}
            onChange={(event) => {
              void addFiles(event.target.files);
              event.target.value = "";
            }}
          />
          {fileError !== null ? (
            <p role="alert" className={styles.errorText}>
              {fileError}
            </p>
          ) : null}
        </div>
        <div className={styles.field}>
          <span className={styles.label}>Add the source code</span>
          <p className={styles.muted}>
            Researchers read it on the bounty page. Choose your project folder, or the <code>.sol</code> files. Only the
            files your contracts were compiled from are kept, checked against the bytecode.
          </p>
          <div className={styles.inline}>
            <label className={styles.secondary}>
              Choose project folder
              <input
                type="file"
                className={styles.hiddenInput}
                {...{ webkitdirectory: "" }}
                disabled={locked || readingSources}
                onChange={(event) => {
                  void addSourceFiles(event.target.files);
                  event.target.value = "";
                }}
              />
            </label>
            <label className={styles.secondary}>
              Choose .sol files
              <input
                type="file"
                className={styles.hiddenInput}
                accept=".sol"
                multiple
                disabled={locked || readingSources}
                onChange={(event) => {
                  void addSourceFiles(event.target.files);
                  event.target.value = "";
                }}
              />
            </label>
          </div>
          {readingSources ? <p role="status" className={styles.muted}>Reading the source files…</p> : null}
        </div>
        {contracts.length === 0 ? <p className={styles.muted}>No contract yet. Add at least one.</p> : null}
        <ol className={styles.rows}>
          {contracts.map((c) => (
            <li key={c.id} className={styles.row}>
              <div className={styles.field}>
                <label htmlFor={`c-${String(c.id)}-name`}>Name</label>
                <input
                  id={`c-${String(c.id)}-name`}
                  className={styles.short}
                  value={c.name}
                  disabled={locked}
                  autoComplete="off"
                  onChange={(event) => {
                    updateContract(c.id, { name: event.target.value.trim().toLowerCase() });
                  }}
                />
              </div>
              {c.artifact.constructorInputs.map((input, i) => (
                <div key={i} className={styles.field}>
                  <label htmlFor={`c-${String(c.id)}-arg-${String(i)}`}>Constructor {inputLabel(input, i)}</label>
                  <input
                    id={`c-${String(c.id)}-arg-${String(i)}`}
                    value={c.args[i] ?? ""}
                    placeholder={inputHint(input)}
                    disabled={locked}
                    autoComplete="off"
                    onChange={(event) => {
                      updateContract(c.id, { args: c.args.map((a, j) => (j === i ? event.target.value : a)) });
                    }}
                  />
                </div>
              ))}
              <SourceStatus check={sourceCheck.perContract.get(c.id)} />
              <button
                type="button"
                className={styles.secondary}
                disabled={locked}
                onClick={() => {
                  setContracts((rows) => rows.filter((row) => row.id !== c.id));
                  setSteps((rows) => rows.filter((row) => row.contractId !== c.id));
                }}
              >
                Remove {c.name}
              </button>
            </li>
          ))}
        </ol>
      </section>

      <section aria-labelledby="s-accounts" className={styles.section}>
        <h2 id="s-accounts">2. Accounts</h2>
        <p className="proseMeasure">
          Simulated accounts that exist only in the test run, each with a native balance (18 decimals, like ether in
          Foundry). The whitehat acts as the attacker account.
        </p>
        <ol className={styles.rows}>
          {accounts.map((a) => (
            <li key={a.id} className={styles.row}>
              <div className={styles.inline}>
                <div className={styles.field}>
                  <label htmlFor={`a-${String(a.id)}-name`}>Name</label>
                  <input
                    id={`a-${String(a.id)}-name`}
                    className={styles.short}
                    value={a.name}
                    disabled={locked}
                    autoComplete="off"
                    onChange={(event) => {
                      updateAccount(a.id, { name: event.target.value.trim().toLowerCase() });
                    }}
                  />
                </div>
                <div className={styles.field}>
                  <label htmlFor={`a-${String(a.id)}-balance`}>Native balance</label>
                  <input
                    id={`a-${String(a.id)}-balance`}
                    className={styles.short}
                    inputMode="decimal"
                    value={a.balance}
                    disabled={locked}
                    autoComplete="off"
                    onChange={(event) => {
                      updateAccount(a.id, { balance: event.target.value });
                    }}
                  />
                </div>
              </div>
              <div className={styles.inline}>
                <label className={styles.check}>
                  <input
                    type="radio"
                    name="attacker"
                    checked={attackerId === a.id}
                    disabled={locked}
                    onChange={() => {
                      setAttackerId(a.id);
                    }}
                  />
                  The whitehat acts as {a.name === "" ? "this account" : a.name}
                </label>
                {accounts.length > 1 ? (
                  <button
                    type="button"
                    className={styles.secondary}
                    disabled={locked}
                    onClick={() => {
                      setAccounts((rows) => rows.filter((row) => row.id !== a.id));
                      setSteps((rows) => rows.filter((row) => row.callerId !== a.id));
                      if (attackerId === a.id) setAttackerId(accounts.find((row) => row.id !== a.id)?.id ?? 0);
                    }}
                  >
                    Remove {a.name}
                  </button>
                ) : null}
              </div>
            </li>
          ))}
        </ol>
        <button
          type="button"
          className={styles.secondary}
          disabled={locked || accounts.length >= MAX_ACCOUNTS}
          onClick={() => {
            const taken = [...accounts.map((a) => a.name), ...contracts.map((c) => c.name)];
            setAccounts((rows) => [...rows, { id: newId(), name: nameFromFile("user", taken), balance: "10" }]);
          }}
        >
          Add an account
        </button>
      </section>

      <section aria-labelledby="s-setup" className={styles.section}>
        <h2 id="s-setup">3. Setup</h2>
        <p className="proseMeasure">
          Calls made after deploying and before the attacker acts, such as users depositing funds. Each one must
          succeed, or the rules are not published.
        </p>
        {steps.length === 0 ? <p className={styles.muted}>No setup step. Add one if the contracts need state.</p> : null}
        <ol className={styles.rows}>
          {steps.map((s, index) => {
            const contract = contracts.find((c) => c.id === s.contractId);
            const fn = contract?.artifact.functions.find((f) => toFunctionSignature(f) === s.signature);
            const key = `s-${String(s.id)}`;
            return (
              <li key={s.id} className={styles.row}>
                <h3>Step {index + 1}</h3>
                <div className={styles.inline}>
                  <div className={styles.field}>
                    <label htmlFor={`${key}-caller`}>Caller</label>
                    <select
                      id={`${key}-caller`}
                      value={s.callerId}
                      disabled={locked}
                      onChange={(event) => {
                        updateStep(s.id, { callerId: Number(event.target.value) });
                      }}
                    >
                      {accounts.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className={styles.field}>
                    <label htmlFor={`${key}-contract`}>Contract</label>
                    <select
                      id={`${key}-contract`}
                      value={s.contractId}
                      disabled={locked}
                      onChange={(event) => {
                        const next = contracts.find((c) => c.id === Number(event.target.value));
                        const first = next?.artifact.functions[0];
                        updateStep(s.id, {
                          contractId: Number(event.target.value),
                          signature: first === undefined ? "" : toFunctionSignature(first),
                          args: first?.inputs.map(() => "") ?? [],
                          value: "0",
                        });
                      }}
                    >
                      {contracts.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                <div className={styles.field}>
                  <label htmlFor={`${key}-fn`}>Function</label>
                  <select
                    id={`${key}-fn`}
                    value={s.signature}
                    disabled={locked}
                    onChange={(event) => {
                      const next = contract?.artifact.functions.find((f) => toFunctionSignature(f) === event.target.value);
                      updateStep(s.id, { signature: event.target.value, args: next?.inputs.map(() => "") ?? [], value: "0" });
                    }}
                  >
                    {contract?.artifact.functions.length === 0 ? <option value="">This contract has no function to call</option> : null}
                    {contract?.artifact.functions.map((f) => {
                      const signature = toFunctionSignature(f);
                      return (
                        <option key={signature} value={signature}>
                          {signature}
                        </option>
                      );
                    })}
                  </select>
                </div>
                {fn?.inputs.map((input, i) => (
                  <div key={i} className={styles.field}>
                    <label htmlFor={`${key}-arg-${String(i)}`}>{inputLabel(input, i)}</label>
                    <input
                      id={`${key}-arg-${String(i)}`}
                      value={s.args[i] ?? ""}
                      placeholder={inputHint(input)}
                      disabled={locked}
                      autoComplete="off"
                      onChange={(event) => {
                        updateStep(s.id, { args: s.args.map((a, j) => (j === i ? event.target.value : a)) });
                      }}
                    />
                  </div>
                ))}
                {fn?.stateMutability === "payable" ? (
                  <div className={styles.field}>
                    <label htmlFor={`${key}-value`}>Native value sent</label>
                    <input
                      id={`${key}-value`}
                      className={styles.short}
                      inputMode="decimal"
                      value={s.value}
                      disabled={locked}
                      autoComplete="off"
                      onChange={(event) => {
                        updateStep(s.id, { value: event.target.value });
                      }}
                    />
                  </div>
                ) : null}
                <button
                  type="button"
                  className={styles.secondary}
                  disabled={locked}
                  onClick={() => {
                    setSteps((rows) => rows.filter((row) => row.id !== s.id));
                  }}
                >
                  Remove step {index + 1}
                </button>
              </li>
            );
          })}
        </ol>
        <button
          type="button"
          className={styles.secondary}
          disabled={locked || contracts.length === 0 || steps.length >= MAX_SETUP_STEPS}
          onClick={addStep}
        >
          Add a setup step
        </button>
      </section>

      <section aria-labelledby="s-exploit" className={styles.section}>
        <h2 id="s-exploit">4. What counts as a PoC</h2>
        <p className="proseMeasure">
          A PoC is paid when the contracts in scope lose an asset and the attacker gains it, without losing any
          listed asset. Native balance and the tokens found in your contracts are already marked.
        </p>
        {contracts.length === 0 ? (
          <p className={styles.muted}>Add a contract first.</p>
        ) : (
          <div className={styles.columns}>
            <fieldset className={styles.fieldset}>
              <legend>In scope</legend>
              {contracts.map((c) => (
                <label key={c.id} className={styles.check}>
                  <input
                    type="checkbox"
                    checked={c.inScope}
                    disabled={locked}
                    onChange={(event) => {
                      updateContract(c.id, { inScope: event.target.checked });
                    }}
                  />
                  {c.name}
                </label>
              ))}
            </fieldset>
            <fieldset className={styles.fieldset}>
              <legend>Assets measured</legend>
              <label className={styles.check}>
                <input
                  type="checkbox"
                  checked={native}
                  disabled={locked}
                  onChange={(event) => {
                    setNative(event.target.checked);
                  }}
                />
                Native balance
              </label>
              {contracts.map((c) => (
                <label key={c.id} className={styles.check}>
                  <input
                    type="checkbox"
                    checked={c.isAsset}
                    disabled={locked}
                    onChange={(event) => {
                      updateContract(c.id, { isAsset: event.target.checked });
                    }}
                  />
                  {c.name} token
                </label>
              ))}
            </fieldset>
          </div>
        )}
      </section>

      <section aria-labelledby="s-terms" className={styles.section}>
        <h2 id="s-terms">5. Payment</h2>
        <div className={styles.grid}>
          {termsField("payout", "Payout per winner (USDC)", "What each valid PoC is paid.", "decimal")}
          {termsField("winners", "Winners", "How many PoCs can be paid, up to 100.", "numeric")}
          {termsField("days", "Open for (days)", `Whole days, up to ${String(MAX_POOL_DAYS - 1)}.`, "numeric")}
          {termsField("jobHours", "Time to evaluate (hours)", `Each submission's deadline, up to ${String(MAX_JOB_HOURS)}.`, "numeric")}
          {termsField("evaluationFee", "Evaluation fee (USDC)", "Paid by you to the evaluators per submission. 0 for none.", "decimal")}
          {termsField("bond", "Bond to submit (USDC)", "Paid by whitehats. Lost if the PoC fails or never arrives.", "decimal")}
        </div>
      </section>

      <section aria-labelledby="s-create" className={styles.section}>
        <h2 id="s-create">6. Create the bounty</h2>
        {terms.ok ? (
          <div className={styles.summary}>
            <p>
              Your wallet sends <strong className="tabular">{formatUsdc(terms.terms.total, decimals)}</strong> to the
              pool: {formatUsdc(terms.terms.payout * terms.terms.maxWinners, decimals)} for payouts
              {terms.terms.feeBudget > 0n ? ` and ${formatUsdc(terms.terms.feeBudget, decimals)} for evaluation fees` : ""}.
              Whatever is left after the bounty ends comes back to you.
            </p>
            <p className={styles.muted}>
              You sign the owner key message twice (it moves no funds), then approve exactly this amount and create the
              bounty. The rules are published on Walrus first, at no cost to you.
            </p>
          </div>
        ) : (
          <p className={styles.muted}>{termsInput.payout === "" ? "Enter the payment terms above." : terms.reason}</p>
        )}
        {draftResult.error !== null && contracts.length > 0 ? (
          <p className={styles.errorText}>{draftResult.error}</p>
        ) : null}
        {contracts.length > 0 && !sourceCheck.ok ? (
          <p className={styles.errorText}>Add the source code of every contract in step 1.</p>
        ) : null}
        {balance !== null ? <p className={styles.muted}>Your wallet holds {formatUsdc(balance, decimals)}.</p> : null}
        {error !== null ? (
          <p role="alert" className={styles.error}>
            {error}
          </p>
        ) : null}
        {busy !== null ? (
          <p role="status" className={styles.muted}>
            {busyText[busy]}
          </p>
        ) : null}
        {account === undefined ? (
          <ConnectWallet purpose="create a bounty" />
        ) : (
          <button
            type="button"
            className={styles.primary}
            disabled={locked || !terms.ok || draftResult.draft === null || !sourceCheck.ok}
            onClick={() => {
              if (draftResult.draft !== null) void create(draftResult.draft);
            }}
          >
            {terms.ok ? `Create bounty for ${formatUsdc(terms.terms.total, decimals)}` : "Create bounty"}
          </button>
        )}
      </section>
    </div>
  );
}
