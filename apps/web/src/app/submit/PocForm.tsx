"use client";

import { MAX_STEPS, parseSpecJson, specContractAddresses, type PocStep } from "@blindpoc/core/browser";
import { useEffect, useMemo, useRef, useState } from "react";
import { toFunctionSignature, type AbiParameter } from "viem";
import { readArtifact, type Artifact } from "../pools/new/spec-builder.ts";
import type { ProjectSourceFile } from "./foundry-project.ts";
import { buildPocSteps, callableFunctions, type BountyContract, type PocStepDraft } from "./poc-builder.ts";
import styles from "./Submit.module.css";

/** What the server gives the form: the bounty's verified rules and the ABI of each contract. */
export interface PocFormCode {
  readonly specJson: string;
  readonly contracts: readonly BountyContract[];
  /** Every verified source file of the bounty, once, for the Foundry project download. */
  readonly files: readonly ProjectSourceFile[];
}

export type PocFormResult = { readonly steps: PocStep[]; readonly error: null } | { readonly steps: null; readonly error: string | null };

type Row = PocStepDraft & { readonly id: number };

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

interface PocFormProps {
  readonly code: PocFormCode;
  readonly disabled: boolean;
  readonly onChange: (result: PocFormResult) => void;
}

/** Builds the PoC step by step from the bounty's contracts and functions; the attacker account signs each step. */
export function PocForm({ code, disabled, onChange }: PocFormProps) {
  const spec = useMemo(() => parseSpecJson(code.specJson), [code.specJson]);
  const nextId = useRef(1);
  const [rows, setRows] = useState<Row[]>([]);
  const [fileError, setFileError] = useState<string | null>(null);

  const result = useMemo((): PocFormResult => {
    if (rows.length === 0) return { steps: null, error: null };
    try {
      return { steps: buildPocSteps(spec, code.contracts, rows), error: null };
    } catch (err) {
      return { steps: null, error: err instanceof Error ? err.message : "The PoC is not complete." };
    }
  }, [rows, spec, code.contracts]);

  useEffect(() => {
    onChange(result);
  }, [result, onChange]);

  const update = (id: number, change: Partial<PocStepDraft>) => {
    setRows((prev) => prev.map((row) => (row.id === id ? ({ ...row, ...change } as Row) : row)));
  };

  function addCall() {
    const first = code.contracts[0];
    const fn = first === undefined ? undefined : callableFunctions(first.abi)[0];
    setRows((prev) => [
      ...prev,
      {
        id: nextId.current++,
        kind: "call",
        target: first?.name ?? "",
        signature: fn === undefined ? "" : toFunctionSignature(fn),
        args: fn?.inputs.map(() => "") ?? [],
        value: "0",
      },
    ]);
  }

  async function addDeploy(files: FileList | null) {
    const file = files?.[0];
    if (file === undefined) return;
    setFileError(null);
    let artifact: Artifact;
    try {
      artifact = readArtifact(await file.text());
    } catch (err) {
      setFileError(`${file.name}: ${err instanceof Error ? err.message : "could not be read."}`);
      return;
    }
    const taken = new Set([...Object.keys(specContractAddresses(spec)), ...Object.keys(spec.accounts)]);
    for (const row of rows) if (row.kind === "deploy") taken.add(row.name);
    const stem = file.name.replace(/\.json$/i, "").toLowerCase().replace(/[^a-z0-9]/g, "").replace(/^[^a-z]+/, "") || "mine";
    let name = stem.slice(0, 28);
    for (let i = 2; taken.has(name); i++) name = `${stem.slice(0, 28)}${String(i)}`;
    setRows((prev) => [
      ...prev,
      { id: nextId.current++, kind: "deploy", name, artifact, args: artifact.constructorInputs.map(() => ""), value: "0" },
    ]);
  }

  const names = [
    ...code.contracts.map((c) => c.name),
    ...Object.keys(spec.accounts),
    ...rows.flatMap((row) => (row.kind === "deploy" ? [row.name] : [])),
  ];

  return (
    <div className={styles.stack}>
      <p className={styles.muted}>
        Each step is sent by the <strong>{spec.attacker}</strong> account. Refer to an address as{" "}
        <span className={styles.mono}>@name</span>: {names.map((n) => `@${n}`).join(", ")}.
      </p>
      {rows.length === 0 ? <p className={styles.muted}>No step yet. Add one below.</p> : null}
      <ol className={styles.steps}>
        {rows.map((row, index) => {
          const key = `poc-${String(row.id)}`;
          const remove = (
            <button
              type="button"
              className={styles.secondary}
              disabled={disabled}
              onClick={() => {
                setRows((prev) => prev.filter((r) => r.id !== row.id));
              }}
            >
              Remove step {index + 1}
            </button>
          );
          if (row.kind === "deploy") {
            const payable = row.artifact.abi.some((item) => item.type === "constructor" && item.stateMutability === "payable");
            return (
              <li key={row.id} className={styles.step}>
                <h3 className={styles.stepTitle}>Step {index + 1}: deploy your contract</h3>
                <div className={styles.field}>
                  <label htmlFor={`${key}-name`} className={styles.label}>
                    Name
                  </label>
                  <input
                    id={`${key}-name`}
                    className={styles.input}
                    value={row.name}
                    disabled={disabled}
                    autoComplete="off"
                    onChange={(event) => {
                      update(row.id, { name: event.target.value.trim().toLowerCase() });
                    }}
                  />
                </div>
                {row.artifact.constructorInputs.map((input, i) => (
                  <div key={i} className={styles.field}>
                    <label htmlFor={`${key}-arg-${String(i)}`} className={styles.label}>
                      Constructor {inputLabel(input, i)}
                    </label>
                    <input
                      id={`${key}-arg-${String(i)}`}
                      className={styles.wide}
                      value={row.args[i] ?? ""}
                      placeholder={inputHint(input)}
                      disabled={disabled}
                      autoComplete="off"
                      onChange={(event) => {
                        update(row.id, { args: row.args.map((a, j) => (j === i ? event.target.value : a)) });
                      }}
                    />
                  </div>
                ))}
                {payable ? (
                  <ValueField id={`${key}-value`} value={row.value} disabled={disabled} onChange={(value) => { update(row.id, { value }); }} />
                ) : null}
                {remove}
              </li>
            );
          }
          const deployedBefore = rows.slice(0, index).flatMap((r) => (r.kind === "deploy" ? [r] : []));
          const targetAbi = deployedBefore.find((r) => r.name === row.target)?.artifact.abi ?? code.contracts.find((c) => c.name === row.target)?.abi ?? [];
          const functions = callableFunctions(targetAbi);
          const fn = functions.find((f) => toFunctionSignature(f) === row.signature);
          return (
            <li key={row.id} className={styles.step}>
              <h3 className={styles.stepTitle}>Step {index + 1}: call a function</h3>
              <div className={styles.field}>
                <label htmlFor={`${key}-target`} className={styles.label}>
                  Contract
                </label>
                <select
                  id={`${key}-target`}
                  value={row.target}
                  disabled={disabled}
                  onChange={(event) => {
                    const target = event.target.value;
                    const abi = deployedBefore.find((r) => r.name === target)?.artifact.abi ?? code.contracts.find((c) => c.name === target)?.abi ?? [];
                    const first = callableFunctions(abi)[0];
                    update(row.id, {
                      target,
                      signature: first === undefined ? "" : toFunctionSignature(first),
                      args: first?.inputs.map(() => "") ?? [],
                      value: "0",
                    });
                  }}
                >
                  {code.contracts.map((c) => (
                    <option key={c.name} value={c.name}>
                      {c.name}
                    </option>
                  ))}
                  {deployedBefore.map((r) => (
                    <option key={r.id} value={r.name}>
                      {r.name} (yours)
                    </option>
                  ))}
                </select>
              </div>
              <div className={styles.field}>
                <label htmlFor={`${key}-fn`} className={styles.label}>
                  Function
                </label>
                <select
                  id={`${key}-fn`}
                  value={row.signature}
                  disabled={disabled}
                  onChange={(event) => {
                    const next = functions.find((f) => toFunctionSignature(f) === event.target.value);
                    update(row.id, { signature: event.target.value, args: next?.inputs.map(() => "") ?? [], value: "0" });
                  }}
                >
                  {functions.length === 0 ? <option value="">This contract has no function to call</option> : null}
                  {functions.map((f) => {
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
                  <label htmlFor={`${key}-arg-${String(i)}`} className={styles.label}>
                    {inputLabel(input, i)}
                  </label>
                  <input
                    id={`${key}-arg-${String(i)}`}
                    className={styles.wide}
                    value={row.args[i] ?? ""}
                    placeholder={inputHint(input)}
                    disabled={disabled}
                    autoComplete="off"
                    onChange={(event) => {
                      update(row.id, { args: row.args.map((a, j) => (j === i ? event.target.value : a)) });
                    }}
                  />
                </div>
              ))}
              {fn?.stateMutability === "payable" ? (
                <ValueField id={`${key}-value`} value={row.value} disabled={disabled} onChange={(value) => { update(row.id, { value }); }} />
              ) : null}
              {remove}
            </li>
          );
        })}
      </ol>
      <div className={styles.row}>
        <button type="button" className={styles.secondary} disabled={disabled || rows.length >= MAX_STEPS} onClick={addCall}>
          Add a call
        </button>
        <label className={styles.secondary}>
          Deploy your contract (compiled JSON)
          <input
            type="file"
            className={styles.hiddenInput}
            accept=".json,application/json"
            disabled={disabled || rows.length >= MAX_STEPS}
            onChange={(event) => {
              void addDeploy(event.target.files);
              event.target.value = "";
            }}
          />
        </label>
      </div>
      {fileError !== null ? (
        <p className={styles.error} role="alert">
          {fileError}
        </p>
      ) : null}
      {result.error !== null ? (
        <p className={styles.error} role="alert">
          {result.error}
        </p>
      ) : null}
    </div>
  );
}

function ValueField({ id, value, disabled, onChange }: { id: string; value: string; disabled: boolean; onChange: (value: string) => void }) {
  return (
    <div className={styles.field}>
      <label htmlFor={id} className={styles.label}>
        Native value sent (18 decimals)
      </label>
      <input
        id={id}
        className={styles.input}
        inputMode="decimal"
        value={value}
        disabled={disabled}
        autoComplete="off"
        onChange={(event) => {
          onChange(event.target.value);
        }}
      />
    </div>
  );
}
