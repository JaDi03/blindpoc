import type { AbiFunction } from "viem";
import type { ContractSource } from "../../../lib/source-bundle.ts";
import styles from "./Pool.module.css";

export type SourceCodeView =
  | { readonly status: "verified"; readonly contracts: readonly ContractSource[] }
  | { readonly status: "missing" | "unavailable" | "no-rules" | "old-rules" };

const STATUS: Record<Exclude<SourceCodeView["status"], "verified">, string> = {
  missing: "The owner did not publish the source code of this bounty.",
  unavailable: "The source code could not be read right now. Reload in a moment.",
  "no-rules": "The source code is checked against the rules, which could not be read.",
  "old-rules": "These rules are in an older format, so the source code cannot be checked against them.",
};

/** `deposit(uint256 amount) payable`, with parameter names when the ABI has them. */
function describeFunction(fn: AbiFunction): string {
  const inputs = fn.inputs.map((input) => (input.name !== undefined && input.name !== "" ? `${input.type} ${input.name}` : input.type));
  const mutability = fn.stateMutability === "nonpayable" ? "" : ` ${fn.stateMutability}`;
  return `${fn.name}(${inputs.join(", ")})${mutability}`;
}

interface SourceCodeProps {
  readonly view: SourceCodeView;
  readonly scope: readonly string[];
}

export function SourceCode({ view, scope }: SourceCodeProps) {
  if (view.status !== "verified") return <p className="proseMeasure">{STATUS[view.status]}</p>;
  return (
    <>
      <p className="proseMeasure">Every file below matches the bytecode in the rules: the compiler wrote the hash of each one into it.</p>
      {view.contracts.map((contract) => {
        const functions = contract.abi.filter((item): item is AbiFunction => item.type === "function");
        return (
          <div key={contract.name} className={styles.contract}>
            <h3>
              {contract.name}
              {scope.includes(contract.name) ? <span className={styles.tag}>in scope</span> : null}
            </h3>
            {functions.length === 0 ? (
              <p className={styles.muted}>No functions.</p>
            ) : (
              <ul className={styles.functions}>
                {functions.map((fn) => {
                  const text = describeFunction(fn);
                  return (
                    <li key={text} className="mono">
                      {text}
                    </li>
                  );
                })}
              </ul>
            )}
            {contract.files.map((file, i) => (
              <details key={file.path} className={styles.details} open={i === 0}>
                <summary className="mono">{file.path}</summary>
                <pre className={styles.code}>{file.content}</pre>
              </details>
            ))}
          </div>
        );
      })}
    </>
  );
}
