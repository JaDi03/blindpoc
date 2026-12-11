import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  encodeAbiParameters,
  encodeFunctionData,
  keccak256,
  parseAbi,
  parseEther,
  sha256,
  type Hex,
} from "viem";
import {
  BLOCK_BASE_FEE,
  BLOCK_BLOB_BASE_FEE,
  BLOCK_CHAIN_ID,
  BLOCK_GAS_LIMIT,
  BLOCK_NUMBER,
  BLOCK_PREV_RANDAO,
  BLOCK_TIMESTAMP,
  CREATE_TARGET,
  MAX_STEPS,
  NATIVE_ASSET,
  PocValidationError,
  buildPoc,
  buildSpec,
  formatDescription,
  parseDescription,
  parsePoc,
  parseSpec,
  parseSpecJson,
  pocContractAddress,
  runPoc,
  specContractAddresses,
  type PocStep,
  type RunSpec,
} from "../src/index.ts";

function addressOf(spec: Pick<RunSpec, "deployer" | "contracts">, name: string): Hex {
  const address = specContractAddresses(spec)[name];
  assert.ok(address !== undefined, `contract ${name} has an address`);
  return address;
}

function creationCode(path: string): Hex {
  const url = new URL(`../../../contracts/out/${path}`, import.meta.url);
  return (JSON.parse(readFileSync(url, "utf8")) as { bytecode: { object: Hex } }).bytecode.object;
}

const VAULT_CODE = creationCode("VulnerableVault.sol/VulnerableVault.json");
const TOKEN_CODE = creationCode("MockUSDC.sol/MockUSDC.json");
const TOKEN_VAULT_CODE = creationCode("TokenVault.sol/TokenVault.json");
const DRAINER_CODE = creationCode("VaultDrainer.sol/VaultDrainer.json");
const METERED_CODE = creationCode("MeteredToken.sol/MeteredToken.json");
const SWAP_CODE = creationCode("FairSwap.sol/FairSwap.json");
const LOAN_CODE = creationCode("CollateralLoan.sol/CollateralLoan.json");
const PROBE_CODE = creationCode("BlockProbe.sol/BlockProbe.json");

const vaultAbi = parseAbi([
  "function deposit() payable",
  "function withdraw(uint256 amount)",
  "function transfer(address to, uint256 amount)",
]);
const tokenAbi = parseAbi([
  "function mint(address to, uint256 amount)",
  "function approve(address spender, uint256 amount) returns (bool)",
  "function transfer(address to, uint256 amount) returns (bool)",
]);
const tokenVaultAbi = parseAbi(["function deposit(uint256 amount)", "function sweep(address to)"]);
const drainerAbi = parseAbi(["function attack() payable"]);

const DEPLOYER: Hex = "0x00000000000000000000000000000000000000d0";
const HONEST: Hex = "0x1000000000000000000000000000000000000001";
const ATTACKER: Hex = "0x2000000000000000000000000000000000000002";
const OTHER: Hex = "0x3000000000000000000000000000000000000003";
const CLIENT_SUI: Hex = `0x${"ab".repeat(32)}`;
const SPEC_HASH: Hex = `0x${"cd".repeat(32)}`;

const ACCOUNTS = {
  honest: { address: HONEST, balance: parseEther("10") },
  attacker: { address: ATTACKER, balance: parseEther("1") },
  other: { address: OTHER, balance: 0n },
};

const step = (caller: string, to: string, data: Hex, value = 0n): PocStep => ({ caller, to, data, value });
const deposit = encodeFunctionData({ abi: vaultAbi, functionName: "deposit" });
const vaultTransfer = (to: Hex, amount: bigint): Hex =>
  encodeFunctionData({ abi: vaultAbi, functionName: "transfer", args: [to, amount] });
const vaultWithdraw = (amount: bigint): Hex =>
  encodeFunctionData({ abi: vaultAbi, functionName: "withdraw", args: [amount] });

/** Native vault: the honest user deposits 10, the attacker starts with 1. */
const nativeSpec: RunSpec = {
  deployer: DEPLOYER,
  contracts: [{ name: "vault", creationCode: VAULT_CODE, constructorArgs: "0x" }],
  accounts: ACCOUNTS,
  setup: [step("honest", "vault", deposit, parseEther("10"))],
  attacker: "attacker",
  scope: ["vault"],
  assets: { native: true, erc20: [] },
  clientSuiAddress: CLIENT_SUI,
};
const vaultAddress = addressOf(nativeSpec, "vault");

/** ERC-20 vault: token at deployer nonce 0, vault at nonce 1 built with the token's address. */
const tokenAddress = addressOf(
  { deployer: DEPLOYER, contracts: [{ name: "usdc", creationCode: TOKEN_CODE, constructorArgs: "0x" }] },
  "usdc",
);
const tokenSpec: RunSpec = {
  deployer: DEPLOYER,
  contracts: [
    { name: "usdc", creationCode: TOKEN_CODE, constructorArgs: "0x" },
    {
      name: "tvault",
      creationCode: TOKEN_VAULT_CODE,
      constructorArgs: encodeAbiParameters([{ type: "address" }], [tokenAddress]),
    },
  ],
  accounts: ACCOUNTS,
  setup: [],
  attacker: "attacker",
  scope: ["tvault"],
  assets: { native: false, erc20: ["usdc"] },
  clientSuiAddress: CLIENT_SUI,
};
const tokenVaultAddress = addressOf(tokenSpec, "tvault");
const tokenSetup: PocStep[] = [
  step("honest", "usdc", encodeFunctionData({ abi: tokenAbi, functionName: "mint", args: [HONEST, 1_000_000n] })),
  step(
    "honest",
    "usdc",
    encodeFunctionData({ abi: tokenAbi, functionName: "approve", args: [tokenVaultAddress, 1_000_000n] }),
  ),
  step("honest", "tvault", encodeFunctionData({ abi: tokenVaultAbi, functionName: "deposit", args: [1_000_000n] })),
  step("attacker", "usdc", encodeFunctionData({ abi: tokenAbi, functionName: "mint", args: [ATTACKER, 50n] })),
];
const tokenSpecFull: RunSpec = { ...tokenSpec, setup: tokenSetup };

const SALT = `0x${"5a".repeat(32)}` as const;
const poc = (...steps: PocStep[]) => ({ specHash: SPEC_HASH, salt: SALT, steps });
const outcome = (result: Awaited<ReturnType<typeof runPoc>>, asset: string) => {
  const found = result.assets.find((a) => a.asset === asset);
  assert.ok(found !== undefined, `asset ${asset} measured`);
  return found;
};

void describe("runPoc v3: exploit rule", () => {
  void it("passes when the scope loses native value and the attacker gains it", async () => {
    const result = await runPoc(
      nativeSpec,
      poc(
        step("attacker", "vault", deposit, parseEther("1")),
        step("attacker", "vault", vaultTransfer(ATTACKER, parseEther("1"))),
        step("attacker", "vault", vaultTransfer(ATTACKER, parseEther("2"))),
        step("attacker", "vault", vaultTransfer(ATTACKER, parseEther("4"))),
        step("attacker", "vault", vaultTransfer(ATTACKER, parseEther("8"))),
        step("attacker", "vault", vaultWithdraw(parseEther("11"))),
      ),
    );
    assert.equal(result.broken, true);
    const native = outcome(result, NATIVE_ASSET);
    assert.equal(native.scopeLoss, parseEther("10"));
    assert.equal(native.attackerGain, parseEther("10"));
  });

  void it("fails a PoC that only moves the attacker's own funds", async () => {
    const result = await runPoc(
      nativeSpec,
      poc(
        step("attacker", "vault", deposit, parseEther("1")),
        step("attacker", "vault", vaultTransfer(OTHER, parseEther("0.5"))),
        step("attacker", "vault", vaultWithdraw(parseEther("0.5"))),
      ),
    );
    assert.equal(result.broken, false);
    const native = outcome(result, NATIVE_ASSET);
    assert.equal(native.scopeLoss, -parseEther("0.5"));
    assert.equal(native.attackerGain, -parseEther("0.5"));
  });

  void it("fails a PoC whose steps all revert", async () => {
    const result = await runPoc(nativeSpec, poc(step("attacker", "vault", vaultWithdraw(parseEther("5")))));
    assert.equal(result.broken, false);
    assert.equal(result.trace.at(-1)?.ok, false);
    assert.equal(outcome(result, NATIVE_ASSET).scopeLoss, 0n);
  });

  void it("counts what an attacker contract deployed by the PoC keeps", async () => {
    const drainerArgs = encodeAbiParameters([{ type: "address" }], [vaultAddress]);
    const drainer = pocContractAddress(ATTACKER, 0);
    const result = await runPoc(
      nativeSpec,
      poc(
        step("attacker", CREATE_TARGET, `${DRAINER_CODE}${drainerArgs.slice(2)}` as Hex),
        step("attacker", drainer, encodeFunctionData({ abi: drainerAbi, functionName: "attack" }), parseEther("1")),
      ),
    );
    assert.ok(result.trace.every((s) => s.ok), "both steps succeed");
    assert.equal(result.broken, true);
    const native = outcome(result, NATIVE_ASSET);
    assert.equal(native.scopeLoss, parseEther("10"));
    assert.equal(native.attackerGain, parseEther("10"));
  });

  void it("passes when the scope loses a listed ERC-20 to the attacker", async () => {
    const sweep = encodeFunctionData({ abi: tokenVaultAbi, functionName: "sweep", args: [ATTACKER] });
    const result = await runPoc(tokenSpecFull, poc(step("attacker", "tvault", sweep)));
    assert.equal(result.broken, true);
    const usdc = outcome(result, "usdc");
    assert.equal(usdc.scopeLoss, 1_000_000n);
    assert.equal(usdc.attackerGain, 1_000_000n);
  });

  void it("fails when the scope loses tokens the attacker does not get", async () => {
    const sweep = encodeFunctionData({ abi: tokenVaultAbi, functionName: "sweep", args: [OTHER] });
    const result = await runPoc(tokenSpecFull, poc(step("attacker", "tvault", sweep)));
    assert.equal(result.broken, false);
    const usdc = outcome(result, "usdc");
    assert.equal(usdc.scopeLoss, 1_000_000n);
    assert.equal(usdc.attackerGain, 0n);
  });

  void it("does not count what the attacker received during setup", async () => {
    const give = encodeFunctionData({ abi: tokenAbi, functionName: "transfer", args: [OTHER, 50n] });
    const result = await runPoc(tokenSpecFull, poc(step("attacker", "usdc", give)));
    assert.equal(result.broken, false);
    assert.equal(outcome(result, "usdc").attackerGain, -50n);
  });

  void it("measures with calls whose state changes are thrown away", async () => {
    const meteredSpec: RunSpec = {
      ...nativeSpec,
      contracts: [...nativeSpec.contracts, { name: "metered", creationCode: METERED_CODE, constructorArgs: "0x" }],
      assets: { native: false, erc20: ["metered"] },
    };
    const result = await runPoc(meteredSpec, poc(step("attacker", "vault", deposit, 1n)));
    const metered = outcome(result, "metered");
    assert.equal(metered.scopeLoss, 0n, "the scope reading does not drift");
    assert.equal(metered.attackerGain, 0n, "the attacker reading does not drift");
  });

  void it("gives the same result on every run", async () => {
    const sweep = encodeFunctionData({ abi: tokenVaultAbi, functionName: "sweep", args: [ATTACKER] });
    const a = await runPoc(tokenSpecFull, poc(step("attacker", "tvault", sweep)));
    const b = await runPoc(tokenSpecFull, poc(step("attacker", "tvault", sweep)));
    assert.deepEqual(a, b);
  });
});

const swapAbi = parseAbi(["function swap(uint256 amount)", "function borrow(uint256 amount)"]);
const probeAbi = parseAbi(["function record()"]);
const approve = (spender: Hex, amount: bigint): Hex =>
  encodeFunctionData({ abi: tokenAbi, functionName: "approve", args: [spender, amount] });
const mint = (to: Hex, amount: bigint): Hex =>
  encodeFunctionData({ abi: tokenAbi, functionName: "mint", args: [to, amount] });

void describe("runPoc v3: exploit rule measures from before setup", () => {
  /** Two tokens and a pool holding 1000 of token B; `fn` picks the pool contract's entry point. */
  const poolSpec = (code: Hex, setup: (pool: Hex, a: Hex, b: Hex) => PocStep[]): RunSpec => {
    const two = (name: string): RunSpec["contracts"][number] => ({ name, creationCode: TOKEN_CODE, constructorArgs: "0x" });
    const base = [two("tokena"), two("tokenb")];
    const a = addressOf({ deployer: DEPLOYER, contracts: base }, "tokena");
    const b = addressOf({ deployer: DEPLOYER, contracts: base }, "tokenb");
    const contracts = [
      ...base,
      { name: "pool", creationCode: code, constructorArgs: encodeAbiParameters([{ type: "address" }, { type: "address" }], [a, b]) },
    ];
    const pool = addressOf({ deployer: DEPLOYER, contracts }, "pool");
    return {
      deployer: DEPLOYER,
      contracts,
      accounts: ACCOUNTS,
      setup: setup(pool, a, b),
      attacker: "attacker",
      scope: ["pool"],
      assets: { native: false, erc20: ["tokena", "tokenb"] },
      clientSuiAddress: CLIENT_SUI,
    };
  };
  const poolSetup = (pool: Hex): PocStep[] => [
    step("honest", "tokenb", mint(pool, 1000n)),
    step("attacker", "tokena", mint(ATTACKER, 100n)),
    step("attacker", "tokena", approve(pool, 100n)),
  ];

  void it("G1: depositing in setup and withdrawing the same in the PoC is not broken", async () => {
    const spec: RunSpec = {
      ...nativeSpec,
      setup: [...nativeSpec.setup, step("attacker", "vault", deposit, parseEther("1"))],
    };
    const result = await runPoc(spec, poc(step("attacker", "vault", vaultWithdraw(parseEther("1")))));
    assert.equal(result.broken, false);
    assert.equal(outcome(result, NATIVE_ASSET).attackerGain, 0n);
  });

  void it("G2: depositing 1 in setup and taking 2 out is broken with a gain of 1", async () => {
    const spec: RunSpec = {
      ...nativeSpec,
      setup: [...nativeSpec.setup, step("attacker", "vault", deposit, parseEther("1"))],
    };
    const result = await runPoc(
      spec,
      poc(
        step("attacker", "vault", vaultTransfer(ATTACKER, parseEther("1"))),
        step("attacker", "vault", vaultWithdraw(parseEther("2"))),
      ),
    );
    assert.equal(result.broken, true);
    assert.equal(outcome(result, NATIVE_ASSET).attackerGain, parseEther("1"));
  });

  void it("G3: tokens handed to the attacker in setup and left alone are not a gain", async () => {
    const result = await runPoc(tokenSpecFull, poc(step("attacker", "usdc", approve(HONEST, 1n))));
    assert.equal(result.broken, false);
    assert.equal(outcome(result, "usdc").attackerGain, 0n);
  });

  void it("G4: a fair swap is not broken", async () => {
    const spec = poolSpec(SWAP_CODE, poolSetup);
    const result = await runPoc(spec, poc(step("attacker", "pool", encodeFunctionData({ abi: swapAbi, functionName: "swap", args: [100n] }))));
    assert.equal(result.broken, false);
    assert.equal(outcome(result, "tokenb").scopeLoss, 100n);
    assert.equal(outcome(result, "tokenb").attackerGain, 100n);
    assert.equal(outcome(result, "tokena").attackerGain, -100n);
  });

  void it("G5: a loan backed by collateral is not broken", async () => {
    const spec = poolSpec(LOAN_CODE, poolSetup);
    const result = await runPoc(spec, poc(step("attacker", "pool", encodeFunctionData({ abi: swapAbi, functionName: "borrow", args: [100n] }))));
    assert.equal(result.broken, false);
    assert.equal(outcome(result, "tokena").attackerGain, -100n);
  });

  void it("G6: a free drain of an ERC-20 is still broken", async () => {
    const sweep = encodeFunctionData({ abi: tokenVaultAbi, functionName: "sweep", args: [ATTACKER] });
    const result = await runPoc(tokenSpecFull, poc(step("attacker", "tvault", sweep)));
    assert.equal(result.broken, true);
    assert.equal(outcome(result, "usdc").attackerGain, 1_000_000n);
  });
});

void describe("runPoc v3: fixed block environment", () => {
  void it("G7: contracts read the fixed block values", async () => {
    const probes = Array.from({ length: 8 }, (_, i) => ({
      name: `probe${String(i)}`,
      creationCode: PROBE_CODE,
      constructorArgs: encodeAbiParameters([{ type: "uint256" }], [BigInt(i)]),
    }));
    const spec: RunSpec = {
      ...nativeSpec,
      contracts: probes,
      setup: [],
      scope: ["probe0"],
      assets: { native: false, erc20: probes.map((p) => p.name) },
    };
    const result = await runPoc(
      spec,
      poc(...probes.map((p) => step("attacker", p.name, encodeFunctionData({ abi: probeAbi, functionName: "record" })))),
    );
    assert.ok(result.trace.every((s) => s.ok), "no block opcode fails");
    const read = probes.map((p) => outcome(result, p.name).attackerGain);
    assert.deepEqual(read, [
      BLOCK_TIMESTAMP,
      BLOCK_NUMBER,
      BLOCK_GAS_LIMIT,
      BLOCK_BASE_FEE,
      BLOCK_BLOB_BASE_FEE,
      BLOCK_PREV_RANDAO,
      0n,
      BLOCK_CHAIN_ID,
    ]);
  });

  void it("G9: the previous block hash is zero", async () => {
    const probe = {
      name: "probe8",
      creationCode: PROBE_CODE,
      constructorArgs: encodeAbiParameters([{ type: "uint256" }], [8n]),
    };
    const spec: RunSpec = {
      ...nativeSpec,
      contracts: [probe],
      setup: [],
      scope: [probe.name],
      assets: { native: false, erc20: [probe.name] },
    };
    const result = await runPoc(
      spec,
      poc(step("attacker", probe.name, encodeFunctionData({ abi: probeAbi, functionName: "record" }))),
    );
    assert.ok(result.trace.every((s) => s.ok), "BLOCKHASH does not fail");
    assert.equal(outcome(result, probe.name).attackerGain, 0n);
  });
});

void describe("runPoc v3: every step starts like an EIP-2929 transaction", () => {
  const gasOf = async (...steps: PocStep[]) => (await runPoc(nativeSpec, poc(...steps))).trace.at(-1)?.gasUsed;

  void it("starts with the active precompiles warm", async () => {
    // initcode: STATICCALL(gas, 0x02, 0, 0, 0, 0)
    assert.equal(await gasOf(step("attacker", CREATE_TARGET, "0x600060006000600060025afa5000")), 179n);
    assert.equal(await gasOf(step("attacker", `0x${"00".repeat(19)}02`, "0x")), 60n);
  });

  void it("starts with the Osaka-only p256verify precompile warm", async () => {
    assert.equal(await gasOf(step("attacker", CREATE_TARGET, "0x60006000600060006101005afa5000")), 7019n);
  });

  void it("starts with the coinbase warm", async () => {
    // initcode: BALANCE(0x00)
    assert.equal(await gasOf(step("attacker", CREATE_TARGET, "0x6000315000")), 105n);
  });

  void it("starts with the call target warm", async () => {
    const drainerArgs = encodeAbiParameters([{ type: "address" }], [vaultAddress]);
    const result = await runPoc(
      nativeSpec,
      poc(
        step("attacker", CREATE_TARGET, `${DRAINER_CODE}${drainerArgs.slice(2)}` as Hex),
        step("attacker", pocContractAddress(ATTACKER, 0), encodeFunctionData({ abi: drainerAbi, functionName: "attack" }), parseEther("1")),
      ),
    );
    assert.equal(result.trace.at(-1)?.gasUsed, 144543n);
  });
});

void describe("runPoc v3: refusals", () => {
  void it("refuses a PoC step signed by any account other than the attacker", async () => {
    await assert.rejects(
      () => runPoc(nativeSpec, poc(step("honest", "vault", vaultWithdraw(parseEther("10"))))),
      PocValidationError,
    );
  });

  void it("refuses a spec whose contract deployment reverts", async () => {
    const bad: RunSpec = { ...nativeSpec, contracts: [{ name: "vault", creationCode: "0xfe", constructorArgs: "0x" }] };
    await assert.rejects(() => runPoc(bad, poc(step("attacker", "vault", "0x"))), PocValidationError);
  });

  void it("refuses an asset whose balanceOf does not return exactly 32 bytes", async () => {
    const makeInitCode = (runtimeHex: string): Hex => {
      const pushLen = (runtimeHex.length / 2).toString(16).padStart(2, "0");
      return `0x60${pushLen}80600b5f395ff3${runtimeHex}` as Hex;
    };
    for (const runtime of ["5f5ff3", "5f5f52601f5ff3", "5f5f525f60205260405ff3"]) {
      const bad: RunSpec = {
        ...nativeSpec,
        contracts: [...nativeSpec.contracts, { name: "odd", creationCode: makeInitCode(runtime), constructorArgs: "0x" }],
        assets: { native: false, erc20: ["odd"] },
      };
      await assert.rejects(() => runPoc(bad, poc(step("attacker", "vault", "0x"))), PocValidationError);
    }
  });
});

void describe("parsePoc & buildPoc (v3)", () => {
  const names = { callers: ["attacker"], contracts: ["vault"] };
  const ok = { caller: "attacker", to: "vault", data: "0x", value: "0" };
  const refuses = (input: unknown, expectedSpecHash?: Hex) => {
    assert.throws(() => parsePoc(input, names, expectedSpecHash), PocValidationError);
  };

  void it("accepts calls by name, by address, and deployments", () => {
    const parsed = parsePoc(
      {
        specHash: SPEC_HASH,
        salt: SALT,
        steps: [ok, { ...ok, to: `0x${"ab".repeat(20)}` }, { ...ok, to: "new", data: "0x6000" }],
      },
      names,
      SPEC_HASH,
    );
    assert.equal(parsed.steps.length, 3);
  });

  void it("refuses missing, uppercase or mismatched specHash", () => {
    refuses({ salt: SALT, steps: [ok] });
    refuses({ specHash: SPEC_HASH.toUpperCase(), salt: SALT, steps: [ok] });
    refuses({ specHash: `0x${"11".repeat(32)}`, salt: SALT, steps: [ok] }, SPEC_HASH);
  });

  void it("refuses a PoC without its salt, or with a malformed one", () => {
    refuses({ specHash: SPEC_HASH, steps: [ok] });
    refuses({ specHash: SPEC_HASH, salt: "0x1234", steps: [ok] });
    refuses({ specHash: SPEC_HASH, salt: SALT.toUpperCase().replace("0X", "0x"), steps: [ok] });
    refuses({ specHash: SPEC_HASH, salt: 7, steps: [ok] });
  });

  void it("refuses bad steps", () => {
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: Array.from({ length: MAX_STEPS + 1 }, () => ok) });
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: [{ ...ok, caller: "honest" }] });
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: [{ ...ok, to: "unknown" }] });
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: [{ ...ok, to: `0x${"AB".repeat(20)}` }] });
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: [{ caller: "attacker", data: "0x", value: "0" }] });
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: [{ ...ok, extra: 1 }] });
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: [ok], owner: "x" });
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: [{ ...ok, value: "-1" }] });
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: [{ ...ok, data: "0x0" }] });
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: [{ ...ok, data: `0x${"00".repeat(8 * 1024 + 1)}` }] });
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: [{ ...ok, to: "new", data: "0x" }] });
    refuses({ specHash: SPEC_HASH, salt: SALT, steps: [{ ...ok, to: "new", data: `0x${"00".repeat(24 * 1024 + 1)}` }] });
  });

  void it("builds canonical PoC v3 bytes and the sha256 deliverable", () => {
    const built = buildPoc(SPEC_HASH, [{ caller: "attacker", to: "vault", data: "0xd0e30db0", value: 10n }]);
    assert.equal(built.deliverable, sha256(built.pocBytes).toLowerCase());
    assert.deepEqual(parsePoc(JSON.parse(built.pocJson) as unknown, names, SPEC_HASH), built.poc);
  });

  void it("gives the same steps a different deliverable each time, so a guess cannot be confirmed", () => {
    const steps = [{ caller: "attacker", to: "vault", data: "0xd0e30db0" as Hex, value: 10n }];
    const a = buildPoc(SPEC_HASH, steps);
    const b = buildPoc(SPEC_HASH, steps);
    assert.notEqual(a.deliverable, b.deliverable);
    assert.match(a.poc.salt, /^0x[0-9a-f]{64}$/);
    assert.equal(buildPoc(SPEC_HASH, steps, SALT).deliverable, buildPoc(SPEC_HASH, steps, SALT).deliverable);
  });
});

void describe("parseSpec & buildSpec (v3)", () => {
  const json = (spec: RunSpec) => JSON.parse(buildSpec(spec).specJson) as Record<string, unknown>;

  void it("round-trips a multi-contract spec and hashes its canonical bytes", () => {
    const built = buildSpec(tokenSpecFull);
    assert.equal(built.specHash, keccak256(built.specBytes).toLowerCase());
    const parsed = parseSpecJson(built.specJson);
    assert.deepEqual(buildSpec(parsed).specJson, built.specJson);
    assert.deepEqual(parsed.scope, ["tvault"]);
    assert.deepEqual(parsed.assets, { native: false, erc20: ["usdc"] });
  });

  void it("refuses specs that break the schema", () => {
    const base = json(tokenSpecFull);
    const refuses = (patch: Record<string, unknown>) => {
      assert.throws(() => parseSpec({ ...base, ...patch }), PocValidationError, JSON.stringify(patch).slice(0, 80));
    };
    refuses({ version: "2" });
    refuses({ extra: true });
    refuses({ clientSuiAddress: CLIENT_SUI.toUpperCase() });
    refuses({ clientSuiAddress: `0x${"00".repeat(32)}` });
    refuses({ contracts: [] });
    refuses({ contracts: [{ name: "new", creationCode: TOKEN_CODE, constructorArgs: "0x" }] });
    refuses({
      contracts: [
        { name: "usdc", creationCode: TOKEN_CODE, constructorArgs: "0x" },
        { name: "usdc", creationCode: TOKEN_CODE, constructorArgs: "0x" },
      ],
    });
    refuses({ scope: [] });
    refuses({ scope: ["missing"] });
    refuses({ assets: { native: false, erc20: [] } });
    refuses({ assets: { native: false, erc20: ["missing"] } });
    refuses({ attacker: "nobody" });
    refuses({ setup: [{ caller: "honest", to: "new", data: "0x6000", value: "0" }] });
    refuses({ accounts: { usdc: { address: HONEST, balance: "0" } } });
    refuses({
      accounts: { a: { address: HONEST, balance: "0" }, b: { address: HONEST, balance: "0" } },
    });
  });

  void it("formats and parses canonical BountyPool descriptions", () => {
    const desc = formatDescription(7n, SPEC_HASH);
    assert.equal(desc, `blindpoc pool 7 spec ${SPEC_HASH}`);
    assert.deepEqual(parseDescription(desc), { poolId: 7n, specHash: SPEC_HASH });
    assert.throws(() => parseDescription(`blindpoc pool 07 spec ${SPEC_HASH}`), PocValidationError);
  });
});
