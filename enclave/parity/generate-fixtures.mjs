/* global URL, console */
// Builds the TS-to-Rust parity fixtures for RunSpec v3 and PoC v3 from @blindpoc/core.
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CREATE_TARGET,
  MAX_CREATE_DATA_BYTES,
  MAX_DATA_BYTES,
  MAX_STEPS,
  PocValidationError,
  buildSpec,
  parsePoc,
  parseSpec,
  pocContractAddress,
  runPoc,
  specContractAddresses,
} from "../../packages/core/src/index.ts";

// fixed so the fixtures are reproducible; real PoCs get a fresh random salt
const FIXTURE_SALT = `0x${"5a".repeat(32)}`;
const require = createRequire(new URL("../../packages/core/package.json", import.meta.url));
const { encodeAbiParameters, encodeFunctionData, parseAbi, parseEther } = require("viem");

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../..");
const creationCode = (path) =>
  JSON.parse(readFileSync(resolve(repoRoot, "contracts/out", path), "utf8")).bytecode.object;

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
const meteredAbi = parseAbi(["function mint(address to, uint256 amount)"]);
const poolAbi = parseAbi(["function swap(uint256 amount)", "function borrow(uint256 amount)"]);
const probeAbi = parseAbi(["function record()"]);
const addressArg = (address) => encodeAbiParameters([{ type: "address" }], [address]);

const DEPLOYER = "0x00000000000000000000000000000000000000d0";
const HONEST = "0x1000000000000000000000000000000000000001";
const ATTACKER = "0x2000000000000000000000000000000000000002";
const OTHER = "0x3000000000000000000000000000000000000003";
const CLIENT_SUI = "0x000000000000000000000000000000000000000000000000000000000000c11e";
const ACCOUNTS = {
  honest: { address: HONEST, balance: parseEther("10") },
  attacker: { address: ATTACKER, balance: parseEther("1") },
  other: { address: OTHER, balance: 0n },
};

const step = (caller, to, data, value = 0n) => ({ caller, to, data, value });
const call = (abi, functionName, args = []) => encodeFunctionData({ abi, functionName, args });
const vaultCall = (fn, args, value) => step("attacker", "vault", call(vaultAbi, fn, args), value);

// Demo 1: native vault whose self-transfer doubles a balance.
const nativeSpec = {
  deployer: DEPLOYER,
  contracts: [{ name: "vault", creationCode: VAULT_CODE, constructorArgs: "0x" }],
  accounts: ACCOUNTS,
  setup: [step("honest", "vault", call(vaultAbi, "deposit"), parseEther("10"))],
  attacker: "attacker",
  scope: ["vault"],
  assets: { native: true, erc20: [] },
  clientSuiAddress: CLIENT_SUI,
};
const vaultAddress = specContractAddresses(nativeSpec).vault;
const drainerCode = `${DRAINER_CODE}${addressArg(vaultAddress).slice(2)}`;

// Demo 2: ERC-20 vault whose sweep has no owner check.
const tokenAddress = specContractAddresses({
  deployer: DEPLOYER,
  contracts: [{ name: "usdc", creationCode: TOKEN_CODE, constructorArgs: "0x" }],
}).usdc;
const tokenContracts = [
  { name: "usdc", creationCode: TOKEN_CODE, constructorArgs: "0x" },
  { name: "tvault", creationCode: TOKEN_VAULT_CODE, constructorArgs: addressArg(tokenAddress) },
];
const tokenVaultAddress = specContractAddresses({ deployer: DEPLOYER, contracts: tokenContracts }).tvault;
const tokenSpec = {
  deployer: DEPLOYER,
  contracts: tokenContracts,
  accounts: ACCOUNTS,
  setup: [
    step("honest", "usdc", call(tokenAbi, "mint", [HONEST, 1_000_000n])),
    step("honest", "usdc", call(tokenAbi, "approve", [tokenVaultAddress, 1_000_000n])),
    step("honest", "tvault", call(tokenVaultAbi, "deposit", [1_000_000n])),
    step("attacker", "usdc", call(tokenAbi, "mint", [ATTACKER, 50n])),
  ],
  attacker: "attacker",
  scope: ["tvault"],
  assets: { native: false, erc20: ["usdc"] },
  clientSuiAddress: CLIENT_SUI,
};

// A token whose balanceOf writes state: both runners must throw those writes away.
const meteredSpec = {
  ...nativeSpec,
  contracts: [...nativeSpec.contracts, { name: "metered", creationCode: METERED_CODE, constructorArgs: "0x" }],
  setup: [...nativeSpec.setup, step("honest", "metered", call(meteredAbi, "mint", [ATTACKER, 5n]))],
  assets: { native: true, erc20: ["metered"] },
};

// Pools: the scope holds 1000 of token B, the attacker holds 100 of token A (G4, G5).
const poolSuite = (name, code, fn) => {
  const two = (n) => ({ name: n, creationCode: TOKEN_CODE, constructorArgs: "0x" });
  const base = [two("tokena"), two("tokenb")];
  const addrs = specContractAddresses({ deployer: DEPLOYER, contracts: base });
  const contracts = [
    ...base,
    { name: "pool", creationCode: code, constructorArgs: encodeAbiParameters([{ type: "address" }, { type: "address" }], [addrs.tokena, addrs.tokenb]) },
  ];
  const pool = specContractAddresses({ deployer: DEPLOYER, contracts }).pool;
  return {
    name,
    spec: {
      deployer: DEPLOYER,
      contracts,
      accounts: ACCOUNTS,
      setup: [
        step("honest", "tokenb", call(tokenAbi, "mint", [pool, 1000n])),
        step("attacker", "tokena", call(tokenAbi, "mint", [ATTACKER, 100n])),
        step("attacker", "tokena", call(tokenAbi, "approve", [pool, 100n])),
      ],
      attacker: "attacker",
      scope: ["pool"],
      assets: { native: false, erc20: ["tokena", "tokenb"] },
      clientSuiAddress: CLIENT_SUI,
    },
    cases: [{ name: `${fn}_one_to_one`, steps: [step("attacker", "pool", call(poolAbi, fn, [100n]))] }],
  };
};

// One probe contract per block opcode; the PoC records each one and the result reports the value.
const probes = Array.from({ length: 8 }, (_, i) => ({
  name: `probe${String(i)}`,
  creationCode: PROBE_CODE,
  constructorArgs: encodeAbiParameters([{ type: "uint256" }], [BigInt(i)]),
}));
// a spec holds at most 8 contracts, so the previous block hash gets its own probe
const hashProbe = {
  name: "probe8",
  creationCode: PROBE_CODE,
  constructorArgs: encodeAbiParameters([{ type: "uint256" }], [8n]),
};

// Setup gives the attacker a stake in the vault: measuring starts before it (G1, G2, G3).
const stakedSpec = {
  ...nativeSpec,
  setup: [...nativeSpec.setup, vaultCall("deposit", [], parseEther("1"))],
};

const suites = [
  {
    name: "native_vault",
    spec: nativeSpec,
    cases: [
      {
        name: "fake_poc",
        steps: [
          vaultCall("deposit", [], parseEther("1")),
          vaultCall("transfer", [OTHER, parseEther("0.5")]),
          vaultCall("withdraw", [parseEther("0.5")]),
        ],
      },
      {
        name: "real_exploit",
        steps: [
          vaultCall("deposit", [], parseEther("1")),
          vaultCall("transfer", [ATTACKER, parseEther("1")]),
          vaultCall("transfer", [ATTACKER, parseEther("2")]),
          vaultCall("transfer", [ATTACKER, parseEther("4")]),
          vaultCall("transfer", [ATTACKER, parseEther("8")]),
          vaultCall("withdraw", [parseEther("11")]),
        ],
      },
      {
        name: "attacker_contract",
        steps: [
          step("attacker", CREATE_TARGET, drainerCode),
          step("attacker", pocContractAddress(ATTACKER, 0), call(drainerAbi, "attack"), parseEther("1")),
        ],
      },
      {
        name: "failed_create_keeps_address_slot",
        steps: [
          step("attacker", CREATE_TARGET, "0xfe"),
          step("attacker", CREATE_TARGET, drainerCode),
          step("attacker", pocContractAddress(ATTACKER, 1), call(drainerAbi, "attack"), parseEther("1")),
        ],
      },
      {
        // initcode that STATICCALLs sha256 (0x02): precompiles start every transaction warm
        name: "create_calls_precompile",
        steps: [step("attacker", CREATE_TARGET, "0x600060006000600060025afa5000")],
      },
      {
        // same shape against the Osaka-only p256verify (0x100)
        name: "create_calls_p256verify",
        steps: [step("attacker", CREATE_TARGET, "0x60006000600060006101005afa5000")],
      },
      {
        // BALANCE of the zero-address coinbase, warm since EIP-3651
        name: "create_reads_coinbase_balance",
        steps: [step("attacker", CREATE_TARGET, "0x6000315000")],
      },
      {
        name: "calls_precompile_directly",
        steps: [step("attacker", `0x${"00".repeat(19)}02`, "0x")],
      },
      { name: "reverted_step", steps: [vaultCall("withdraw", [parseEther("5")])] },
      { name: "max_steps", steps: Array.from({ length: MAX_STEPS }, () => vaultCall("transfer", [OTHER, 0n])) },
    ],
  },
  {
    name: "token_vault",
    spec: tokenSpec,
    cases: [
      { name: "sweep_to_attacker", steps: [step("attacker", "tvault", call(tokenVaultAbi, "sweep", [ATTACKER]))] },
      { name: "sweep_to_other", steps: [step("attacker", "tvault", call(tokenVaultAbi, "sweep", [OTHER]))] },
      { name: "leaves_setup_tokens_alone", steps: [step("attacker", "usdc", call(tokenAbi, "approve", [HONEST, 1n]))] },
      { name: "gives_away_setup_tokens", steps: [step("attacker", "usdc", call(tokenAbi, "transfer", [OTHER, 50n]))] },
      {
        name: "calls_by_address",
        steps: [step("attacker", tokenVaultAddress, call(tokenVaultAbi, "sweep", [ATTACKER]))],
      },
    ],
  },
  {
    name: "native_vault_staked",
    spec: stakedSpec,
    cases: [
      { name: "withdraw_own_stake", steps: [vaultCall("withdraw", [parseEther("1")])] },
      {
        name: "double_withdraw_exploit",
        steps: [vaultCall("transfer", [ATTACKER, parseEther("1")]), vaultCall("withdraw", [parseEther("2")])],
      },
    ],
  },
  poolSuite("swap_pool", SWAP_CODE, "swap"),
  poolSuite("loan_pool", LOAN_CODE, "borrow"),
  {
    name: "block_probe",
    spec: {
      ...nativeSpec,
      contracts: probes,
      setup: [],
      scope: ["probe0"],
      assets: { native: false, erc20: probes.map((p) => p.name) },
    },
    cases: [
      {
        name: "reads_fixed_block",
        steps: probes.map((p) => step("attacker", p.name, call(probeAbi, "record"))),
      },
    ],
  },
  {
    name: "block_hash_probe",
    spec: {
      ...nativeSpec,
      contracts: [hashProbe],
      setup: [],
      scope: [hashProbe.name],
      assets: { native: false, erc20: [hashProbe.name] },
    },
    cases: [{ name: "reads_previous_block_hash", steps: [step("attacker", hashProbe.name, call(probeAbi, "record"))] }],
  },
  {
    name: "metered_asset",
    spec: meteredSpec,
    cases: [{ name: "measurement_has_no_effect", steps: [vaultCall("deposit", [], 1n)] }],
  },
];

const serializeSteps = (steps) =>
  steps.map((s) => ({ caller: s.caller, to: s.to, data: s.data, value: s.value.toString() }));
const serializeResult = (res) => ({
  broken: res.broken,
  assets: res.assets.map((a) => ({
    asset: a.asset,
    scopeLoss: a.scopeLoss.toString(),
    attackerGain: a.attackerGain.toString(),
  })),
  trace: res.trace.map((t) => ({
    index: t.index,
    phase: t.phase,
    caller: t.caller,
    ok: t.ok,
    gasUsed: t.gasUsed.toString(),
  })),
});

const outSuites = [];
for (const suite of suites) {
  const built = buildSpec(suite.spec);
  const cases = [];
  for (const entry of suite.cases) {
    const result = await runPoc(suite.spec, { specHash: built.specHash, salt: FIXTURE_SALT, steps: entry.steps });
    cases.push({
      name: entry.name,
      poc: { specHash: built.specHash, salt: FIXTURE_SALT, steps: serializeSteps(entry.steps) },
      expected: serializeResult(result),
    });
  }
  outSuites.push({ name: suite.name, specJson: built.specJson, specHash: built.specHash, cases });
}

const names = { callers: ["attacker"], contracts: ["vault"] };
const ok = { caller: "attacker", to: "vault", data: "0x", value: "0" };
const invalidPocs = [
  { name: "empty_steps", poc: { steps: [] } },
  { name: "too_many_steps", poc: { steps: Array.from({ length: MAX_STEPS + 1 }, () => ok) } },
  { name: "not_the_attacker", poc: { steps: [{ ...ok, caller: "honest" }] } },
  { name: "unknown_target", poc: { steps: [{ ...ok, to: "missing" }] } },
  { name: "uppercase_address_target", poc: { steps: [{ ...ok, to: `0x${"AB".repeat(20)}` }] } },
  { name: "missing_target", poc: { steps: [{ caller: "attacker", data: "0x", value: "0" }] } },
  { name: "extra_step_field", poc: { steps: [{ ...ok, gas: "1" }] } },
  { name: "extra_root_field", poc: { steps: [ok], owner: "x" } },
  { name: "negative_value", poc: { steps: [{ ...ok, value: "-1" }] } },
  { name: "leading_zero_value", poc: { steps: [{ ...ok, value: "01" }] } },
  { name: "scientific_value", poc: { steps: [{ ...ok, value: "1e18" }] } },
  { name: "odd_hex_data", poc: { steps: [{ ...ok, data: "0x0" }] } },
  { name: "non_hex_data", poc: { steps: [{ ...ok, data: "0xzz" }] } },
  { name: "data_over_cap", poc: { steps: [{ ...ok, data: `0x${"00".repeat(MAX_DATA_BYTES + 1)}` }] } },
  { name: "empty_create", poc: { steps: [{ ...ok, to: CREATE_TARGET, data: "0x" }] } },
  {
    name: "create_over_cap",
    poc: { steps: [{ ...ok, to: CREATE_TARGET, data: `0x${"00".repeat(MAX_CREATE_DATA_BYTES + 1)}` }] },
  },
  { name: "missing_salt", poc: { steps: [ok] }, noSalt: true },
  { name: "short_salt", poc: { salt: "0x1234", steps: [ok] } },
  { name: "uppercase_salt", poc: { salt: `0x${"5A".repeat(32)}`, steps: [ok] } },
  { name: "non_object_root", poc: ["steps"] },
  { name: "non_array_steps", poc: { steps: "bad" } },
];
const pocSpecHash = outSuites[0].specHash;
// each invalid PoC is complete except for its one defect, so the check proves that defect
const serializedInvalidPocs = invalidPocs.map((entry) =>
  entry.poc && typeof entry.poc === "object" && !Array.isArray(entry.poc)
    ? { name: entry.name, names, poc: { specHash: pocSpecHash, ...(entry.noSalt ? {} : { salt: FIXTURE_SALT }), ...entry.poc } }
    : { name: entry.name, names, poc: entry.poc },
);
for (const bad of serializedInvalidPocs) {
  assert.throws(() => parsePoc(bad.poc, names), PocValidationError, `TS parsePoc must reject ${bad.name}`);
}

const baseSpec = JSON.parse(outSuites[1].specJson);
const invalidSpecs = [
  { name: "wrong_version", patch: { version: "2" } },
  { name: "unknown_field", patch: { extra: true } },
  { name: "no_contracts", patch: { contracts: [] } },
  { name: "reserved_contract_name", patch: { contracts: [{ ...baseSpec.contracts[0], name: "new" }] } },
  { name: "duplicate_contract", patch: { contracts: [baseSpec.contracts[0], baseSpec.contracts[0]] } },
  { name: "empty_creation_code", patch: { contracts: [{ ...baseSpec.contracts[0], creationCode: "0x" }] } },
  { name: "empty_scope", patch: { scope: [] } },
  { name: "unknown_scope", patch: { scope: ["missing"] } },
  { name: "no_assets", patch: { assets: { native: false, erc20: [] } } },
  { name: "unknown_asset", patch: { assets: { native: false, erc20: ["missing"] } } },
  { name: "attacker_not_account", patch: { attacker: "nobody" } },
  {
    name: "setup_creates_contract",
    patch: { setup: [{ caller: "honest", to: CREATE_TARGET, data: "0x6000", value: "0" }] },
  },
  { name: "account_named_like_contract", patch: { accounts: { usdc: { address: HONEST, balance: "0" } } } },
  {
    name: "duplicate_account_address",
    patch: { accounts: { a: { address: HONEST, balance: "0" }, b: { address: HONEST, balance: "0" } } },
  },
  { name: "zero_client_sui", patch: { clientSuiAddress: `0x${"00".repeat(32)}` } },
  { name: "uppercase_client_sui", patch: { clientSuiAddress: CLIENT_SUI.toUpperCase() } },
].map(({ name, patch }) => ({ name, spec: { ...baseSpec, ...patch } }));
for (const bad of invalidSpecs) {
  assert.throws(() => parseSpec(bad.spec), PocValidationError, `TS parseSpec must reject ${bad.name}`);
}

const fixturesDir = resolve(here, "fixtures");
mkdirSync(fixturesDir, { recursive: true });
writeFileSync(
  resolve(fixturesDir, "cases.json"),
  `${JSON.stringify({ suites: outSuites, invalidPocs: serializedInvalidPocs, invalidSpecs }, null, 2)}\n`,
);
writeFileSync(resolve(fixturesDir, "vulnerable-vault-spec.json"), outSuites[0].specJson);

for (const suite of outSuites) {
  console.log(`${suite.name} ${suite.specHash}`);
  for (const c of suite.cases) {
    const assets = c.expected.assets.map((a) => `${a.asset}:-${a.scopeLoss}/+${a.attackerGain}`).join(" ");
    console.log(`  ${c.name}: broken=${String(c.expected.broken)} ${assets} steps=${String(c.expected.trace.length)}`);
  }
}
console.log(`${String(invalidPocs.length)} invalid PoCs, ${String(invalidSpecs.length)} invalid specs`);
