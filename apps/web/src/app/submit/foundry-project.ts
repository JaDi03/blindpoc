import {
  BLOCK_BLOB_BASE_FEE,
  BLOCK_CHAIN_ID,
  BLOCK_GAS_LIMIT,
  BLOCK_NUMBER,
  BLOCK_TIMESTAMP,
  STEP_GAS_LIMIT,
  specContractAddresses,
  type PocStep,
  type RunSpec,
} from "@blindpoc/core/browser";
import { strToU8, zipSync } from "fflate";
import { getAddress } from "viem";

export interface ProjectSourceFile {
  readonly path: string;
  readonly content: string;
}

/** The PoC as the submit page reads it, so a file edited here can be pasted back. */
export function pocJson(steps: readonly PocStep[]): string {
  return `${JSON.stringify(
    { steps: steps.map((s) => ({ caller: s.caller, to: s.to, data: s.data, value: s.value.toString() })) },
    null,
    2,
  )}\n`;
}

function solidityTest(spec: RunSpec, setupSteps: number): string {
  const contracts = specContractAddresses(spec);
  // names match /^[a-z][a-z0-9_-]{0,31}$/, so they are safe inside Solidity string literals
  const names = [
    ...Object.entries(contracts).map(([name, address]) => `        if (_eq(name, "${name}")) return ${getAddress(address)};`),
    ...Object.entries(spec.accounts).map(([name, a]) => `        if (_eq(name, "${name}")) return ${getAddress(a.address)};`),
  ];
  const deals = Object.values(spec.accounts).map((a) => `        vm.deal(${getAddress(a.address)}, ${a.balance.toString()});`);
  const assets = [
    ...(spec.assets.native ? [`        assets.push(Asset("native", address(0)));`] : []),
    ...spec.assets.erc20.map((name) => `        assets.push(Asset("${name}", ${getAddress(contracts[name] ?? "0x")}));`),
  ];
  const scope = spec.scope.map((name) => `        scope.push(${getAddress(contracts[name] ?? "0x")});`);
  const attacker = spec.accounts[spec.attacker];
  if (attacker === undefined) throw new Error("the rules name no attacker account");
  return `// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.20;

/// Cheatcodes this test uses; no library to install.
interface Vm {
    function readFile(string calldata path) external view returns (string memory);
    function keyExistsJson(string calldata json, string calldata key) external view returns (bool);
    function parseJsonString(string calldata json, string calldata key) external pure returns (string memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseUint(string calldata value) external pure returns (uint256);
    function parseAddress(string calldata value) external pure returns (address);
    function toString(uint256 value) external pure returns (string memory);
    function computeCreateAddress(address deployer, uint256 nonce) external pure returns (address);
    function prank(address sender) external;
    function deal(address account, uint256 balance) external;
    function setNonceUnsafe(address account, uint64 nonce) external;
    function roll(uint256 number) external;
    function warp(uint256 timestamp) external;
    function fee(uint256 baseFee) external;
    function coinbase(address account) external;
    function prevrandao(bytes32 value) external;
    function chainId(uint256 id) external;
    function blobBaseFee(uint256 value) external;
}

/// Replays the bounty rules and your PoC (poc.json) the way the BlindPoC evaluator does, and
/// passes only when the evaluator would pay: the scope loses a listed asset, the attacker gains
/// it and loses nothing.
contract BlindPocTest {
    event log_named_int(string key, int256 val);
    event log_named_string(string key, string val);

    struct Asset {
        string name;
        address token;
    }

    Vm private constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    uint256 private constant STEP_GAS = ${STEP_GAS_LIMIT.toString()};
    address private constant DEPLOYER = ${getAddress(spec.deployer)};
    address private constant ATTACKER = ${getAddress(attacker.address)};
    uint256 private constant SETUP_STEPS = ${String(setupSteps)};

    string private rules;
    Asset[] private assets;
    address[] private scope;
    address[] private pocContracts;

    function setUp() public {
        rules = vm.readFile("rules.json");
        vm.roll(${BLOCK_NUMBER.toString()});
        vm.warp(${BLOCK_TIMESTAMP.toString()});
        vm.chainId(${BLOCK_CHAIN_ID.toString()});
        vm.fee(0);
        vm.coinbase(address(0));
        vm.prevrandao(bytes32(0));
        vm.blobBaseFee(${BLOCK_BLOB_BASE_FEE.toString()});
${deals.join("\n")}
        vm.deal(DEPLOYER, 0);
${assets.join("\n")}
${scope.join("\n")}
        for (uint256 i = 0; i < ${String(spec.contracts.length)}; i++) {
            string memory key = string.concat(".contracts[", vm.toString(i), "]");
            bytes memory code = bytes.concat(
                vm.parseJsonBytes(rules, string.concat(key, ".creationCode")),
                vm.parseJsonBytes(rules, string.concat(key, ".constructorArgs"))
            );
            address created = _create(DEPLOYER, uint64(i), 0, code);
            require(created == vm.computeCreateAddress(DEPLOYER, i), "a bounty contract did not deploy");
        }
    }

    function testPoc() public {
        string memory poc = vm.readFile("poc.json");
        uint256 n = assets.length;
        uint256[] memory origin = new uint256[](n);
        for (uint256 i = 0; i < n; i++) origin[i] = _balance(assets[i].token, ATTACKER);

        for (uint256 i = 0; i < SETUP_STEPS; i++) {
            _step(rules, string.concat(".setup[", vm.toString(i), "]"), string.concat("setup step ", vm.toString(i + 1)));
        }

        uint256[] memory scopeBefore = new uint256[](n);
        uint256[] memory attackerBefore = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            scopeBefore[i] = _sum(assets[i].token, scope);
            attackerBefore[i] = _balance(assets[i].token, ATTACKER);
        }

        for (uint256 i = 0; vm.keyExistsJson(poc, string.concat(".steps[", vm.toString(i), "]")); i++) {
            string memory key = string.concat(".steps[", vm.toString(i), "]");
            require(_eq(vm.parseJsonString(poc, string.concat(key, ".caller")), "${spec.attacker}"), "every PoC step is sent by the attacker");
            _step(poc, key, string.concat("PoC step ", vm.toString(i + 1)));
        }

        bool lostNothing = true;
        bool moved = false;
        for (uint256 i = 0; i < n; i++) {
            int256 scopeLoss = int256(scopeBefore[i]) - int256(_sum(assets[i].token, scope));
            int256 attackerAfter = int256(_balance(assets[i].token, ATTACKER) + _sum(assets[i].token, pocContracts));
            int256 sinceOrigin = attackerAfter - int256(origin[i]);
            int256 sinceSetup = attackerAfter - int256(attackerBefore[i]);
            int256 gain = sinceOrigin < sinceSetup ? sinceOrigin : sinceSetup;
            emit log_named_int(string.concat(assets[i].name, ": scope lost"), scopeLoss);
            emit log_named_int(string.concat(assets[i].name, ": attacker gained"), gain);
            if (gain < 0) lostNothing = false;
            if (scopeLoss > 0 && gain > 0) moved = true;
        }
        require(lostNothing && moved, "not broken: the evaluator would reject this PoC");
    }

    function _step(string memory json, string memory key, string memory label) private {
        address caller = _address(vm.parseJsonString(json, string.concat(key, ".caller")));
        string memory to = vm.parseJsonString(json, string.concat(key, ".to"));
        bytes memory data = vm.parseJsonBytes(json, string.concat(key, ".data"));
        uint256 value = vm.parseUint(vm.parseJsonString(json, string.concat(key, ".value")));
        bool ok;
        if (_eq(to, "new")) {
            uint64 index = uint64(pocContracts.length);
            address expected = vm.computeCreateAddress(caller, index);
            // the address slot is used even when the deployment fails, so later addresses stay fixed
            pocContracts.push(expected);
            address created = _create(caller, index, value, data);
            ok = created != address(0);
            require(!ok || created == expected, "deployed at an unexpected address");
        } else {
            address target = _address(to);
            vm.prank(caller);
            (ok,) = target.call{value: value, gas: STEP_GAS}(data);
        }
        emit log_named_string(label, ok ? "ran" : "reverted");
    }

    function _create(address from, uint64 nonce, uint256 value, bytes memory code) private returns (address created) {
        vm.setNonceUnsafe(from, nonce);
        vm.prank(from);
        assembly {
            created := create(value, add(code, 0x20), mload(code))
        }
    }

    function _balance(address token, address holder) private returns (uint256) {
        if (token == address(0)) return holder.balance;
        vm.prank(DEPLOYER);
        (bool ok, bytes memory out) = token.staticcall{gas: STEP_GAS}(abi.encodeWithSignature("balanceOf(address)", holder));
        require(ok && out.length == 32, "an asset has no working balanceOf");
        return abi.decode(out, (uint256));
    }

    function _sum(address token, address[] memory holders) private returns (uint256 total) {
        for (uint256 i = 0; i < holders.length; i++) total += _balance(token, holders[i]);
    }

    function _address(string memory name) private pure returns (address) {
${names.join("\n")}
        return vm.parseAddress(name);
    }

    function _eq(string memory a, string memory b) private pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
`;
}

const FOUNDRY_TOML = `[profile.default]
src = "src"
test = "test"
out = "out"
evm_version = "osaka"
# each call from the test is its own transaction, as in the evaluator
isolate = true
gas_limit = ${BLOCK_GAS_LIMIT.toString()}
fs_permissions = [{ access = "read", path = "./" }]
`;

function readme(poolId: string, hasSources: boolean): string {
  return `# PoC for BlindPoC bounty #${poolId}

Run it with Foundry (https://getfoundry.sh):

    forge test -vv

The test deploys the bounty contracts from \`rules.json\` (the rules the bounty committed to on Arc),
runs the setup and then the steps in \`poc.json\`, and passes only when the evaluator would pay:
the contracts in scope lose a listed asset and the attacker gains it without losing any.

Edit \`poc.json\` and run again. Paste it on the submit page when it passes.
${hasSources ? "\nThe bounty's source code, checked against the bytecode in the rules, is in `bounty-source/`.\n" : ""}`;
}

/** Every file of the project, by path. */
export function buildFoundryProject(
  poolId: string,
  specJson: string,
  spec: RunSpec,
  steps: readonly PocStep[],
  sources: readonly ProjectSourceFile[],
): Record<string, string> {
  const files: Record<string, string> = {
    "foundry.toml": FOUNDRY_TOML,
    "README.md": readme(poolId, sources.length > 0),
    "rules.json": specJson,
    "poc.json": pocJson(steps),
    "test/BlindPoc.t.sol": solidityTest(spec, spec.setup.length),
  };
  for (const file of sources) {
    // paths come from the compiler metadata; keep them inside the folder
    const clean = file.path.split("/").filter((part) => part !== "" && part !== "." && part !== "..").join("/");
    if (clean !== "") files[`bounty-source/${clean}`] = file.content;
  }
  return files;
}

export function zipProject(files: Record<string, string>, folder: string): Uint8Array {
  return zipSync(Object.fromEntries(Object.entries(files).map(([path, text]) => [`${folder}/${path}`, strToU8(text)])));
}
