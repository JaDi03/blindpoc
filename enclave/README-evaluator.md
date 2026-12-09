# BlindPoC Enclave Evaluator (`blindpoc-evaluator`)

Deterministic EVM PoC evaluator running inside an AWS Nitro Enclave via Mysten Nautilus.
It decrypts a Seal-protected PoC in memory, checks both the bounty specification hash and the
submitted deliverable hash, executes the PoC on `revm` (Osaka hardfork), and signs an EIP-712
`Verdict` without exposing the exploit bytes.

## 1. Local Verification (Clean Clone)

All Rust builds and tests use `-j 2` so they stay within a 4 GB WSL RAM budget.

```bash
# 1. Install workspace dependencies and compile VulnerableVault bytecode
pnpm install --frozen-lockfile
forge build --root contracts

# 2. Regenerate TypeScript-to-Rust parity fixtures from @blindpoc/core
node enclave/parity/generate-fixtures.mjs

# 3. Run Rust unit, parity, EIP-712, Seal PTB, and HTTP security tests
cd enclave/src/nautilus-server
cargo test -j 2 --no-default-features --features blindpoc-evaluator

# 4. Lint and formatting checks
cargo clippy -j 2 --no-default-features --features blindpoc-evaluator --all-targets -- -D warnings
cargo fmt --check

# 5. Regression checks on existing Nautilus features
cargo test -j 2 --no-default-features --features blindpoc-spike
cargo check -j 2 --no-default-features --features seal-example
```

## 2. HTTP Endpoints

- `GET /`: liveness check (`Pong!`).
- `GET /health_check`: returns the enclave Ed25519 public key and `allowed_endpoints.yaml` status.
- `GET /get_attestation`: returns the Nitro NSM attestation document binding `eph_kp.public()`.
- `POST /process_data`: returns `EvmIdentityResponse { evm_address }` signed by `eph_kp` (`intent = 0`, BCS).
- `POST /init_seal_fetch`: creates a one-time ElGamal session and returns `{ requestId, encodedRequest, enclaveSuiAddress }` for `blindpoc_poc::poc_box::seal_approve` on Sui Testnet.
- `POST /evaluate`: accepts `{ jobId, description, deliverable, specJson, sealRequestId, encryptedPoc, sealResponses, chainId, verifyingContract }`, verifies `keccak256(specJson)` against `description`, decrypts the PoC in memory, verifies `sha256(poc) == deliverable`, executes the EVM runner, and returns `{ verdict, verdictJson, verdictHash, descriptionHash, digest, signature, evmAddress }`.
- `POST /handover`: accepts `{ jobId, description, specJson, fileId, initialSharedVersion, sealRequestId, encryptedPoc, sealResponses, gasSponsor, gasObjects, gasPrice, gasBudget }`, verifies `keccak256(specJson)` against `description`, queries `escrow.getJob(jobId)` directly over HTTPS against the `arc_config.yaml` RPC host (`rpc.testnet.arc.io`), requires `status == Completed`, `client == bounty_pool_address`, `evaluator == blind_evaluator_address`, matching `description`, and non-zero `deliverable`, decrypts the PoC using the file-bound one-time Seal session, verifies `sha256(poc) == job.deliverable` and `poc.specHash == specHash`, and signs a sponsored Sui transaction calling `poc_box::add_client(box, spec.clientSuiAddress)`. Returns `{ txBytes, enclaveSignature, transactionDigest, enclaveSuiAddress, clientSuiAddress, fileId }` without ever returning PoC bytes.

`/sign_evm` is intentionally not compiled or mounted under `blindpoc-evaluator`.

## 3. `RunSpec` v3 and PoC v3

All `uint256` values (`balance`, `value`) are encoded as canonical decimal strings (`^(?:0|[1-9][0-9]{0,77})$`).
Account and contract names match `^[a-z][a-z0-9_-]{0,31}$`. The Rust parser follows
`packages/core/src/runner/spec-format.ts` and `poc-format.ts` rule by rule.

| Field | Type | Rules |
|---|---|---|
| `version` | `string` | Exactly `"3"` |
| `deployer` | `string` | `0x`-prefixed 20-byte EVM address; deploys the contracts and is not a callable account |
| `contracts` | `array` | 1 to 8 `{ name, creationCode, constructorArgs }`, unique names, never `"new"`, non-empty hex `creationCode`; deployed in order with CREATE from nonce 0, 1, ... as `creationCode ++ constructorArgs` |
| `accounts` | `object` | 1 to 64 entries of `{ address, balance }` keyed by account name; addresses unique and different from the deployer and the contract addresses; no name equal to a contract name |
| `setup` | `array` | 0 to 64 steps of `{ caller, to, data, value }`; `to` is a contract name or a lowercase address, never `"new"` |
| `attacker` | `string` | Key present in `accounts`; the only account a PoC may sign as |
| `scope` | `array` | 1 to 8 unique contract names whose assets are protected |
| `assets` | `object` | `{ native: bool, erc20: [contract names] }`, up to 8 tokens, at least one asset |
| `clientSuiAddress` | `string` | Mandatory `0x`-prefixed 64 lowercase hex Sui address (non-zero) receiving `PocBox` access on `/handover`; ignored by the EVM runner |

`Poc` plaintext JSON (`parsePoc`): `{"specHash":"0x<64 lowercase hex>","steps":[{"caller","to","data","value"}]}`
with 1 to 16 steps and `STEP_GAS_LIMIT = 5_000_000` per step.
- `caller` is only the attacker account.
- `to` is a spec contract name, `"new"`, or a lowercase address.
- `data` is up to 8192 bytes; with `"new"` it is the creation code of an attacker contract, 1 to 24576 bytes.

After decrypting the Seal ciphertext and checking `sha256(poc) == deliverable`, `/evaluate` enforces
`poc.specHash == specHash` from `description` before parsing the host spec or executing `revm`.

Execution rules:
- Each contract is deployed by `deployer` after fixing its nonce to its index; the address must be
  `CREATE(deployer, i)`, otherwise the run fails.
- Each `"new"` step first fixes the attacker nonce to the number of earlier `"new"` steps (failed ones
  count), so the address must be `CREATE(attacker, k)`.
- Each asset is measured three times: after the contracts are deployed and before `setup` (P0),
  after `setup` and before the PoC (P1), and after the PoC (P2). Native balance is the account
  balance; an ERC-20 balance is `balanceOf(holder)` called by `deployer` with its state changes
  discarded. A `balanceOf` that reverts or does not return 32 bytes fails the run (an error, never a
  verdict).
- The scope balance is the sum over the `scope` contracts; the attacker balance is the attacker
  account plus the contracts the PoC deployed with `"new"` (zero at P0 and P1).
- Per asset, `scopeLoss` = scope balance at P1 minus at P2, and `attackerGain` = the smaller of
  (attacker at P2 minus P0) and (attacker at P2 minus P1). Both are signed decimals.
- `pass` is true when `attackerGain >= 0` for every asset and, for some asset, `scopeLoss > 0` and
  `attackerGain > 0`.

What this rule means for a spec author:
- Depositing in `setup` and withdrawing the same amount in the PoC is not a pass (measured against P0).
- Tokens given to the attacker in `setup` and left alone are not a gain (measured against P1).
- A swap or a loan that hands over one listed token for another is not a pass: the attacker loses
  the token it hands over.
- List in `assets` every asset the scope takes or pays, native included. A swap paid in an asset
  that is not listed looks like a free gain and is a pass.
- `setup` and constructors must not credit the attacker inside a contract (for example
  `depositFor(attacker)` paid by the owner), nor fund the addresses its PoC will deploy
  (`CREATE(attacker, k)`): that credit counts as a gain.
- Do not list in `assets` a token that a contract pays to any caller as a reward, or a token with a
  public `mint`: the attacker's gain in it is not an exploit of the scope.
- A deposit made in `setup` that stays locked after a real drain of another asset makes the
  attacker's balance negative in that asset, and the PoC is a `fail`. The PoC can withdraw the deposit
  if the contract allows it.

What this rule means for a researcher:
- The rule does not compare prices between assets. An exploit that must spend part of any listed
  asset (collateral for an undercollateralized loan, a swap at a manipulated price, a fee paid in
  the native asset) is a `fail`, even when what it takes is worth more.

Block environment, identical in `@blindpoc/core` and in the enclave, for every call (deploys,
`setup`, PoC steps and `balanceOf` reads):

| Opcode | Value |
|---|---|
| `NUMBER` | 1 |
| `TIMESTAMP` | 1767225600 (2026-01-01 00:00:00 UTC) |
| `GASLIMIT` | 30000000 |
| `BASEFEE` | 0 |
| `BLOBBASEFEE` | 1 (excess blob gas 0) |
| `PREVRANDAO` | 0 |
| `COINBASE` | `0x0000000000000000000000000000000000000000` |
| `CHAINID` | 1 |
| `BLOCKHASH(0)` | `0x0000000000000000000000000000000000000000000000000000000000000000` (the only earlier block) |

A contract that depends on time or on the block sees these values and no others.

### Spec examples

Full runnable specs generated from `contracts/out` are stored in
`enclave/parity/fixtures/cases.json` (one per suite) and
`enclave/parity/fixtures/vulnerable-vault-spec.json`. Abbreviated shape:

```json
{
  "version": "3",
  "deployer": "0x00000000000000000000000000000000000000d0",
  "contracts": [
    { "name": "vault", "creationCode": "0x6080604052...", "constructorArgs": "0x" }
  ],
  "accounts": {
    "honest": {
      "address": "0x1000000000000000000000000000000000000001",
      "balance": "10000000000000000000"
    },
    "attacker": {
      "address": "0x2000000000000000000000000000000000000002",
      "balance": "1000000000000000000"
    }
  },
  "setup": [
    { "caller": "honest", "to": "vault", "data": "0xd0e30db0", "value": "10000000000000000000" }
  ],
  "attacker": "attacker",
  "scope": ["vault"],
  "assets": { "native": true, "erc20": [] },
  "clientSuiAddress": "0x000000000000000000000000000000000000000000000000000000000000c11e"
}
```

## 4. Canonical Public Verdict and `verdictHash`

`verdictJson` is serialized without whitespace and with fixed key order, omitting all PoC callers,
targets, calldata, and values:

```json
{"jobId":"7","specHash":"0x...","deliverable":"0x...","pass":true,"assets":[{"asset":"native","scopeLoss":"10000000000000000000","attackerGain":"10000000000000000000"}],"trace":[{"index":0,"phase":"setup","ok":true,"gasUsed":"23871"}],"enclaveEvmAddress":"0x..."}
```

`verdictHash` is `keccak256(utf8Bytes(verdictJson))` (guaranteed non-zero).
Each step in `trace` runs as its own transaction with Osaka EIP-2929 and EIP-2200 gas accounting
(pre-refund execution gas without L1 intrinsic transaction gas).
The EIP-712 `Verdict(uint256 jobId,bytes32 deliverable,bytes32 descriptionHash,bool pass,bytes32 verdictHash)`
signature uses domain `name = "BlindEvaluator"`, `version = "2"`, `chainId`, and `verifyingContract`,
producing 65 bytes `r || s || v` with low `s` and `v` in `{27, 28}`.

## 5. Host Network Hardening (`H-21`)

- `enclave/configure_enclave.sh` requires `OPERATOR_CIDR` to be an explicit IPv4 `/32` CIDR
  (rejecting `0.0.0.0/32` and broader masks), opens only TCP port `22` to `$OPERATOR_CIDR`, and
  does not open ports `3000` or `443` publicly.
- `enclave/expose_enclave.sh` binds `socat` strictly to `127.0.0.1:3000` so the colocated host
  service reaches the enclave over loopback rather than external network interfaces.

## 6. Static Image Config & Deployment Order (§5)

- `enclave/src/nautilus-server/src/apps/blindpoc-evaluator/arc_config.yaml` is compiled into the
  enclave binary (`include_str!`, measured in Nitro PCRs) and fixes `chain_id` (`5042002`),
  `rpc_host` (`rpc.testnet.arc.io`), `escrow_address` (`0x1dcc28e52088280a121a5e4101b6b8a16696caa2`),
  `blind_evaluator_address`, and `bounty_pool_address`.
- `enclave/src/nautilus-server/src/apps/blindpoc-evaluator/allowed_endpoints.yaml` declares
  `rpc.testnet.arc.io` so `configure_enclave.sh` sets up `vsock-proxy` and `/etc/hosts` for
  enclave-terminated TLS HTTPS calls (`eth_call` `getJob`).

Required deployment order before calling `/handover`:

1. Deploy `BlindEvaluator` (v2) and `BountyPool` on Arc Testnet with a temporary admin signer.
2. Set `blind_evaluator_address` and `bounty_pool_address` in `arc_config.yaml` to the deployed Arc addresses, then
   build the Nitro EIF image (`make ENCLAVE_APP=blindpoc-evaluator`).
3. Register the enclave attestation and PCRs on Sui (`blindpoc_spike` / `enclave` Move registry).
4. Call `proposeRotation` to the enclave's attested `evmAddress`, wait 10 minutes, and call
   `applyRotation`.
