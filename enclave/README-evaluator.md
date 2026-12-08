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
- `POST /init_seal_fetch`: creates a one-time ElGamal session and returns `{ requestId, encodedRequest, enclaveSuiAddress }` for Morse `recipient_file::seal_approve_with_prefix` on Sui Testnet.
- `POST /evaluate`: accepts `{ jobId, description, deliverable, specJson, sealRequestId, encryptedPoc, sealResponses, chainId, verifyingContract }`, verifies `keccak256(specJson)` against `description`, decrypts the PoC in memory, verifies `sha256(poc) == deliverable`, executes the EVM runner, and returns `{ verdict, verdictJson, verdictHash, descriptionHash, digest, signature, evmAddress }`.

`/sign_evm` is intentionally not compiled or mounted under `blindpoc-evaluator`.

## 3. `RunSpec` JSON Schema

All `uint256` values (`balance`, `value`) are encoded as canonical decimal strings (`^(?:0|[1-9][0-9]{0,77})$`).
Account names match `^[a-z][a-z0-9_-]{0,31}$`.

| Field | Type | Rules |
|---|---|---|
| `targetCreationCode` | `string` | Non-empty `0x`-prefixed even-length hex creation bytecode |
| `deployer` | `string` | `0x`-prefixed 20-byte EVM address |
| `accounts` | `object` | 1 to 64 entries of `{ address, balance }` keyed by account name |
| `setup` | `array` | 0 to 64 steps of `{ caller, data, value }` executed before the PoC |
| `attacker` | `string` | Key present in `accounts` used to measure `attackerProfit` |

`Poc` plaintext JSON follows v2.1 (`parsePoc`): `{"specHash":"0x<64 lowercase hex>","steps":[{"caller","data","value"}]}`
with 1 to 16 steps, `data` up to 8192 bytes, and `STEP_GAS_LIMIT = 5_000_000`.
After decrypting the Seal ciphertext and checking `sha256(poc) == deliverable`, `/evaluate` enforces
`poc.specHash == specHash` from `description` before parsing the host spec or executing `revm`.

### `VulnerableVault` Spec Example

A full runnable fixture generated from `contracts/out/VulnerableVault.sol/VulnerableVault.json` is
stored in `enclave/parity/fixtures/vulnerable-vault-spec.json`. Abbreviated shape:

```json
{
  "targetCreationCode": "0x6080604052...",
  "deployer": "0x00000000000000000000000000000000000000d0",
  "accounts": {
    "honest": {
      "address": "0x1000000000000000000000000000000000000001",
      "balance": "10000000000000000000"
    },
    "attacker": {
      "address": "0x2000000000000000000000000000000000000002",
      "balance": "1000000000000000000"
    },
    "other": {
      "address": "0x3000000000000000000000000000000000000003",
      "balance": "0"
    }
  },
  "setup": [
    {
      "caller": "honest",
      "data": "0xd0e30db0",
      "value": "10000000000000000000"
    }
  ],
  "attacker": "attacker"
}
```

## 4. Canonical Public Verdict and `verdictHash`

`verdictJson` is serialized without whitespace and with fixed key order, omitting all PoC callers,
calldata, and values:

```json
{"jobId":"7","specHash":"0x...","deliverable":"0x...","pass":true,"targetBalance":"0","totalClaims":"15000000000000000000","attackerProfit":"10000000000000000000","trace":[{"index":0,"phase":"setup","ok":true,"gasUsed":"23871"}],"enclaveEvmAddress":"0x..."}
```

`verdictHash` is `keccak256(utf8Bytes(verdictJson))` (guaranteed non-zero).
Each step in `trace` runs with standard per-transaction Osaka EIP-2929 and EIP-2200 gas
accounting (pre-refund execution gas without L1 intrinsic transaction gas).
The EIP-712 `Verdict(uint256 jobId,bytes32 deliverable,bytes32 descriptionHash,bool pass,bytes32 verdictHash)`
signature uses domain `name = "BlindEvaluator"`, `version = "2"`, `chainId`, and `verifyingContract`,
producing 65 bytes `r || s || v` with low `s` and `v` in `{27, 28}`.

## 5. Host Network Hardening (`H-21`)

- `enclave/configure_enclave.sh` requires `OPERATOR_CIDR` to be an explicit IPv4 `/32` CIDR
  (rejecting `0.0.0.0/32` and broader masks), opens only TCP port `22` to `$OPERATOR_CIDR`, and
  does not open ports `3000` or `443` publicly.
- `enclave/expose_enclave.sh` binds `socat` strictly to `127.0.0.1:3000` so the colocated host
  service reaches the enclave over loopback rather than external network interfaces.
