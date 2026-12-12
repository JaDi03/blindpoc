// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

use core::fmt;
use fastcrypto::encoding::Encoding;
use revm::context::{BlockEnv, CfgEnv, Context, TxEnv};
use revm::context_interface::block::BlobExcessGasAndPrice;
use revm::context_interface::result::{EVMError, ExecutionResult, InvalidTransaction, Output};
use revm::context_interface::{ContextTr, JournalTr};
use revm::database::InMemoryDB;
use revm::database_interface::{Database, DatabaseCommit};
use revm::handler::instructions::InstructionProvider;
use revm::handler::{EvmTr, EvmTrError, FrameResult, FrameTr, Handler, MainnetHandler};
use revm::interpreter::interpreter_action::FrameInit;
use revm::interpreter::InitialAndFloorGas;
use revm::primitives::{
    hardfork::SpecId, ruint::aliases::U512, Address, Bytes, TxKind, B256, KECCAK_EMPTY, U256,
};
use revm::state::{AccountInfo, Bytecode, EvmState};
use revm::{ExecuteEvm, MainBuilder, MainContext};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::str::FromStr;

pub const MAX_STEPS: usize = 16;
pub const MAX_SETUP_STEPS: usize = 64;
pub const STEP_GAS_LIMIT: u64 = 5_000_000;
/// Fixed block environment of every call a run makes: deploys, setup, PoC steps and balance reads.
pub const BLOCK_NUMBER: u64 = 1;
/// 2026-01-01 00:00:00 UTC
pub const BLOCK_TIMESTAMP: u64 = 1_767_225_600;
pub const BLOCK_GAS_LIMIT: u64 = 30_000_000;
pub const BLOCK_BASE_FEE: u64 = 0;
/// Blob base fee when the excess blob gas is zero.
pub const BLOCK_BLOB_BASE_FEE: u128 = 1;
pub const BLOCK_PREV_RANDAO: B256 = B256::ZERO;
pub const BLOCK_COINBASE: Address = Address::ZERO;
pub const BLOCK_CHAIN_ID: u64 = 1;
/// Hash BLOCKHASH returns for the block before the fixed one.
pub const BLOCK_PREVIOUS_HASH: B256 = B256::ZERO;
pub const MAX_DATA_BYTES: usize = 8 * 1024;
/// Creation code a PoC step may deploy (EIP-170 runtime size).
pub const MAX_CREATE_DATA_BYTES: usize = 24 * 1024;
pub const MAX_SPEC_BYTES: usize = 256 * 1024;
pub const MAX_CONTRACTS: usize = 8;
pub const MAX_ACCOUNTS: usize = 64;
pub const MAX_ERC20_ASSETS: usize = 8;
pub const SPEC_VERSION: &str = "3";
/// `to` value of a step that deploys its `data` as a new attacker contract.
pub const CREATE_TARGET: &str = "new";
/// Asset label of the chain's native balance in results and verdicts.
pub const NATIVE_ASSET: &str = "native";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerError(pub String);

impl fmt::Display for RunnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RunnerError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedAmount {
    pub negative: bool,
    pub magnitude: U512,
}

impl SignedAmount {
    /// `after - before`; sums of several uint256 balances need more than 256 bits.
    pub fn diff(after: U512, before: U512) -> Self {
        if after >= before {
            Self {
                negative: false,
                magnitude: after - before,
            }
        } else {
            Self {
                negative: true,
                magnitude: before - after,
            }
        }
    }
}

impl SignedAmount {
    /// The smaller of two amounts; a negative amount is always strictly below zero here.
    pub fn smaller(self, other: Self) -> Self {
        let other_is_smaller = match (self.negative, other.negative) {
            (false, false) => other.magnitude < self.magnitude,
            (true, true) => other.magnitude > self.magnitude,
            (true, false) => false,
            (false, true) => true,
        };
        if other_is_smaller {
            other
        } else {
            self
        }
    }

    /// True when the amount is strictly above zero.
    pub fn is_positive(&self) -> bool {
        !self.negative && !self.magnitude.is_zero()
    }
}

impl fmt::Display for SignedAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negative && !self.magnitude.is_zero() {
            write!(f, "-{}", self.magnitude)
        } else {
            write!(f, "{}", self.magnitude)
        }
    }
}

/// One call or deployment. `to` is a spec contract name, `"new"`, or a lowercase address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocStep {
    pub caller: String,
    pub to: String,
    pub data: Bytes,
    pub value: U256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Poc {
    pub spec_hash: [u8; 32],
    pub steps: Vec<PocStep>,
}

/// Names a step may use: who may sign and which spec contracts it may call by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepNames {
    pub callers: Vec<String>,
    pub contracts: Vec<String>,
}

/// A contract the deployer creates, in spec order, from `creation_code ++ constructor_args`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecContract {
    pub name: String,
    pub creation_code: Bytes,
    pub constructor_args: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecAccount {
    pub address: Address,
    pub balance: U256,
}

/// Assets whose loss from the scope counts: the native balance and listed ERC-20 contracts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecAssets {
    pub native: bool,
    pub erc20: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSpec {
    pub deployer: Address,
    pub contracts: Vec<SpecContract>,
    pub accounts: BTreeMap<String, SpecAccount>,
    pub setup: Vec<PocStep>,
    pub attacker: String,
    pub scope: Vec<String>,
    pub assets: SpecAssets,
    pub client_sui_address: String,
}

impl RunSpec {
    pub fn step_names(&self) -> StepNames {
        StepNames {
            callers: self.accounts.keys().cloned().collect(),
            contracts: self.contracts.iter().map(|c| c.name.clone()).collect(),
        }
    }

    /// Names a PoC may use: only the attacker signs.
    pub fn poc_names(&self) -> StepNames {
        StepNames {
            callers: vec![self.attacker.clone()],
            contracts: self.contracts.iter().map(|c| c.name.clone()).collect(),
        }
    }
}

/// Addresses the deployer gives each spec contract: CREATE with nonce 0, 1, ...
pub fn spec_contract_addresses(deployer: Address, count: usize) -> Vec<Address> {
    (0..count).map(|i| deployer.create(i as u64)).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StepPhase {
    Setup,
    Poc,
}

impl StepPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Poc => "poc",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepTrace {
    pub index: usize,
    pub phase: StepPhase,
    pub caller: String,
    pub ok: bool,
    pub gas_used: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetOutcome {
    pub asset: String,
    /// What the scope contracts lost; negative when they gained.
    pub scope_loss: SignedAmount,
    /// What the attacker and the contracts it deployed gained: the smaller of the change since
    /// before setup and the change since after setup. Negative when they lost.
    pub attacker_gain: SignedAmount,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunResult {
    /// True when the attacker lost nothing in any listed asset and, in some asset, the scope lost
    /// and the attacker gained.
    pub broken: bool,
    pub assets: Vec<AssetOutcome>,
    pub trace: Vec<StepTrace>,
}

/// Custom handler matching `@ethereumjs/evm`'s `evm.runCall`:
/// omits L1 intrinsic transaction gas (`21000 + calldata`) so the frame starts
/// with the full `STEP_GAS_LIMIT`.
#[derive(Debug, Clone)]
struct RunCallHandler<EVM, ERROR, FRAME> {
    _phantom: core::marker::PhantomData<(EVM, ERROR, FRAME)>,
}

impl<EVM, ERROR, FRAME> Default for RunCallHandler<EVM, ERROR, FRAME> {
    fn default() -> Self {
        Self {
            _phantom: core::marker::PhantomData,
        }
    }
}

impl<EVM, ERROR, FRAME> Handler for RunCallHandler<EVM, ERROR, FRAME>
where
    EVM: EvmTr<Context: ContextTr<Journal: JournalTr<State = EvmState>>, Frame = FRAME>,
    ERROR: EvmTrError<EVM>,
    FRAME: FrameTr<FrameResult = FrameResult, FrameInit = FrameInit>,
{
    type Evm = EVM;
    type Error = ERROR;
    type HaltReason = <MainnetHandler<EVM, ERROR, FRAME> as Handler>::HaltReason;

    fn validate_initial_tx_gas(
        &self,
        _evm: &mut Self::Evm,
    ) -> Result<InitialAndFloorGas, Self::Error> {
        Ok(InitialAndFloorGas::new(0, 0))
    }
}

fn is_valid_account_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

#[allow(clippy::manual_is_multiple_of)]
fn parse_hex_bytes(s: &str, max_bytes: usize, label: &str) -> Result<Bytes, RunnerError> {
    let hex_part = s
        .strip_prefix("0x")
        .ok_or_else(|| RunnerError(format!("{label} must be 0x-prefixed hex")))?;
    if hex_part.len() % 2 != 0 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RunnerError(format!("{label} must be even-length hex")));
    }
    if hex_part.len() / 2 > max_bytes {
        return Err(RunnerError(format!(
            "{label} exceeds maximum of {max_bytes} bytes"
        )));
    }
    let decoded = fastcrypto::encoding::Hex::decode(hex_part)
        .map_err(|_| RunnerError(format!("{label} has invalid hex")))?;
    Ok(Bytes::from(decoded))
}

fn parse_decimal_u256(s: &str, label: &str) -> Result<U256, RunnerError> {
    if s.is_empty() || s.len() > 78 {
        return Err(RunnerError(format!("{label} must be a decimal string")));
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RunnerError(format!("{label} must be a decimal string")));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(RunnerError(format!("{label} must not have leading zeros")));
    }
    U256::from_str_radix(s, 10).map_err(|_| RunnerError(format!("{label} overflows uint256")))
}

fn parse_address(s: &str, label: &str) -> Result<Address, RunnerError> {
    let hex_part = s
        .strip_prefix("0x")
        .ok_or_else(|| RunnerError(format!("bad {label}")))?;
    if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RunnerError(format!("bad {label}")));
    }
    Address::from_str(s).map_err(|_| RunnerError(format!("bad {label}")))
}

pub fn parse_sui_address_lowercase(s: &str, label: &str) -> Result<String, RunnerError> {
    let hex_part = s
        .strip_prefix("0x")
        .ok_or_else(|| RunnerError(format!("bad {label}")))?;
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || hex_part.bytes().all(|b| b == b'0')
    {
        return Err(RunnerError(format!("bad {label}")));
    }
    Ok(s.to_string())
}

fn is_lower_address(s: &str) -> bool {
    s.strip_prefix("0x")
        .is_some_and(|h| h.len() == 40 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Checks one step against the allowed names; `allow_create` is false for setup steps.
fn check_step(
    step: &PocStep,
    at: &str,
    names: &StepNames,
    allow_create: bool,
) -> Result<(), RunnerError> {
    if !names.callers.iter().any(|c| c == &step.caller) {
        return Err(RunnerError(format!("{at} caller is not allowed")));
    }
    let creates = step.to == CREATE_TARGET;
    if creates && !allow_create {
        return Err(RunnerError(format!("{at} cannot deploy contracts")));
    }
    if !creates && !names.contracts.iter().any(|c| c == &step.to) && !is_lower_address(&step.to) {
        return Err(RunnerError(format!("{at} target is unknown")));
    }
    let cap = if creates {
        MAX_CREATE_DATA_BYTES
    } else {
        MAX_DATA_BYTES
    };
    if step.data.len() > cap {
        return Err(RunnerError(format!(
            "{at} data must be hex up to {cap} bytes"
        )));
    }
    if creates && step.data.is_empty() {
        return Err(RunnerError(format!("{at} creation code is empty")));
    }
    Ok(())
}

fn parse_step(
    raw: &Value,
    at: &str,
    names: &StepNames,
    allow_create: bool,
) -> Result<PocStep, RunnerError> {
    let obj = raw
        .as_object()
        .ok_or_else(|| RunnerError(format!("{at} must be an object")))?;
    for k in obj.keys() {
        if k != "caller" && k != "to" && k != "data" && k != "value" {
            return Err(RunnerError(format!("{at} has unknown fields")));
        }
    }
    let caller = obj
        .get("caller")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError(format!("{at} caller is not allowed")))?;
    let to = obj
        .get("to")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError(format!("{at} target is unknown")))?;
    let data_str = obj
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError(format!("{at} data must be hex")))?;
    let cap = if to == CREATE_TARGET {
        MAX_CREATE_DATA_BYTES
    } else {
        MAX_DATA_BYTES
    };
    let data = parse_hex_bytes(data_str, cap, &format!("{at} data"))?;
    let value_str = obj
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError(format!("{at} value must be a decimal string")))?;
    let value = parse_decimal_u256(value_str, &format!("{at} value"))?;

    let step = PocStep {
        caller: caller.to_string(),
        to: to.to_string(),
        data,
        value,
    };
    check_step(&step, at, names, allow_create)?;
    Ok(step)
}

fn parse_lowercase_spec_hash(s: &str) -> Result<[u8; 32], RunnerError> {
    let hex_digits = s
        .strip_prefix("0x")
        .ok_or_else(|| RunnerError("poc specHash must be 0x-prefixed".to_string()))?;
    if hex_digits.len() != 64
        || !hex_digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(RunnerError(
            "poc specHash must be 64 lowercase hex chars".to_string(),
        ));
    }
    let bytes = fastcrypto::encoding::Hex::decode(hex_digits)
        .map_err(|_| RunnerError("poc specHash has invalid hex".to_string()))?;
    bytes
        .try_into()
        .map_err(|_| RunnerError("poc specHash must be 32 bytes".to_string()))
}

fn parse_poc_root_and_spec_hash(
    value: &Value,
    expected_spec_hash: Option<[u8; 32]>,
) -> Result<([u8; 32], &Value), RunnerError> {
    let obj = value
        .as_object()
        .ok_or_else(|| RunnerError("poc must be an object".to_string()))?;
    if obj.len() != 3
        || !obj.contains_key("specHash")
        || !obj.contains_key("salt")
        || !obj.contains_key("steps")
    {
        return Err(RunnerError(
            "poc accepts only the fields specHash, salt and steps".to_string(),
        ));
    }
    let spec_hash_str = obj
        .get("specHash")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError("poc specHash must be a hex string".to_string()))?;
    let spec_hash = parse_lowercase_spec_hash(spec_hash_str)?;
    // the salt keeps the public deliverable from confirming a guessed PoC; it is checked, not used
    let salt_ok = obj.get("salt").and_then(Value::as_str).is_some_and(|salt| {
        salt.strip_prefix("0x").is_some_and(|hex| {
            hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    });
    if !salt_ok {
        return Err(RunnerError(
            "poc salt must be 0x plus 64 lowercase hex chars".to_string(),
        ));
    }
    if let Some(expected) = expected_spec_hash {
        if spec_hash != expected {
            return Err(RunnerError(
                "PoC specHash does not match description specHash".to_string(),
            ));
        }
    }
    let steps_val = obj
        .get("steps")
        .ok_or_else(|| RunnerError("steps must be an array".to_string()))?;
    Ok((spec_hash, steps_val))
}

/// Check PoC v3 root structure and `specHash` commitment before parsing host spec or callers.
pub fn verify_poc_spec_hash(
    raw_json: &[u8],
    expected_spec_hash: [u8; 32],
) -> Result<(), RunnerError> {
    let value: Value = serde_json::from_slice(raw_json)
        .map_err(|_| RunnerError("poc must be valid JSON".to_string()))?;
    let _ = parse_poc_root_and_spec_hash(&value, Some(expected_spec_hash))?;
    Ok(())
}

/// Parse untrusted PoC v3 JSON with strict schema and step validation.
pub fn parse_poc(raw_json: &[u8], names: &StepNames) -> Result<Poc, RunnerError> {
    let value: Value = serde_json::from_slice(raw_json)
        .map_err(|_| RunnerError("poc must be valid JSON".to_string()))?;
    parse_poc_value_with_expected(&value, None, names)
}

/// Parse untrusted PoC v3 JSON and require `poc.specHash == expected_spec_hash` before reading steps.
pub fn parse_poc_for_spec(
    raw_json: &[u8],
    expected_spec_hash: [u8; 32],
    names: &StepNames,
) -> Result<Poc, RunnerError> {
    let value: Value = serde_json::from_slice(raw_json)
        .map_err(|_| RunnerError("poc must be valid JSON".to_string()))?;
    parse_poc_value_with_expected(&value, Some(expected_spec_hash), names)
}

pub fn parse_poc_value(value: &Value, names: &StepNames) -> Result<Poc, RunnerError> {
    parse_poc_value_with_expected(value, None, names)
}

fn parse_poc_value_with_expected(
    value: &Value,
    expected_spec_hash: Option<[u8; 32]>,
    names: &StepNames,
) -> Result<Poc, RunnerError> {
    let (spec_hash, steps_val) = parse_poc_root_and_spec_hash(value, expected_spec_hash)?;
    let steps_arr = steps_val
        .as_array()
        .ok_or_else(|| RunnerError("steps must be an array".to_string()))?;
    if steps_arr.is_empty() || steps_arr.len() > MAX_STEPS {
        return Err(RunnerError(format!(
            "steps must have 1 to {MAX_STEPS} items"
        )));
    }
    let mut steps = Vec::with_capacity(steps_arr.len());
    for (i, item) in steps_arr.iter().enumerate() {
        steps.push(parse_step(item, &format!("step {i}"), names, true)?);
    }
    Ok(Poc { spec_hash, steps })
}

fn assert_unique_names<'a>(
    names: impl Iterator<Item = &'a String>,
    label: &str,
) -> Result<(), RunnerError> {
    let mut seen = std::collections::BTreeSet::new();
    for name in names {
        if !seen.insert(name) {
            return Err(RunnerError(format!("{label} names must be unique")));
        }
    }
    Ok(())
}

/// Checks a spec built in code; `parse_spec` runs the same checks on untrusted JSON.
pub fn check_spec(spec: &RunSpec) -> Result<(), RunnerError> {
    if spec.contracts.is_empty() || spec.contracts.len() > MAX_CONTRACTS {
        return Err(RunnerError(format!(
            "contracts must have 1 to {MAX_CONTRACTS} entries"
        )));
    }
    assert_unique_names(spec.contracts.iter().map(|c| &c.name), "contract")?;
    for c in &spec.contracts {
        if !is_valid_account_name(&c.name) || c.name == CREATE_TARGET {
            return Err(RunnerError(format!("bad contract name {}", c.name)));
        }
        if c.creation_code.is_empty() {
            return Err(RunnerError(format!(
                "contract {} creation code must be non-empty hex",
                c.name
            )));
        }
    }

    if spec.accounts.is_empty() || spec.accounts.len() > MAX_ACCOUNTS {
        return Err(RunnerError(format!(
            "accounts must have 1 to {MAX_ACCOUNTS} entries"
        )));
    }
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(spec.deployer);
    seen.extend(spec_contract_addresses(spec.deployer, spec.contracts.len()));
    for (name, account) in &spec.accounts {
        if !is_valid_account_name(name) || spec.contracts.iter().any(|c| &c.name == name) {
            return Err(RunnerError(format!("bad account {name}")));
        }
        if !seen.insert(account.address) {
            return Err(RunnerError(format!("account {name} address is not unique")));
        }
    }

    if spec.setup.len() > MAX_SETUP_STEPS {
        return Err(RunnerError(format!(
            "setup cannot exceed {MAX_SETUP_STEPS} steps"
        )));
    }
    let names = spec.step_names();
    for (i, step) in spec.setup.iter().enumerate() {
        check_step(step, &format!("setup step {i}"), &names, false)?;
    }
    if !spec.accounts.contains_key(&spec.attacker) {
        return Err(RunnerError("attacker is not an account".to_string()));
    }

    if spec.scope.is_empty() || spec.scope.len() > MAX_CONTRACTS {
        return Err(RunnerError(format!(
            "scope must have 1 to {MAX_CONTRACTS} contracts"
        )));
    }
    assert_unique_names(spec.scope.iter(), "scope")?;
    for name in &spec.scope {
        if !names.contracts.contains(name) {
            return Err(RunnerError(format!("scope contract {name} is unknown")));
        }
    }
    if spec.assets.erc20.len() > MAX_ERC20_ASSETS {
        return Err(RunnerError(format!(
            "assets cannot list more than {MAX_ERC20_ASSETS} tokens"
        )));
    }
    assert_unique_names(spec.assets.erc20.iter(), "asset")?;
    for name in &spec.assets.erc20 {
        if !names.contracts.contains(name) {
            return Err(RunnerError(format!("asset {name} is unknown")));
        }
    }
    if !spec.assets.native && spec.assets.erc20.is_empty() {
        return Err(RunnerError(
            "assets must list at least one asset".to_string(),
        ));
    }
    parse_sui_address_lowercase(&spec.client_sui_address, "clientSuiAddress")?;
    Ok(())
}

fn only_keys(
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
    label: &str,
) -> Result<(), RunnerError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(RunnerError(format!("{label} has unknown field {k}")));
        }
    }
    Ok(())
}

fn parse_name_list(raw: Option<&Value>, label: &str) -> Result<Vec<String>, RunnerError> {
    let err = || RunnerError(format!("{label} must be a list of names"));
    raw.and_then(Value::as_array)
        .ok_or_else(err)?
        .iter()
        .map(|v| v.as_str().map(str::to_string).ok_or_else(err))
        .collect()
}

/// Parse a RunSpec v3 JSON document matching the TS `RunSpec` schema (bigints as decimal strings).
pub fn parse_spec(raw_json: &[u8]) -> Result<RunSpec, RunnerError> {
    if raw_json.len() > MAX_SPEC_BYTES {
        return Err(RunnerError(format!(
            "spec exceeds maximum of {MAX_SPEC_BYTES} bytes"
        )));
    }
    let value: Value = serde_json::from_slice(raw_json)
        .map_err(|_| RunnerError("spec must be valid JSON".to_string()))?;
    let obj = value
        .as_object()
        .ok_or_else(|| RunnerError("spec must be an object".to_string()))?;
    only_keys(
        obj,
        &[
            "version",
            "deployer",
            "contracts",
            "accounts",
            "setup",
            "attacker",
            "scope",
            "assets",
            "clientSuiAddress",
        ],
        "spec",
    )?;
    if obj.get("version").and_then(Value::as_str) != Some(SPEC_VERSION) {
        return Err(RunnerError(format!(
            "spec version must be \"{SPEC_VERSION}\""
        )));
    }

    let deployer_str = obj
        .get("deployer")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError("bad deployer".to_string()))?;
    let deployer = parse_address(deployer_str, "deployer")?;

    let contracts_arr = obj
        .get("contracts")
        .and_then(Value::as_array)
        .ok_or_else(|| RunnerError("contracts must be an array".to_string()))?;
    if contracts_arr.is_empty() || contracts_arr.len() > MAX_CONTRACTS {
        return Err(RunnerError(format!(
            "contracts must have 1 to {MAX_CONTRACTS} entries"
        )));
    }
    let mut contracts = Vec::with_capacity(contracts_arr.len());
    for (i, raw) in contracts_arr.iter().enumerate() {
        let c = raw
            .as_object()
            .ok_or_else(|| RunnerError(format!("contract {i} must be an object")))?;
        only_keys(
            c,
            &["name", "creationCode", "constructorArgs"],
            &format!("contract {i}"),
        )?;
        let field = |key: &str| {
            c.get(key).and_then(Value::as_str).ok_or_else(|| {
                RunnerError(format!(
                    "contract {i} must have name, creationCode and constructorArgs"
                ))
            })
        };
        let name = field("name")?;
        let creation_code = parse_hex_bytes(
            field("creationCode")?,
            MAX_SPEC_BYTES,
            &format!("contract {name} creation code"),
        )?;
        let constructor_args = parse_hex_bytes(
            field("constructorArgs")?,
            MAX_SPEC_BYTES,
            &format!("contract {name} constructor args"),
        )?;
        contracts.push(SpecContract {
            name: name.to_string(),
            creation_code,
            constructor_args,
        });
    }

    let accounts_obj = obj
        .get("accounts")
        .and_then(Value::as_object)
        .ok_or_else(|| RunnerError("accounts must be an object".to_string()))?;
    if accounts_obj.is_empty() || accounts_obj.len() > MAX_ACCOUNTS {
        return Err(RunnerError(format!(
            "accounts must have 1 to {MAX_ACCOUNTS} entries"
        )));
    }

    let mut accounts = BTreeMap::new();
    for (name, acc_val) in accounts_obj {
        if !is_valid_account_name(name) {
            return Err(RunnerError(format!("bad account {name}")));
        }
        let acc_obj = acc_val
            .as_object()
            .ok_or_else(|| RunnerError(format!("bad account {name}")))?;
        for k in acc_obj.keys() {
            if k != "address" && k != "balance" {
                return Err(RunnerError(format!("bad account {name}")));
            }
        }
        let addr_str = acc_obj
            .get("address")
            .and_then(Value::as_str)
            .ok_or_else(|| RunnerError(format!("bad account {name}")))?;
        let address = parse_address(addr_str, &format!("account {name}"))?;
        let bal_str = acc_obj
            .get("balance")
            .and_then(Value::as_str)
            .ok_or_else(|| RunnerError(format!("bad account {name}")))?;
        let balance = parse_decimal_u256(bal_str, &format!("account {name} balance"))?;
        accounts.insert(name.clone(), SpecAccount { address, balance });
    }

    let names = StepNames {
        callers: accounts.keys().cloned().collect(),
        contracts: contracts.iter().map(|c| c.name.clone()).collect(),
    };
    let setup_arr = obj
        .get("setup")
        .and_then(Value::as_array)
        .ok_or_else(|| RunnerError("setup must be an array".to_string()))?;
    if setup_arr.len() > MAX_SETUP_STEPS {
        return Err(RunnerError(format!(
            "setup cannot exceed {MAX_SETUP_STEPS} steps"
        )));
    }
    let mut setup = Vec::with_capacity(setup_arr.len());
    for (i, item) in setup_arr.iter().enumerate() {
        setup.push(parse_step(item, &format!("setup step {i}"), &names, false)?);
    }

    let attacker = obj
        .get("attacker")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError("attacker is not an account".to_string()))?
        .to_string();
    if !accounts.contains_key(&attacker) {
        return Err(RunnerError("attacker is not an account".to_string()));
    }

    let scope = parse_name_list(obj.get("scope"), "scope")?;
    let assets_obj = obj
        .get("assets")
        .and_then(Value::as_object)
        .ok_or_else(|| RunnerError("assets must be an object".to_string()))?;
    only_keys(assets_obj, &["native", "erc20"], "assets")?;
    let native = assets_obj
        .get("native")
        .and_then(Value::as_bool)
        .ok_or_else(|| RunnerError("assets native must be true or false".to_string()))?;
    let erc20 = parse_name_list(assets_obj.get("erc20"), "assets erc20")?;

    let client_sui_raw = obj
        .get("clientSuiAddress")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError("bad clientSuiAddress".to_string()))?;
    let client_sui_address = parse_sui_address_lowercase(client_sui_raw, "clientSuiAddress")?;

    let spec = RunSpec {
        deployer,
        contracts,
        accounts,
        setup,
        attacker,
        scope,
        assets: SpecAssets { native, erc20 },
        client_sui_address,
    };
    check_spec(&spec)?;
    Ok(spec)
}

fn configure_osaka_cfg(cfg: &mut CfgEnv) {
    cfg.set_spec_and_mainnet_gas_params(SpecId::OSAKA);
    cfg.disable_base_fee = true;
    cfg.chain_id = BLOCK_CHAIN_ID;
    cfg.disable_eip3607 = true;
    cfg.disable_eip7623 = true;
    cfg.disable_nonce_check = true;
    cfg.disable_balance_check = false;
}

fn configure_fixed_block(block: &mut BlockEnv) {
    block.number = U256::from(BLOCK_NUMBER);
    block.beneficiary = BLOCK_COINBASE;
    block.timestamp = U256::from(BLOCK_TIMESTAMP);
    block.gas_limit = BLOCK_GAS_LIMIT;
    block.basefee = BLOCK_BASE_FEE;
    block.difficulty = U256::ZERO;
    block.prevrandao = Some(BLOCK_PREV_RANDAO);
    block.blob_excess_gas_and_price = Some(BlobExcessGasAndPrice {
        excess_blob_gas: 0,
        blob_gasprice: BLOCK_BLOB_BASE_FEE,
    });
    block.slot_num = 0;
}

fn run_call_tx<CTX, INSP, INST, PRECOMPILES, FRAME>(
    evm: &mut revm::context::Evm<CTX, INSP, INST, PRECOMPILES, FRAME>,
    tx: TxEnv,
    commit_state: bool,
) -> Result<ExecutionResult, RunnerError>
where
    CTX: ContextTr<Journal: JournalTr<State = EvmState>, Db: Database + DatabaseCommit, Tx = TxEnv>
        + revm::context::ContextSetters,
    INST: InstructionProvider<Context = CTX>,
    PRECOMPILES: revm::handler::PrecompileProvider<CTX>,
    FRAME: FrameTr<FrameResult = FrameResult, FrameInit = FrameInit>,
    revm::context::Evm<CTX, INSP, INST, PRECOMPILES, FRAME>:
        EvmTr<Context = CTX, Frame = FRAME> + ExecuteEvm<State = EvmState>,
{
    evm.ctx.set_tx(tx);
    let mut handler = RunCallHandler::<
        revm::context::Evm<CTX, INSP, INST, PRECOMPILES, FRAME>,
        EVMError<<CTX::Db as Database>::Error, InvalidTransaction>,
        FRAME,
    >::default();
    let res = handler.run(evm);
    let state = evm.finalize();
    match res {
        Ok(exec_res) => {
            if commit_state {
                evm.ctx.journal_mut().db_mut().commit(state);
            }
            Ok(exec_res)
        }
        Err(EVMError::Transaction(InvalidTransaction::LackOfFundForMaxFee { .. })) => {
            // Match `@ethereumjs/evm` `runCall`: insufficient balance fails the call with 0 gas.
            Ok(ExecutionResult::Revert {
                gas: revm::context_interface::result::ResultGas::default(),
                logs: Vec::new(),
                output: Bytes::new(),
            })
        }
        Err(_) => Err(RunnerError("EVM execution failed".to_string())),
    }
}

type MainEvm = revm::handler::MainnetEvm<revm::handler::MainnetContext<InMemoryDB>>;

fn account_balance(db: &mut InMemoryDB, addr: Address) -> Result<U256, RunnerError> {
    let info = db
        .basic(addr)
        .map_err(|_| RunnerError("DB error reading account".to_string()))?;
    Ok(info.map(|a| a.balance).unwrap_or(U256::ZERO))
}

/// Fixes an account's nonce so the CREATE address of its next deployment is known in advance.
fn set_nonce(db: &mut InMemoryDB, addr: Address, nonce: u64) -> Result<(), RunnerError> {
    let mut info = db
        .basic(addr)
        .map_err(|_| RunnerError("DB error reading account".to_string()))?
        .unwrap_or_default();
    info.nonce = nonce;
    db.insert_account_info(addr, info);
    Ok(())
}

fn encode_balance_of(account: Address) -> Bytes {
    // Selector for `balanceOf(address)` = 0x70a08231
    let mut calldata = [0u8; 36];
    calldata[0..4].copy_from_slice(&[0x70, 0xa0, 0x82, 0x31]);
    calldata[16..36].copy_from_slice(account.as_slice());
    Bytes::copy_from_slice(&calldata)
}

fn run_tx(
    evm: &mut MainEvm,
    caller: Address,
    kind: TxKind,
    data: Bytes,
    value: U256,
    commit_state: bool,
) -> Result<ExecutionResult, RunnerError> {
    let tx = TxEnv::builder()
        .caller(caller)
        .kind(kind)
        .data(data)
        .value(value)
        .gas_limit(STEP_GAS_LIMIT)
        .gas_price(0)
        .build()
        .map_err(|_| RunnerError("invalid transaction".to_string()))?;
    run_call_tx(evm, tx, commit_state)
}

/// ERC-20 `balanceOf`, called by the deployer; its state changes are thrown away so measuring
/// never alters the run.
fn token_balance(
    evm: &mut MainEvm,
    deployer: Address,
    token: Address,
    holder: Address,
) -> Result<U256, RunnerError> {
    let res = run_tx(
        evm,
        deployer,
        TxKind::Call(token),
        encode_balance_of(holder),
        U256::ZERO,
        false,
    )?;
    match res {
        ExecutionResult::Success {
            output: Output::Call(data),
            ..
        } if data.len() == 32 => Ok(U256::from_be_slice(&data)),
        _ => Err(RunnerError("asset has no working balanceOf".to_string())),
    }
}

fn to_u512(value: U256) -> U512 {
    U512::from_be_slice(&value.to_be_bytes::<32>())
}

/// Where one measured asset lives: the chain's native balance or an ERC-20 contract.
enum AssetSource {
    Native,
    Token(Address),
}

struct Measure {
    deployer: Address,
}

impl Measure {
    fn balance(
        &self,
        evm: &mut MainEvm,
        source: &AssetSource,
        holder: Address,
    ) -> Result<U256, RunnerError> {
        match source {
            AssetSource::Native => account_balance(evm.ctx.journal_mut().db_mut(), holder),
            AssetSource::Token(token) => token_balance(evm, self.deployer, *token, holder),
        }
    }

    fn sum(
        &self,
        evm: &mut MainEvm,
        source: &AssetSource,
        holders: &[Address],
    ) -> Result<U512, RunnerError> {
        let mut total = U512::ZERO;
        for holder in holders {
            total += to_u512(self.balance(evm, source, *holder)?);
        }
        Ok(total)
    }
}

struct StepRunner<'a> {
    spec: &'a RunSpec,
    contract_address: BTreeMap<&'a str, Address>,
    poc_contracts: Vec<Address>,
    trace: Vec<StepTrace>,
}

impl StepRunner<'_> {
    fn run(
        &mut self,
        evm: &mut MainEvm,
        step: &PocStep,
        index: usize,
        phase: StepPhase,
    ) -> Result<(), RunnerError> {
        let caller = self
            .spec
            .accounts
            .get(&step.caller)
            .ok_or_else(|| RunnerError(format!("unknown caller {}", step.caller)))?
            .address;
        let creates = step.to == CREATE_TARGET;
        let kind = if creates {
            set_nonce(
                evm.ctx.journal_mut().db_mut(),
                caller,
                self.poc_contracts.len() as u64,
            )?;
            TxKind::Create
        } else {
            let target = match self.contract_address.get(step.to.as_str()) {
                Some(address) => *address,
                None => Address::from_str(&step.to)
                    .map_err(|_| RunnerError(format!("step {index} target is unknown")))?,
            };
            TxKind::Call(target)
        };
        let res = run_tx(evm, caller, kind, step.data.clone(), step.value, true)?;
        let ok = res.is_success();
        if creates {
            let expected = caller.create(self.poc_contracts.len() as u64);
            // the address slot is used even when the deployment fails, so later addresses stay fixed
            self.poc_contracts.push(expected);
            if let ExecutionResult::Success {
                output: Output::Create(_, created),
                ..
            } = &res
            {
                if *created != Some(expected) {
                    return Err(RunnerError(format!(
                        "step {index} deployed at an unexpected address"
                    )));
                }
            }
        }
        self.trace.push(StepTrace {
            index,
            phase,
            caller: step.caller.clone(),
            ok,
            gas_used: res.gas().spent(),
        });
        Ok(())
    }
}

/// Run the PoC against an isolated in-memory Osaka EVM instance and report, per listed asset,
/// what the scope lost and what the attacker gained, in the fixed block environment.
pub fn run_poc(spec: &RunSpec, poc: &Poc) -> Result<RunResult, RunnerError> {
    check_spec(spec)?;
    let attacker_address = spec
        .accounts
        .get(&spec.attacker)
        .ok_or_else(|| RunnerError("attacker is not an account".to_string()))?
        .address;
    if poc.steps.is_empty() || poc.steps.len() > MAX_STEPS {
        return Err(RunnerError(format!(
            "steps must have 1 to {MAX_STEPS} items"
        )));
    }
    let poc_names = spec.poc_names();
    for (i, step) in poc.steps.iter().enumerate() {
        check_step(step, &format!("step {i}"), &poc_names, true)?;
    }

    let mut db = InMemoryDB::default();
    // the only block BLOCKHASH can see is the one before the fixed block, and its hash is zero
    db.cache
        .block_hashes
        .insert(U256::from(BLOCK_NUMBER - 1), BLOCK_PREVIOUS_HASH);
    for acc in spec.accounts.values() {
        db.insert_account_info(
            acc.address,
            AccountInfo::new(acc.balance, 0, KECCAK_EMPTY, Bytecode::new()),
        );
    }
    db.insert_account_info(
        spec.deployer,
        AccountInfo::new(U256::ZERO, 0, KECCAK_EMPTY, Bytecode::new()),
    );

    let ctx = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(configure_osaka_cfg)
        .modify_block_chained(configure_fixed_block);
    let mut evm: MainEvm = ctx.build_mainnet();

    let addresses = spec_contract_addresses(spec.deployer, spec.contracts.len());
    for (i, contract) in spec.contracts.iter().enumerate() {
        set_nonce(evm.ctx.journal_mut().db_mut(), spec.deployer, i as u64)?;
        let mut code = contract.creation_code.to_vec();
        code.extend_from_slice(&contract.constructor_args);
        let res = run_tx(
            &mut evm,
            spec.deployer,
            TxKind::Create,
            Bytes::from(code),
            U256::ZERO,
            true,
        )?;
        let deployed = matches!(
            &res,
            ExecutionResult::Success { output: Output::Create(_, Some(addr)), .. }
                if *addr == addresses[i]
        );
        if !deployed {
            return Err(RunnerError(format!(
                "contract {} deployment failed",
                contract.name
            )));
        }
    }

    let contract_address: BTreeMap<&str, Address> = spec
        .contracts
        .iter()
        .map(|c| c.name.as_str())
        .zip(addresses.iter().copied())
        .collect();
    let address_of = |name: &str| -> Result<Address, RunnerError> {
        contract_address
            .get(name)
            .copied()
            .ok_or_else(|| RunnerError(format!("contract {name} is unknown")))
    };
    let measure = Measure {
        deployer: spec.deployer,
    };
    let mut assets: Vec<(String, AssetSource)> = Vec::new();
    if spec.assets.native {
        assets.push((NATIVE_ASSET.to_string(), AssetSource::Native));
    }
    for name in &spec.assets.erc20 {
        assets.push((name.clone(), AssetSource::Token(address_of(name)?)));
    }
    let scope_addresses = spec
        .scope
        .iter()
        .map(|name| address_of(name))
        .collect::<Result<Vec<_>, _>>()?;

    let mut origin = Vec::with_capacity(assets.len());
    for (_, source) in &assets {
        origin.push(measure.sum(&mut evm, source, &[attacker_address])?);
    }

    let mut runner = StepRunner {
        spec,
        contract_address: contract_address.clone(),
        poc_contracts: Vec::new(),
        trace: Vec::with_capacity(spec.setup.len() + poc.steps.len()),
    };
    for (i, step) in spec.setup.iter().enumerate() {
        runner.run(&mut evm, step, i, StepPhase::Setup)?;
    }

    let mut before = Vec::with_capacity(assets.len());
    for (_, source) in &assets {
        let scope = measure.sum(&mut evm, source, &scope_addresses)?;
        let attacker = measure.sum(&mut evm, source, &[attacker_address])?;
        before.push((scope, attacker));
    }

    for (i, step) in poc.steps.iter().enumerate() {
        runner.run(&mut evm, step, i, StepPhase::Poc)?;
    }

    let mut holders = vec![attacker_address];
    holders.extend(runner.poc_contracts.iter().copied());
    let mut outcomes = Vec::with_capacity(assets.len());
    for (((name, source), (scope_before, attacker_before)), attacker_origin) in
        assets.iter().zip(before).zip(origin)
    {
        let scope_after = measure.sum(&mut evm, source, &scope_addresses)?;
        let attacker_after = measure.sum(&mut evm, source, &holders)?;
        outcomes.push(AssetOutcome {
            asset: name.clone(),
            scope_loss: SignedAmount::diff(scope_before, scope_after),
            attacker_gain: SignedAmount::diff(attacker_after, attacker_origin)
                .smaller(SignedAmount::diff(attacker_after, attacker_before)),
        });
    }

    Ok(RunResult {
        broken: outcomes.iter().all(|a| !a.attacker_gain.negative)
            && outcomes
                .iter()
                .any(|a| a.scope_loss.is_positive() && a.attacker_gain.is_positive()),
        assets: outcomes,
        trace: runner.trace,
    })
}
