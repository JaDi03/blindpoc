// Copyright (c) 2026 BlindPoC
// SPDX-License-Identifier: Apache-2.0

use core::fmt;
use fastcrypto::encoding::Encoding;
use revm::context::{CfgEnv, Context, TxEnv};
use revm::context_interface::result::{EVMError, ExecutionResult, InvalidTransaction, Output};
use revm::context_interface::{ContextTr, JournalTr};
use revm::database::InMemoryDB;
use revm::database_interface::{Database, DatabaseCommit};
use revm::handler::instructions::InstructionProvider;
use revm::handler::{EvmTr, EvmTrError, FrameResult, FrameTr, Handler, MainnetHandler};
use revm::interpreter::interpreter_action::FrameInit;
use revm::interpreter::InitialAndFloorGas;
use revm::primitives::{hardfork::SpecId, Address, Bytes, TxKind, KECCAK_EMPTY, U256};
use revm::state::{AccountInfo, Bytecode, EvmState};
use revm::{ExecuteEvm, MainBuilder, MainContext};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::str::FromStr;

pub const MAX_STEPS: usize = 16;
pub const MAX_SETUP_STEPS: usize = 64;
pub const STEP_GAS_LIMIT: u64 = 5_000_000;
pub const MAX_DATA_BYTES: usize = 8 * 1024;
pub const MAX_SPEC_BYTES: usize = 256 * 1024;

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
    pub magnitude: U256,
}

impl SignedAmount {
    pub fn diff(after: U256, before: U256) -> Self {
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

impl fmt::Display for SignedAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negative && !self.magnitude.is_zero() {
            write!(f, "-{}", self.magnitude)
        } else {
            write!(f, "{}", self.magnitude)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocStep {
    pub caller: String,
    pub data: Bytes,
    pub value: U256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Poc {
    pub spec_hash: [u8; 32],
    pub steps: Vec<PocStep>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecAccount {
    pub address: Address,
    pub balance: U256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSpec {
    pub target_creation_code: Bytes,
    pub deployer: Address,
    pub accounts: BTreeMap<String, SpecAccount>,
    pub setup: Vec<PocStep>,
    pub attacker: String,
    pub client_sui_address: String,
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
pub struct RunResult {
    pub broken: bool,
    pub target_balance: U256,
    pub total_claims: U256,
    pub attacker_profit: SignedAmount,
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

fn parse_step(raw: &Value, index: usize, known_callers: &[String]) -> Result<PocStep, RunnerError> {
    let at = format!("step {index}");
    let obj = raw
        .as_object()
        .ok_or_else(|| RunnerError(format!("{at} must be an object")))?;
    for k in obj.keys() {
        if k != "caller" && k != "data" && k != "value" {
            return Err(RunnerError(format!("{at} has unknown fields")));
        }
    }
    let caller = obj
        .get("caller")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError(format!("{at} caller is not allowed")))?;
    if !known_callers.iter().any(|c| c == caller) {
        return Err(RunnerError(format!("{at} caller is not allowed")));
    }
    let data_str = obj.get("data").and_then(Value::as_str).ok_or_else(|| {
        RunnerError(format!(
            "{at} data must be hex up to {MAX_DATA_BYTES} bytes"
        ))
    })?;
    let data = parse_hex_bytes(data_str, MAX_DATA_BYTES, &format!("{at} data"))?;
    let value_str = obj
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError(format!("{at} value must be a decimal string")))?;
    let value = parse_decimal_u256(value_str, &format!("{at} value"))?;

    Ok(PocStep {
        caller: caller.to_string(),
        data,
        value,
    })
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
    if obj.len() != 2 || !obj.contains_key("specHash") || !obj.contains_key("steps") {
        return Err(RunnerError(
            "poc accepts only the fields specHash and steps".to_string(),
        ));
    }
    let spec_hash_str = obj
        .get("specHash")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError("poc specHash must be a hex string".to_string()))?;
    let spec_hash = parse_lowercase_spec_hash(spec_hash_str)?;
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

/// Check PoC v2.1 root structure and `specHash` commitment before parsing host spec or callers.
pub fn verify_poc_spec_hash(
    raw_json: &[u8],
    expected_spec_hash: [u8; 32],
) -> Result<(), RunnerError> {
    let value: Value = serde_json::from_slice(raw_json)
        .map_err(|_| RunnerError("poc must be valid JSON".to_string()))?;
    let _ = parse_poc_root_and_spec_hash(&value, Some(expected_spec_hash))?;
    Ok(())
}

/// Parse untrusted PoC v2.1 JSON with strict schema and step validation.
pub fn parse_poc(raw_json: &[u8], known_callers: &[String]) -> Result<Poc, RunnerError> {
    let value: Value = serde_json::from_slice(raw_json)
        .map_err(|_| RunnerError("poc must be valid JSON".to_string()))?;
    parse_poc_value_with_expected(&value, None, known_callers)
}

/// Parse untrusted PoC v2.1 JSON and require `poc.specHash == expected_spec_hash` before reading steps.
pub fn parse_poc_for_spec(
    raw_json: &[u8],
    expected_spec_hash: [u8; 32],
    known_callers: &[String],
) -> Result<Poc, RunnerError> {
    let value: Value = serde_json::from_slice(raw_json)
        .map_err(|_| RunnerError("poc must be valid JSON".to_string()))?;
    parse_poc_value_with_expected(&value, Some(expected_spec_hash), known_callers)
}

pub fn parse_poc_value(value: &Value, known_callers: &[String]) -> Result<Poc, RunnerError> {
    parse_poc_value_with_expected(value, None, known_callers)
}

fn parse_poc_value_with_expected(
    value: &Value,
    expected_spec_hash: Option<[u8; 32]>,
    known_callers: &[String],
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
        steps.push(parse_step(item, i, known_callers)?);
    }
    Ok(Poc { spec_hash, steps })
}

/// Parse a `RunSpec` JSON document matching the TS `RunSpec` schema (with bigints as decimal strings).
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
    for k in obj.keys() {
        if !matches!(
            k.as_str(),
            "targetCreationCode"
                | "deployer"
                | "accounts"
                | "setup"
                | "attacker"
                | "clientSuiAddress"
        ) {
            return Err(RunnerError(format!("spec has unknown field {k}")));
        }
    }

    let code_str = obj
        .get("targetCreationCode")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError("target creation code must be non-empty hex".to_string()))?;
    let target_creation_code = parse_hex_bytes(code_str, MAX_SPEC_BYTES, "target creation code")?;
    if target_creation_code.is_empty() {
        return Err(RunnerError(
            "target creation code must be non-empty hex".to_string(),
        ));
    }

    let deployer_str = obj
        .get("deployer")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError("bad deployer".to_string()))?;
    let deployer = parse_address(deployer_str, "deployer")?;

    let accounts_obj = obj
        .get("accounts")
        .and_then(Value::as_object)
        .ok_or_else(|| RunnerError("accounts must be an object".to_string()))?;
    if accounts_obj.is_empty() || accounts_obj.len() > 64 {
        return Err(RunnerError(
            "accounts must have between 1 and 64 entries".to_string(),
        ));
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

    let known_callers: Vec<String> = accounts.keys().cloned().collect();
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
        setup.push(parse_step(item, i, &known_callers)?);
    }

    let attacker = obj
        .get("attacker")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError("attacker is not an account".to_string()))?
        .to_string();
    if !accounts.contains_key(&attacker) {
        return Err(RunnerError("attacker is not an account".to_string()));
    }

    let client_sui_raw = obj
        .get("clientSuiAddress")
        .and_then(Value::as_str)
        .ok_or_else(|| RunnerError("bad clientSuiAddress".to_string()))?;
    let client_sui_address = parse_sui_address_lowercase(client_sui_raw, "clientSuiAddress")?;

    Ok(RunSpec {
        target_creation_code,
        deployer,
        accounts,
        setup,
        attacker,
        client_sui_address,
    })
}

fn configure_osaka_cfg(cfg: &mut CfgEnv) {
    cfg.set_spec_and_mainnet_gas_params(SpecId::OSAKA);
    cfg.disable_base_fee = true;
    cfg.disable_block_gas_limit = true;
    cfg.disable_eip3607 = true;
    cfg.disable_eip7623 = true;
    cfg.disable_nonce_check = true;
    cfg.disable_balance_check = false;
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

fn account_balance(db: &mut InMemoryDB, addr: Address) -> Result<U256, RunnerError> {
    let info = db
        .basic(addr)
        .map_err(|_| RunnerError("DB error reading account".to_string()))?;
    Ok(info.map(|a| a.balance).unwrap_or(U256::ZERO))
}

fn encode_balance_of(account: Address) -> Bytes {
    // Selector for `balanceOf(address)` = 0x70a08231
    let mut calldata = [0u8; 36];
    calldata[0..4].copy_from_slice(&[0x70, 0xa0, 0x82, 0x31]);
    calldata[16..36].copy_from_slice(account.as_slice());
    Bytes::copy_from_slice(&calldata)
}

/// Run the PoC against an isolated in-memory Osaka EVM instance.
pub fn run_poc(spec: &RunSpec, poc: &Poc) -> Result<RunResult, RunnerError> {
    if poc.steps.is_empty() || poc.steps.len() > MAX_STEPS {
        return Err(RunnerError(format!(
            "steps must have 1 to {MAX_STEPS} items"
        )));
    }
    let known_callers: Vec<String> = spec.accounts.keys().cloned().collect();
    for (i, step) in poc.steps.iter().enumerate() {
        if !known_callers.iter().any(|c| c == &step.caller) {
            return Err(RunnerError(format!("step {i} caller is not allowed")));
        }
        if step.data.len() > MAX_DATA_BYTES {
            return Err(RunnerError(format!(
                "step {i} data must be hex up to {MAX_DATA_BYTES} bytes"
            )));
        }
    }

    let mut db = InMemoryDB::default();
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
        .modify_cfg_chained(configure_osaka_cfg);
    let mut evm = ctx.build_mainnet();

    let deploy_tx = TxEnv::builder()
        .caller(spec.deployer)
        .kind(TxKind::Create)
        .data(spec.target_creation_code.clone())
        .value(U256::ZERO)
        .gas_limit(STEP_GAS_LIMIT)
        .gas_price(0)
        .build()
        .map_err(|_| RunnerError("invalid deploy transaction".to_string()))?;

    let deploy_res = run_call_tx(&mut evm, deploy_tx, true)?;
    let target = match &deploy_res {
        ExecutionResult::Success {
            output: Output::Create(_, Some(addr)),
            ..
        } => *addr,
        _ => return Err(RunnerError("target deployment failed".to_string())),
    };

    let mut trace = Vec::with_capacity(spec.setup.len() + poc.steps.len());

    for (i, step) in spec.setup.iter().enumerate() {
        let caller = spec
            .accounts
            .get(&step.caller)
            .ok_or_else(|| RunnerError(format!("unknown caller {}", step.caller)))?
            .address;
        let tx = TxEnv::builder()
            .caller(caller)
            .kind(TxKind::Call(target))
            .data(step.data.clone())
            .value(step.value)
            .gas_limit(STEP_GAS_LIMIT)
            .gas_price(0)
            .build()
            .map_err(|_| RunnerError("invalid setup transaction".to_string()))?;
        let res = run_call_tx(&mut evm, tx, true)?;
        trace.push(StepTrace {
            index: i,
            phase: StepPhase::Setup,
            caller: step.caller.clone(),
            ok: res.is_success(),
            gas_used: res.gas().spent(),
        });
    }

    let attacker_addr = spec
        .accounts
        .get(&spec.attacker)
        .ok_or_else(|| RunnerError("attacker is not an account".to_string()))?
        .address;
    let attacker_before = account_balance(evm.ctx.journal_mut().db_mut(), attacker_addr)?;

    for (i, step) in poc.steps.iter().enumerate() {
        let caller = spec
            .accounts
            .get(&step.caller)
            .ok_or_else(|| RunnerError(format!("unknown caller {}", step.caller)))?
            .address;
        let tx = TxEnv::builder()
            .caller(caller)
            .kind(TxKind::Call(target))
            .data(step.data.clone())
            .value(step.value)
            .gas_limit(STEP_GAS_LIMIT)
            .gas_price(0)
            .build()
            .map_err(|_| RunnerError("invalid poc transaction".to_string()))?;
        let res = run_call_tx(&mut evm, tx, true)?;
        trace.push(StepTrace {
            index: i,
            phase: StepPhase::Poc,
            caller: step.caller.clone(),
            ok: res.is_success(),
            gas_used: res.gas().spent(),
        });
    }

    let mut total_claims = U256::ZERO;
    for acc in spec.accounts.values() {
        let query_tx = TxEnv::builder()
            .caller(spec.deployer)
            .kind(TxKind::Call(target))
            .data(encode_balance_of(acc.address))
            .value(U256::ZERO)
            .gas_limit(STEP_GAS_LIMIT)
            .gas_price(0)
            .build()
            .map_err(|_| RunnerError("invalid balanceOf transaction".to_string()))?;
        let res = run_call_tx(&mut evm, query_tx, false)?;
        let ret = match res {
            ExecutionResult::Success {
                output: Output::Call(data),
                ..
            } if data.len() == 32 => data,
            _ => return Err(RunnerError("target has no working balanceOf".to_string())),
        };
        let bal = U256::from_be_slice(&ret);
        total_claims = total_claims
            .checked_add(bal)
            .ok_or_else(|| RunnerError("totalClaims overflow".to_string()))?;
    }

    let target_balance = account_balance(evm.ctx.journal_mut().db_mut(), target)?;
    let attacker_after = account_balance(evm.ctx.journal_mut().db_mut(), attacker_addr)?;

    Ok(RunResult {
        broken: total_claims > target_balance,
        target_balance,
        total_claims,
        attacker_profit: SignedAmount::diff(attacker_after, attacker_before),
        trace,
    })
}
