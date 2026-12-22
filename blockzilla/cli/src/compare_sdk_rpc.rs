//! Compare the SDK's captured projection and filter results with finalized RPC.

use std::{collections::BTreeMap, fs::File, io::Read, path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use blockzilla_compact_v2_reader::HttpJsonClient;
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

const MAX_JSON_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BLOCKS: usize = 1000;

#[derive(Args, Debug)]
pub(crate) struct CompareSdkRpcArgs {
    /// JSON capture with program, all, programMatches and accountMatches fields.
    pub input: PathBuf,
    /// JSON-RPC endpoint used for finalized getBlock reads.
    #[arg(long, default_value = "http://127.0.0.1:8899")]
    pub rpc_url: Url,
    /// Save the successful comparison report to a new file.
    #[arg(long)]
    pub report: Option<PathBuf>,
    /// Timeout for each RPC request, in seconds.
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
    pub timeout_seconds: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Capture {
    program: String,
    all: Vec<Block>,
    program_matches: Vec<Block>,
    account_matches: Vec<Block>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Block {
    slot: u64,
    parent_slot: u64,
    blockhash: String,
    parent_blockhash: String,
    transaction_count: usize,
    transactions: Vec<Transaction>,
}

#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Transaction {
    index: usize,
    signature: String,
    signatures: Vec<String>,
    success: Option<bool>,
    top_level_programs: Vec<String>,
    inner_programs: Vec<String>,
    inner_coverage: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcBlock {
    blockhash: String,
    previous_blockhash: String,
    parent_slot: u64,
    transactions: Vec<RpcTransaction>,
}

#[derive(Deserialize)]
struct RpcTransaction {
    transaction: RpcSignedTransaction,
    meta: Value,
    version: Option<Value>,
}

#[derive(Deserialize)]
struct RpcSignedTransaction {
    signatures: Vec<String>,
    message: RpcMessage,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcMessage {
    account_keys: Vec<String>,
    instructions: Vec<Instruction>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Instruction {
    program_id_index: usize,
}

#[derive(Deserialize)]
struct InnerInstructions {
    instructions: Vec<Instruction>,
}

#[derive(Deserialize)]
struct LoadedAddresses {
    writable: Vec<String>,
    readonly: Vec<String>,
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    state: &'static str,
    capture_sha256: String,
    blocks: usize,
    transactions: usize,
    program_matches: usize,
    account_matches: usize,
    failed_transactions: usize,
    rpc_commitment: &'static str,
    checks: [&'static str; 7],
    cryptographic_verification: bool,
}

fn bounded_json(mut input: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    (&mut input)
        .take(MAX_JSON_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_JSON_BYTES, "JSON exceeds 64 MiB");
    Ok(bytes)
}

fn program_names(instructions: &[Instruction], accounts: &[String]) -> Result<Vec<String>> {
    let mut names = instructions
        .iter()
        .map(|ix| {
            accounts
                .get(ix.program_id_index)
                .cloned()
                .context("RPC program index is outside the account list")
        })
        .collect::<Result<Vec<_>>>()?;
    names.sort();
    names.dedup();
    Ok(names)
}

fn project_rpc(row: RpcTransaction, index: usize) -> Result<(Transaction, Vec<String>)> {
    let mut accounts = row.transaction.message.account_keys;
    if let Some(value) = row
        .meta
        .get("loadedAddresses")
        .filter(|value| !value.is_null())
    {
        let loaded: LoadedAddresses =
            serde_json::from_value(value.clone()).context("RPC loaded addresses are incomplete")?;
        accounts.extend(loaded.writable);
        accounts.extend(loaded.readonly);
    } else {
        ensure!(
            !row.version.as_ref().is_some_and(Value::is_number),
            "RPC versioned transaction has no loaded addresses"
        );
    }
    let error = row
        .meta
        .get("err")
        .context("RPC execution status is absent")?;
    let inner = row
        .meta
        .get("innerInstructions")
        .filter(|value| !value.is_null())
        .context("RPC inner-instruction coverage is unavailable")?;
    let groups: Vec<InnerInstructions> =
        serde_json::from_value(inner.clone()).context("RPC inner instructions are invalid")?;
    let inner: Vec<_> = groups
        .into_iter()
        .flat_map(|group| group.instructions)
        .collect();
    let signature = row
        .transaction
        .signatures
        .first()
        .filter(|value| !value.is_empty())
        .context("RPC primary signature is absent")?
        .clone();
    let projected = Transaction {
        index,
        signature,
        signatures: row.transaction.signatures,
        success: Some(error.is_null()),
        top_level_programs: program_names(&row.transaction.message.instructions, &accounts)?,
        inner_programs: program_names(&inner, &accounts)?,
        inner_coverage: "recorded".into(),
    };
    Ok((projected, accounts))
}

fn by_slot(blocks: &[Block]) -> Result<BTreeMap<u64, &Block>> {
    let mut slots = BTreeMap::new();
    for block in blocks {
        ensure!(
            slots.insert(block.slot, block).is_none(),
            "Duplicate SDK slot {}",
            block.slot
        );
    }
    Ok(slots)
}

fn same_header(expected: &Block, actual: &Block) -> Result<()> {
    ensure!(
        actual.blockhash == expected.blockhash
            && actual.parent_blockhash == expected.parent_blockhash
            && actual.parent_slot == expected.parent_slot
            && actual.transaction_count == expected.transaction_count,
        "slot {}: filtered block identity or transaction count differs",
        expected.slot
    );
    Ok(())
}

fn compare_transaction(got: &Transaction, expected: &Transaction) -> Result<()> {
    ensure!(got.index == expected.index, "transaction index differs");
    ensure!(
        got.signature == expected.signature && got.signatures == expected.signatures,
        "transaction signatures differ"
    );
    ensure!(
        got.success == expected.success,
        "execution status differs or is unknown"
    );
    ensure!(
        got.inner_coverage == "recorded",
        "SDK inner-instruction coverage is unavailable"
    );
    // Program lists are sets, but duplicates are invalid SDK output.
    let mut top = got.top_level_programs.clone();
    top.sort();
    let mut inner = got.inner_programs.clone();
    inner.sort();
    ensure!(
        top == expected.top_level_programs,
        "top-level program references differ"
    );
    ensure!(
        inner == expected.inner_programs,
        "inner program references differ"
    );
    Ok(())
}

fn compare(
    capture: Capture,
    digest: String,
    mut fetch: impl FnMut(u64) -> Result<RpcBlock>,
) -> Result<Report> {
    ensure!(!capture.program.is_empty(), "Capture filter key is empty");
    ensure!(
        !capture.all.is_empty() && capture.all.len() <= MAX_BLOCKS,
        "Capture must contain 1 through {MAX_BLOCKS} blocks"
    );
    let all = by_slot(&capture.all)?;
    let programs = by_slot(&capture.program_matches)?;
    let accounts = by_slot(&capture.account_matches)?;
    ensure!(
        all.keys().eq(programs.keys()) && all.keys().eq(accounts.keys()),
        "Filtered captures must contain exactly the same slots as the full capture"
    );
    let mut report = Report {
        schema: "blockzilla-sdk-rpc-comparison-v1",
        state: "PASS",
        capture_sha256: digest,
        blocks: 0,
        transactions: 0,
        program_matches: 0,
        account_matches: 0,
        failed_transactions: 0,
        rpc_commitment: "finalized",
        checks: [
            "block and parent hashes",
            "transaction order and count",
            "all transaction signatures",
            "execution status",
            "top-level and inner program references",
            "program filter results",
            "loaded-address account filter results",
        ],
        cryptographic_verification: false,
    };
    for block in &capture.all {
        let slot = block.slot;
        let rpc = fetch(slot).with_context(|| format!("slot {slot}: finalized getBlock failed"))?;
        ensure!(
            block.blockhash == rpc.blockhash
                && block.parent_blockhash == rpc.previous_blockhash
                && block.parent_slot == rpc.parent_slot,
            "slot {slot}: block or parent identity differs"
        );
        ensure!(
            block.transaction_count == rpc.transactions.len()
                && block.transactions.len() == rpc.transactions.len(),
            "slot {slot}: transaction count differs"
        );
        same_header(block, programs[&slot])?;
        same_header(block, accounts[&slot])?;
        let mut want_programs = Vec::new();
        let mut want_accounts = Vec::new();
        for (index, (got, row)) in block.transactions.iter().zip(rpc.transactions).enumerate() {
            let (expected, keys) = project_rpc(row, index)
                .with_context(|| format!("slot {slot}, transaction {index}"))?;
            compare_transaction(got, &expected)
                .with_context(|| format!("slot {slot}, transaction {index}"))?;
            if expected.top_level_programs.contains(&capture.program)
                || expected.inner_programs.contains(&capture.program)
            {
                want_programs.push(expected.clone());
            }
            if keys.contains(&capture.program) {
                want_accounts.push(expected.clone());
            }
            report.failed_transactions += usize::from(expected.success == Some(false));
            report.transactions += 1;
        }
        for (kind, got, expected) in [
            ("program", programs[&slot], want_programs),
            ("account", accounts[&slot], want_accounts),
        ] {
            ensure!(
                got.transactions.len() == expected.len(),
                "slot {slot}: {kind} filter count differs"
            );
            for (index, (got, expected)) in got.transactions.iter().zip(&expected).enumerate() {
                compare_transaction(got, expected)
                    .with_context(|| format!("slot {slot}, {kind} filter row {index}"))?;
            }
            if kind == "program" {
                report.program_matches += expected.len();
            } else {
                report.account_matches += expected.len();
            }
        }
        report.blocks += 1;
    }
    Ok(report)
}

fn fetch_rpc(client: &HttpJsonClient, slot: u64) -> Result<RpcBlock> {
    let body = json!({"jsonrpc":"2.0","id":1,"method":"getBlock","params":[slot,{
        "commitment":"finalized","encoding":"json","transactionDetails":"full","rewards":false,"maxSupportedTransactionVersion":1
    }]});
    let payload = serde_json::to_vec(&body)?;
    let (status, response_bytes) = client
        .post_json_bounded(&payload, MAX_JSON_BYTES as usize)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    ensure!((200..300).contains(&status), "RPC HTTP status {status}");
    let envelope: Value = serde_json::from_slice(&response_bytes)?;
    ensure!(
        envelope["jsonrpc"] == "2.0" && envelope["id"] == 1,
        "Invalid RPC response envelope"
    );
    if let Some(error) = envelope.get("error").filter(|value| !value.is_null()) {
        let code = error
            .get("code")
            .and_then(Value::as_i64)
            .context("Invalid RPC error code")?;
        bail!("RPC returned error code {code}");
    }
    let block = envelope
        .get("result")
        .filter(|value| !value.is_null())
        .context("Finalized RPC block is unavailable")?;
    serde_json::from_value(block.clone()).context("Invalid finalized RPC block")
}

pub(crate) fn run(args: CompareSdkRpcArgs) -> Result<()> {
    run_with_output(args, &mut std::io::stdout().lock())
}

fn run_with_output(args: CompareSdkRpcArgs, output: &mut impl std::io::Write) -> Result<()> {
    ensure!(
        matches!(args.rpc_url.scheme(), "http" | "https")
            && args.rpc_url.username().is_empty()
            && args.rpc_url.password().is_none()
            && args.rpc_url.fragment().is_none(),
        "Use an HTTP(S) RPC URL without user information or a fragment"
    );
    if let Some(path) = &args.report {
        ensure!(
            !path.try_exists()?,
            "Report already exists; select a new file"
        );
    }
    let bytes = bounded_json(File::open(&args.input).context("Open SDK capture")?)?;
    let capture: Capture = serde_json::from_slice(&bytes).context("Invalid SDK capture JSON")?;
    let digest = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let timeout = Duration::from_secs(args.timeout_seconds);
    let client = HttpJsonClient::new(&args.rpc_url, timeout.min(Duration::from_secs(10)), timeout)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let report = compare(capture, digest, |slot| fetch_rpc(&client, slot))?;
    let mut bytes = serde_json::to_vec_pretty(&report)?;
    bytes.push(b'\n');
    if let Some(path) = args.report {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&path);
            return Err(error.into());
        }
    }
    output.write_all(&bytes)?;
    Ok(())
}
