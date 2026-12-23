//! Solana RPC `getTransaction` JSON + Base64 renderer from Compact V2 payloads.

use crate::wire::encode_wire_transaction;
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use blockzilla_archive_v2::ArchiveV2HotMessagePayload;
use blockzilla_compact::{
    CompactLogStream, CompactMessageHeader, CompactMetaV1, OwnedCompactRecentBlockhash, render_logs,
};
use blockzilla_compact_v2_reader::{
    BlockhashResolver,
    signed_message::{
        ResolvedAddressTableLookup, SignedInstruction, SignedMessageVersion,
        SignedTransactionConfig,
    },
};
use blockzilla_primitives::PubkeyResolver;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write as _;
use tx_index::{
    MessageHash32, MessageHashAlgo, Signature64, format_pubkey_bs58, format_signature_bs58,
    write_pubkey_bs58, write_signature_bs58,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransactionEncoding {
    #[default]
    Json,
    Base64,
}

impl TransactionEncoding {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "json" => Ok(Self::Json),
            "base64" => Ok(Self::Base64),
            other => Err(format!(
                "unsupported transaction encoding '{other}'; expected 'json' or 'base64'"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GetTransactionOptions {
    pub encoding: TransactionEncoding,
    pub max_supported_transaction_version: Option<u8>,
    pub hash_algo: MessageHashAlgo,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedTransaction {
    pub slot: u64,
    pub block_time: Option<i64>,
    pub tx_index: u32,
    #[serde(skip)]
    pub signature: Signature64,
    #[serde(skip)]
    pub message_hash: Option<MessageHash32>,
    pub version: Value,
    pub transaction: Value,
    pub meta: Value,
}

impl ResolvedTransaction {
    /// Consume `self` and build the canonical Solana RPC `getTransaction` JSON object with
    /// **zero cloning** of `transaction`, `meta`, or `version`.
    pub fn into_solana_rpc_value(self) -> Value {
        let mut map = serde_json::Map::with_capacity(5);
        map.insert("slot".into(), Value::from(self.slot));
        map.insert(
            "blockTime".into(),
            match self.block_time {
                Some(bt) => Value::from(bt),
                None => Value::Null,
            },
        );
        map.insert("transaction".into(), self.transaction);
        map.insert("meta".into(), self.meta);
        map.insert("version".into(), self.version);
        Value::Object(map)
    }

    pub fn to_solana_rpc_value(&self) -> Value {
        let mut map = serde_json::Map::with_capacity(5);
        map.insert("slot".into(), Value::from(self.slot));
        map.insert(
            "blockTime".into(),
            match self.block_time {
                Some(bt) => Value::from(bt),
                None => Value::Null,
            },
        );
        map.insert("transaction".into(), self.transaction.clone());
        map.insert("meta".into(), self.meta.clone());
        map.insert("version".into(), self.version.clone());
        Value::Object(map)
    }
}

pub fn message_version_number(payload: &ArchiveV2HotMessagePayload) -> Option<u8> {
    match payload {
        ArchiveV2HotMessagePayload::Legacy(_) => None,
        ArchiveV2HotMessagePayload::V0(_) => Some(0),
        ArchiveV2HotMessagePayload::V1(_) => Some(1),
    }
}

pub fn check_supported_version(
    msg_version: Option<u8>,
    max_supported: Option<u8>,
) -> Result<(), String> {
    if let Some(v) = msg_version {
        let max_v = max_supported.ok_or_else(|| {
            format!(
                "Transaction version ({v}) is not supported by the requesting client. Please try the request again with the following configuration parameter: \"maxSupportedTransactionVersion\": {v}"
            )
        })?;
        if v > max_v {
            return Err(format!(
                "Transaction version ({v}) exceeds maxSupportedTransactionVersion ({max_v})"
            ));
        }
    }
    Ok(())
}

const BS58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BS58_RADIX_5: u64 = 58 * 58 * 58 * 58 * 58; // 656_356_768 (< 2^30)

/// Fast zero-allocation Base58 writer appending directly into `out`:
/// - 32 B / 64 B -> SIMD `five8`
/// - arbitrary length -> 32-bit big-endian chunks into base-`58^5` limbs.
pub fn write_fast_bs58(input: &[u8], out: &mut Vec<u8>) {
    if input.is_empty() {
        return;
    }
    if input.len() == 32 {
        let arr: &[u8; 32] = input.try_into().unwrap();
        write_pubkey_bs58(arr, out);
        return;
    }
    if input.len() == 64 {
        let arr: &[u8; 64] = input.try_into().unwrap();
        write_signature_bs58(arr, out);
        return;
    }

    let leading_zeros = input.iter().take_while(|&&b| b == 0).count();
    if leading_zeros == input.len() {
        out.resize(out.len() + leading_zeros, b'1');
        return;
    }
    let tail = &input[leading_zeros..];
    let max_limbs = tail.len() / 3 + 2;
    let mut stack_limbs = [0u32; 256];
    let mut heap_limbs: Vec<u32>;
    let limbs: &mut [u32] = if max_limbs <= stack_limbs.len() {
        &mut stack_limbs[..max_limbs]
    } else {
        heap_limbs = vec![0u32; max_limbs];
        &mut heap_limbs
    };

    let mut used = 0usize;
    let rem = tail.len() & 3;
    if rem != 0 {
        let mut w = 0u64;
        for &b in &tail[..rem] {
            w = (w << 8) | u64::from(b);
        }
        limbs[0] = w as u32;
        used = 1;
    }
    for chunk in tail[rem..].chunks_exact(4) {
        let mut carry = u64::from(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        for limb in &mut limbs[..used] {
            carry += u64::from(*limb) << 32;
            *limb = (carry % BS58_RADIX_5) as u32;
            carry /= BS58_RADIX_5;
        }
        while carry > 0 {
            limbs[used] = (carry % BS58_RADIX_5) as u32;
            carry /= BS58_RADIX_5;
            used += 1;
        }
    }

    while used > 0 && limbs[used - 1] == 0 {
        used -= 1;
    }

    let max_out = leading_zeros + used * 5;
    let mut stack_out = [0u8; 1536];
    let mut heap_out: Vec<u8>;
    let out_buf: &mut [u8] = if max_out <= stack_out.len() {
        &mut stack_out[..max_out]
    } else {
        heap_out = vec![0u8; max_out];
        &mut heap_out
    };

    let mut write_pos = max_out;
    for (i, &limb_val) in limbs[..used].iter().enumerate() {
        let mut v = limb_val;
        if i + 1 < used {
            for _ in 0..5 {
                write_pos -= 1;
                out_buf[write_pos] = BS58_ALPHABET[(v % 58) as usize];
                v /= 58;
            }
        } else {
            while v > 0 {
                write_pos -= 1;
                out_buf[write_pos] = BS58_ALPHABET[(v % 58) as usize];
                v /= 58;
            }
        }
    }
    for _ in 0..leading_zeros {
        write_pos -= 1;
        out_buf[write_pos] = b'1';
    }
    out.extend_from_slice(&out_buf[write_pos..max_out]);
}

/// Fast zero-intermediate-allocation Base58 encoder for arbitrary instruction payloads:
/// - 32 B / 64 B -> SIMD `five8`
/// - arbitrary length -> 32-bit big-endian chunks into base-`58^5` limbs (~15-20x faster than
///   `bs58::encode`'s byte-by-byte O(N^2) loop!).
pub fn fast_bs58_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut buf = Vec::with_capacity(input.len() * 11 / 8 + 4);
    write_fast_bs58(input, &mut buf);
    // SAFETY: `BS58_ALPHABET` and `five8` emit strictly ASCII bytes.
    String::from_utf8(buf).expect("Base58 alphabet is ASCII")
}

/// Zero-AST direct JSON byte renderer for a canonical Solana RPC `getTransaction` object
/// (`{"slot":...,"blockTime":...,"transaction":...,"meta":...,"version":...}`).
///
/// Streams straight into `out` (appending, NOT clearing — allowing zero-copy batch arrays!) using
/// `itoa`, stack `five8` buffers, `write_fast_bs58`, and in-place base64 encoding. Eliminates
/// hundreds of `serde_json::Map` (`BTreeMap<String, Value>`) and `String` allocations per tx!
#[allow(clippy::too_many_arguments)]
pub fn write_resolved_transaction_json_bytes(
    out: &mut Vec<u8>,
    slot: u64,
    block_time: Option<i64>,
    signatures: &[Signature64],
    msg_version: Option<u8>,
    header: CompactMessageHeader,
    static_keys: &[[u8; 32]],
    recent_blockhash: [u8; 32],
    instructions: &[SignedInstruction<'_>],
    wire_message: &[u8],
    lookups: Option<&[ResolvedAddressTableLookup<'_>]>,
    meta: Option<&CompactMetaV1>,
    loaded_writable: &[[u8; 32]],
    loaded_readonly: &[[u8; 32]],
    pubkey_resolver: &dyn PubkeyResolver,
    encoding: TransactionEncoding,
) -> Result<()> {
    let is_v1 = msg_version == Some(1);
    let mut ibuf = itoa::Buffer::new();
    out.reserve(1024 + static_keys.len() * 48 + wire_message.len() * 2);

    out.extend_from_slice(b"{\"slot\":");
    out.extend_from_slice(ibuf.format(slot).as_bytes());
    out.extend_from_slice(b",\"blockTime\":");
    match block_time {
        Some(bt) => out.extend_from_slice(ibuf.format(bt).as_bytes()),
        None => out.extend_from_slice(b"null"),
    }

    out.extend_from_slice(b",\"transaction\":");
    match encoding {
        TransactionEncoding::Base64 => {
            let wire_tx = encode_wire_transaction(signatures, wire_message, is_v1)?;
            out.extend_from_slice(b"[\"");
            write_base64_bytes(&wire_tx, out);
            out.extend_from_slice(b"\",\"base64\"]");
        }
        TransactionEncoding::Json => {
            out.extend_from_slice(b"{\"signatures\":[");
            for (i, sig) in signatures.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.push(b'"');
                write_signature_bs58(sig, out);
                out.push(b'"');
            }
            out.extend_from_slice(b"],\"message\":{\"header\":{\"numRequiredSignatures\":");
            out.extend_from_slice(ibuf.format(header.num_required_signatures).as_bytes());
            out.extend_from_slice(b",\"numReadonlySignedAccounts\":");
            out.extend_from_slice(ibuf.format(header.num_readonly_signed_accounts).as_bytes());
            out.extend_from_slice(b",\"numReadonlyUnsignedAccounts\":");
            out.extend_from_slice(
                ibuf.format(header.num_readonly_unsigned_accounts)
                    .as_bytes(),
            );
            out.extend_from_slice(b"},\"accountKeys\":[");
            for (i, k) in static_keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.push(b'"');
                write_pubkey_bs58(k, out);
                out.push(b'"');
            }
            out.extend_from_slice(b"],\"recentBlockhash\":\"");
            write_pubkey_bs58(&recent_blockhash, out);
            out.extend_from_slice(b"\",\"instructions\":[");
            for (i, ix) in instructions.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(b"{\"accounts\":[");
                for (j, &a) in ix.accounts.iter().enumerate() {
                    if j > 0 {
                        out.push(b',');
                    }
                    out.extend_from_slice(ibuf.format(a).as_bytes());
                }
                out.extend_from_slice(b"],\"data\":\"");
                write_fast_bs58(ix.data, out);
                out.extend_from_slice(b"\",\"programIdIndex\":");
                out.extend_from_slice(ibuf.format(ix.program_id_index).as_bytes());
                out.extend_from_slice(b",\"stackHeight\":null}");
            }
            out.push(b']');
            if let Some(ls) = lookups {
                out.extend_from_slice(b",\"addressTableLookups\":[");
                for (i, l) in ls.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    out.extend_from_slice(b"{\"accountKey\":\"");
                    write_pubkey_bs58(&l.account_key, out);
                    out.extend_from_slice(b"\",\"writableIndexes\":[");
                    for (j, &w) in l.writable_indexes.iter().enumerate() {
                        if j > 0 {
                            out.push(b',');
                        }
                        out.extend_from_slice(ibuf.format(w).as_bytes());
                    }
                    out.extend_from_slice(b"],\"readonlyIndexes\":[");
                    for (j, &r) in l.readonly_indexes.iter().enumerate() {
                        if j > 0 {
                            out.push(b',');
                        }
                        out.extend_from_slice(ibuf.format(r).as_bytes());
                    }
                    out.extend_from_slice(b"]}");
                }
                out.push(b']');
            }
            out.extend_from_slice(b"}}");
        }
    }

    out.extend_from_slice(b",\"meta\":");
    match meta {
        Some(m) => write_meta_json_bytes(
            out,
            &mut ibuf,
            m,
            loaded_writable,
            loaded_readonly,
            pubkey_resolver,
        )?,
        None => out.extend_from_slice(b"null"),
    }

    out.extend_from_slice(b",\"version\":");
    match msg_version {
        None => out.extend_from_slice(b"\"legacy\""),
        Some(v) => out.extend_from_slice(ibuf.format(v).as_bytes()),
    }
    out.push(b'}');
    Ok(())
}

#[inline]
fn write_base64_bytes(input: &[u8], out: &mut Vec<u8>) {
    let b64_len = base64::encoded_len(input.len(), true).unwrap_or(0);
    let start = out.len();
    out.resize(start + b64_len, 0);
    let written = BASE64
        .encode_slice(input, &mut out[start..])
        .expect("base64 buffer sized by encoded_len");
    out.truncate(start + written);
}

#[inline]
fn write_compact_pubkey_bs58(
    pk: &blockzilla_primitives::CompactPubkey,
    resolver: &dyn PubkeyResolver,
    ibuf: &mut itoa::Buffer,
    out: &mut Vec<u8>,
) {
    match pk {
        blockzilla_primitives::CompactPubkey::Raw(bytes) => write_pubkey_bs58(bytes, out),
        blockzilla_primitives::CompactPubkey::Id(id) => match resolver.resolve_pubkey(*id) {
            Some(bytes) => write_pubkey_bs58(&bytes, out),
            None => {
                out.extend_from_slice(b"unknown_pubkey_id:");
                out.extend_from_slice(ibuf.format(*id).as_bytes());
            }
        },
    }
}

fn write_ui_amount_string_bytes(
    amount: u64,
    decimals: u8,
    divisor: u128,
    ibuf: &mut itoa::Buffer,
    out: &mut Vec<u8>,
) {
    if decimals == 0 {
        out.extend_from_slice(ibuf.format(amount).as_bytes());
        return;
    }
    let dec = usize::from(decimals);
    let whole = u128::from(amount) / divisor;
    let frac = u128::from(amount) % divisor;
    out.extend_from_slice(ibuf.format(whole).as_bytes());
    if frac != 0 {
        out.push(b'.');
        let frac_s = ibuf.format(frac).as_bytes();
        let pad = dec.saturating_sub(frac_s.len());
        let start = out.len();
        out.resize(start + pad, b'0');
        out.extend_from_slice(frac_s);
        let mut end = out.len();
        while end > start && out[end - 1] == b'0' {
            end -= 1;
        }
        out.truncate(end);
    }
}

fn write_meta_json_bytes(
    out: &mut Vec<u8>,
    ibuf: &mut itoa::Buffer,
    m: &CompactMetaV1,
    loaded_writable: &[[u8; 32]],
    loaded_readonly: &[[u8; 32]],
    pubkey_resolver: &dyn PubkeyResolver,
) -> Result<()> {
    out.extend_from_slice(b"{\"err\":");
    match &m.err {
        Some(err) => {
            let err_start = out.len();
            serde_json::to_writer(&mut *out, err)?;
            let err_end = out.len();
            out.extend_from_slice(b",\"status\":{\"Err\":");
            out.extend_from_within(err_start..err_end);
            out.push(b'}');
        }
        None => {
            out.extend_from_slice(b"null,\"status\":{\"Ok\":null}");
        }
    }

    out.extend_from_slice(b",\"fee\":");
    out.extend_from_slice(ibuf.format(m.fee).as_bytes());

    out.extend_from_slice(b",\"preBalances\":[");
    for (i, &b) in m.pre_balances.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(ibuf.format(b).as_bytes());
    }
    out.extend_from_slice(b"],\"postBalances\":[");
    for (i, &b) in m.post_balances.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(ibuf.format(b).as_bytes());
    }

    out.extend_from_slice(b"],\"innerInstructions\":[");
    if let Some(groups) = &m.inner_instructions {
        for (gi, g) in groups.iter().enumerate() {
            if gi > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"{\"index\":");
            out.extend_from_slice(ibuf.format(g.index).as_bytes());
            out.extend_from_slice(b",\"instructions\":[");
            for (ii, ix) in g.instructions.iter().enumerate() {
                if ii > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(b"{\"accounts\":[");
                for (ai, &a) in ix.accounts.iter().enumerate() {
                    if ai > 0 {
                        out.push(b',');
                    }
                    out.extend_from_slice(ibuf.format(a).as_bytes());
                }
                out.extend_from_slice(b"],\"data\":\"");
                write_fast_bs58(&ix.data, out);
                out.extend_from_slice(b"\",\"programIdIndex\":");
                out.extend_from_slice(ibuf.format(ix.program_id_index).as_bytes());
                out.extend_from_slice(b",\"stackHeight\":");
                match ix.stack_height {
                    Some(h) => out.extend_from_slice(ibuf.format(h).as_bytes()),
                    None => out.extend_from_slice(b"null"),
                }
                out.push(b'}');
            }
            out.extend_from_slice(b"]}");
        }
    }

    out.extend_from_slice(b"],\"logMessages\":");
    match &m.logs {
        Some(cls) => {
            // `X1`: validate log string/data table indices before rendering to avoid panic-abort.
            cls.validate_tables()
                .map_err(|msg| anyhow::anyhow!("invalid log tables: {msg}"))?;
            let rendered = render_log_stream(cls, pubkey_resolver);
            out.push(b'[');
            for (i, line) in rendered.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, line)?;
            }
            out.push(b']');
        }
        None => out.extend_from_slice(b"null"),
    }

    out.extend_from_slice(b",\"preTokenBalances\":[");
    write_token_balances_json_bytes(&m.pre_token_balances, pubkey_resolver, ibuf, out)?;
    out.extend_from_slice(b"],\"postTokenBalances\":[");
    write_token_balances_json_bytes(&m.post_token_balances, pubkey_resolver, ibuf, out)?;

    out.extend_from_slice(b"],\"rewards\":[");
    for (i, r) in m.rewards.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"pubkey\":\"");
        write_compact_pubkey_bs58(&r.pubkey, pubkey_resolver, ibuf, out);
        out.extend_from_slice(b"\",\"lamports\":");
        out.extend_from_slice(ibuf.format(r.lamports).as_bytes());
        out.extend_from_slice(b",\"postBalance\":");
        out.extend_from_slice(ibuf.format(r.post_balance).as_bytes());
        out.extend_from_slice(b",\"rewardType\":");
        match r.reward_type {
            0 => out.extend_from_slice(b"\"Fee\""),
            1 => out.extend_from_slice(b"\"Rent\""),
            2 => out.extend_from_slice(b"\"Staking\""),
            3 => out.extend_from_slice(b"\"Voting\""),
            _ => out.extend_from_slice(b"null"),
        }
        out.extend_from_slice(b",\"commission\":");
        match r.commission {
            Some(c) => out.extend_from_slice(ibuf.format(c).as_bytes()),
            None => out.extend_from_slice(b"null"),
        }
        out.push(b'}');
    }

    out.extend_from_slice(b"],\"loadedAddresses\":{\"writable\":[");
    for (i, k) in loaded_writable.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.push(b'"');
        write_pubkey_bs58(k, out);
        out.push(b'"');
    }
    out.extend_from_slice(b"],\"readonly\":[");
    for (i, k) in loaded_readonly.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.push(b'"');
        write_pubkey_bs58(k, out);
        out.push(b'"');
    }
    out.extend_from_slice(b"]}");

    if let Some(rd) = &m.return_data {
        out.extend_from_slice(b",\"returnData\":{\"programId\":\"");
        write_compact_pubkey_bs58(&rd.program_id, pubkey_resolver, ibuf, out);
        out.extend_from_slice(b"\",\"data\":[\"");
        write_base64_bytes(&rd.data, out);
        out.extend_from_slice(b"\",\"base64\"]}");
    }
    if let Some(cu) = m.compute_units_consumed {
        out.extend_from_slice(b",\"computeUnitsConsumed\":");
        out.extend_from_slice(ibuf.format(cu).as_bytes());
    }
    if let Some(cost) = m.cost_units {
        out.extend_from_slice(b",\"costUnits\":");
        out.extend_from_slice(ibuf.format(cost).as_bytes());
    }
    out.push(b'}');
    Ok(())
}

fn write_token_balances_json_bytes(
    items: &[blockzilla_compact::CompactTokenBalance],
    resolver: &dyn PubkeyResolver,
    ibuf: &mut itoa::Buffer,
    out: &mut Vec<u8>,
) -> Result<()> {
    for (i, tb) in items.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"accountIndex\":");
        out.extend_from_slice(ibuf.format(tb.account_index).as_bytes());
        if let Some(mint) = &tb.mint {
            out.extend_from_slice(b",\"mint\":\"");
            write_compact_pubkey_bs58(mint, resolver, ibuf, out);
            out.push(b'"');
        }
        if let Some(owner) = &tb.owner {
            out.extend_from_slice(b",\"owner\":\"");
            write_compact_pubkey_bs58(owner, resolver, ibuf, out);
            out.push(b'"');
        }
        if let Some(pid) = &tb.program_id {
            out.extend_from_slice(b",\"programId\":\"");
            write_compact_pubkey_bs58(pid, resolver, ibuf, out);
            out.push(b'"');
        }
        let divisor = 10u128.pow(u32::from(tb.decimals));
        let ui_amount = if tb.decimals == 0 {
            tb.amount as f64
        } else {
            (tb.amount as f64) / (divisor as f64)
        };
        out.extend_from_slice(b",\"uiTokenAmount\":{\"amount\":\"");
        out.extend_from_slice(ibuf.format(tb.amount).as_bytes());
        out.extend_from_slice(b"\",\"decimals\":");
        out.extend_from_slice(ibuf.format(tb.decimals).as_bytes());
        out.extend_from_slice(b",\"uiAmount\":");
        serde_json::to_writer(&mut *out, &ui_amount)?;
        out.extend_from_slice(b",\"uiAmountString\":\"");
        write_ui_amount_string_bytes(tb.amount, tb.decimals, divisor, ibuf, out);
        out.extend_from_slice(b"\"}}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn render_resolved_transaction(
    slot: u64,
    block_time: Option<i64>,
    tx_index: u32,
    signatures: &[Signature64],
    message_hash: MessageHash32,
    msg_version: Option<u8>,
    header: CompactMessageHeader,
    static_keys: &[[u8; 32]],
    recent_blockhash: [u8; 32],
    instructions: &[SignedInstruction<'_>],
    wire_message: &[u8],
    lookups: Option<&[ResolvedAddressTableLookup<'_>]>,
    meta: Option<&CompactMetaV1>,
    loaded_writable: &[[u8; 32]],
    loaded_readonly: &[[u8; 32]],
    pubkey_resolver: &dyn PubkeyResolver,
    encoding: TransactionEncoding,
) -> Result<ResolvedTransaction> {
    let is_v1 = msg_version == Some(1);
    let version = match msg_version {
        None => Value::String("legacy".to_owned()),
        Some(v) => Value::from(v),
    };

    let transaction = match encoding {
        TransactionEncoding::Base64 => {
            let wire_tx = encode_wire_transaction(signatures, wire_message, is_v1)?;
            Value::Array(vec![
                Value::String(BASE64.encode(&wire_tx)),
                Value::String("base64".to_owned()),
            ])
        }
        TransactionEncoding::Json => {
            let mut sig_vals = Vec::with_capacity(signatures.len());
            for sig in signatures {
                sig_vals.push(Value::String(format_signature_bs58(sig)));
            }
            let mut key_vals = Vec::with_capacity(static_keys.len());
            for k in static_keys {
                key_vals.push(Value::String(format_pubkey_bs58(k)));
            }
            let mut instructions_json = Vec::with_capacity(instructions.len());
            for ix in instructions {
                let mut accts = Vec::with_capacity(ix.accounts.len());
                for &a in ix.accounts {
                    accts.push(Value::from(a));
                }
                let mut ix_map = serde_json::Map::with_capacity(4);
                ix_map.insert("accounts".into(), Value::Array(accts));
                ix_map.insert("data".into(), Value::String(fast_bs58_encode(ix.data)));
                ix_map.insert("programIdIndex".into(), Value::from(ix.program_id_index));
                ix_map.insert("stackHeight".into(), Value::Null);
                instructions_json.push(Value::Object(ix_map));
            }

            let mut hdr_map = serde_json::Map::with_capacity(3);
            hdr_map.insert(
                "numRequiredSignatures".into(),
                Value::from(header.num_required_signatures),
            );
            hdr_map.insert(
                "numReadonlySignedAccounts".into(),
                Value::from(header.num_readonly_signed_accounts),
            );
            hdr_map.insert(
                "numReadonlyUnsignedAccounts".into(),
                Value::from(header.num_readonly_unsigned_accounts),
            );

            let mut msg_map = serde_json::Map::with_capacity(5);
            msg_map.insert("header".into(), Value::Object(hdr_map));
            msg_map.insert("accountKeys".into(), Value::Array(key_vals));
            msg_map.insert(
                "recentBlockhash".into(),
                Value::String(format_pubkey_bs58(&recent_blockhash)),
            );
            msg_map.insert("instructions".into(), Value::Array(instructions_json));

            if let Some(ls) = lookups {
                let mut table_json = Vec::with_capacity(ls.len());
                for l in ls {
                    let mut w_vals = Vec::with_capacity(l.writable_indexes.len());
                    for &w in l.writable_indexes {
                        w_vals.push(Value::from(w));
                    }
                    let mut r_vals = Vec::with_capacity(l.readonly_indexes.len());
                    for &r in l.readonly_indexes {
                        r_vals.push(Value::from(r));
                    }
                    let mut lm = serde_json::Map::with_capacity(3);
                    lm.insert(
                        "accountKey".into(),
                        Value::String(format_pubkey_bs58(&l.account_key)),
                    );
                    lm.insert("writableIndexes".into(), Value::Array(w_vals));
                    lm.insert("readonlyIndexes".into(), Value::Array(r_vals));
                    table_json.push(Value::Object(lm));
                }
                msg_map.insert("addressTableLookups".into(), Value::Array(table_json));
            }

            let mut tx_map = serde_json::Map::with_capacity(2);
            tx_map.insert("signatures".into(), Value::Array(sig_vals));
            tx_map.insert("message".into(), Value::Object(msg_map));
            Value::Object(tx_map)
        }
    };

    let meta_json = match meta {
        Some(m) => render_meta(m, loaded_writable, loaded_readonly, pubkey_resolver),
        None => Value::Null,
    };

    Ok(ResolvedTransaction {
        slot,
        block_time,
        tx_index,
        signature: signatures[0],
        message_hash: Some(message_hash),
        version,
        transaction,
        meta: meta_json,
    })
}

fn render_meta(
    m: &CompactMetaV1,
    loaded_writable: &[[u8; 32]],
    loaded_readonly: &[[u8; 32]],
    pubkey_resolver: &dyn PubkeyResolver,
) -> Value {
    let (err_val, status_val) = match &m.err {
        Some(err) => {
            let ev = serde_json::to_value(err).unwrap_or(Value::Null);
            let mut sm = serde_json::Map::with_capacity(1);
            sm.insert("Err".into(), ev.clone());
            (ev, Value::Object(sm))
        }
        None => {
            let mut sm = serde_json::Map::with_capacity(1);
            sm.insert("Ok".into(), Value::Null);
            (Value::Null, Value::Object(sm))
        }
    };

    let inner_instructions: Vec<Value> = match &m.inner_instructions {
        Some(groups) => {
            let mut out = Vec::with_capacity(groups.len());
            for g in groups {
                let mut ixs = Vec::with_capacity(g.instructions.len());
                for ix in &g.instructions {
                    let mut accts = Vec::with_capacity(ix.accounts.len());
                    for &a in &ix.accounts {
                        accts.push(Value::from(a));
                    }
                    let mut im = serde_json::Map::with_capacity(4);
                    im.insert("accounts".into(), Value::Array(accts));
                    im.insert("data".into(), Value::String(fast_bs58_encode(&ix.data)));
                    im.insert("programIdIndex".into(), Value::from(ix.program_id_index));
                    im.insert(
                        "stackHeight".into(),
                        match ix.stack_height {
                            Some(h) => Value::from(h),
                            None => Value::Null,
                        },
                    );
                    ixs.push(Value::Object(im));
                }
                let mut gm = serde_json::Map::with_capacity(2);
                gm.insert("index".into(), Value::from(g.index));
                gm.insert("instructions".into(), Value::Array(ixs));
                out.push(Value::Object(gm));
            }
            out
        }
        None => Vec::new(),
    };

    let logs: Value = match &m.logs {
        Some(cls) => {
            let rendered = render_log_stream(cls, pubkey_resolver);
            let mut arr = Vec::with_capacity(rendered.len());
            for line in rendered {
                arr.push(Value::String(line));
            }
            Value::Array(arr)
        }
        None => Value::Null,
    };

    let pre_token_balances = render_token_balances(&m.pre_token_balances, pubkey_resolver);
    let post_token_balances = render_token_balances(&m.post_token_balances, pubkey_resolver);

    let mut rewards = Vec::with_capacity(m.rewards.len());
    for r in &m.rewards {
        let mut rm = serde_json::Map::with_capacity(5);
        rm.insert(
            "pubkey".into(),
            Value::String(resolve_compact_pubkey_b58(&r.pubkey, pubkey_resolver)),
        );
        rm.insert("lamports".into(), Value::from(r.lamports));
        rm.insert("postBalance".into(), Value::from(r.post_balance));
        rm.insert("rewardType".into(), reward_type_name(r.reward_type));
        rm.insert(
            "commission".into(),
            match r.commission {
                Some(c) => Value::from(c),
                None => Value::Null,
            },
        );
        rewards.push(Value::Object(rm));
    }

    let mut writable_vals = Vec::with_capacity(loaded_writable.len());
    for k in loaded_writable {
        writable_vals.push(Value::String(format_pubkey_bs58(k)));
    }
    let mut readonly_vals = Vec::with_capacity(loaded_readonly.len());
    for k in loaded_readonly {
        readonly_vals.push(Value::String(format_pubkey_bs58(k)));
    }
    let mut loaded_map = serde_json::Map::with_capacity(2);
    loaded_map.insert("writable".into(), Value::Array(writable_vals));
    loaded_map.insert("readonly".into(), Value::Array(readonly_vals));

    let mut pre_bals = Vec::with_capacity(m.pre_balances.len());
    for &b in &m.pre_balances {
        pre_bals.push(Value::from(b));
    }
    let mut post_bals = Vec::with_capacity(m.post_balances.len());
    for &b in &m.post_balances {
        post_bals.push(Value::from(b));
    }

    let mut obj = serde_json::Map::with_capacity(14);
    obj.insert("err".into(), err_val);
    obj.insert("status".into(), status_val);
    obj.insert("fee".into(), Value::from(m.fee));
    obj.insert("preBalances".into(), Value::Array(pre_bals));
    obj.insert("postBalances".into(), Value::Array(post_bals));
    obj.insert("innerInstructions".into(), Value::Array(inner_instructions));
    obj.insert("logMessages".into(), logs);
    obj.insert("preTokenBalances".into(), Value::Array(pre_token_balances));
    obj.insert(
        "postTokenBalances".into(),
        Value::Array(post_token_balances),
    );
    obj.insert("rewards".into(), Value::Array(rewards));
    obj.insert("loadedAddresses".into(), Value::Object(loaded_map));
    if let Some(rd) = &m.return_data {
        let mut rdm = serde_json::Map::with_capacity(2);
        rdm.insert(
            "programId".into(),
            Value::String(resolve_compact_pubkey_b58(&rd.program_id, pubkey_resolver)),
        );
        rdm.insert(
            "data".into(),
            Value::Array(vec![
                Value::String(BASE64.encode(&rd.data)),
                Value::String("base64".to_owned()),
            ]),
        );
        obj.insert("returnData".into(), Value::Object(rdm));
    }
    if let Some(cu) = m.compute_units_consumed {
        obj.insert("computeUnitsConsumed".into(), Value::from(cu));
    }
    if let Some(cost) = m.cost_units {
        obj.insert("costUnits".into(), Value::from(cost));
    }
    Value::Object(obj)
}

fn render_log_stream(cls: &CompactLogStream, resolver: &dyn PubkeyResolver) -> Vec<String> {
    struct Wrap<'a>(&'a dyn PubkeyResolver);
    impl PubkeyResolver for Wrap<'_> {
        fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
            self.0.resolve_pubkey(id)
        }
    }
    // `X1`: guard against out-of-bounds nested string/data table indices (release panic=abort).
    if cls.validate_tables().is_err() {
        return Vec::new();
    }
    render_logs(cls, &Wrap(resolver))
}

fn format_ui_amount_string(amount: u64, decimals: u8, divisor: u128) -> String {
    if decimals == 0 {
        let mut s = String::with_capacity(20);
        let _ = write!(s, "{amount}");
        return s;
    }
    let dec = usize::from(decimals);
    let whole = u128::from(amount) / divisor;
    let frac = u128::from(amount) % divisor;
    let mut s = String::with_capacity(24 + dec);
    let _ = write!(s, "{whole}");
    if frac != 0 {
        s.push('.');
        let start = s.len();
        let _ = write!(s, "{frac:0width$}", width = dec);
        let trimmed_len = s[start..].trim_end_matches('0').len();
        s.truncate(start + trimmed_len);
    }
    s
}

fn render_token_balances(
    items: &[blockzilla_compact::CompactTokenBalance],
    resolver: &dyn PubkeyResolver,
) -> Vec<Value> {
    let mut out = Vec::with_capacity(items.len());
    for tb in items {
        let mut m = serde_json::Map::with_capacity(5);
        m.insert("accountIndex".into(), Value::from(tb.account_index));
        if let Some(mint) = &tb.mint {
            m.insert(
                "mint".into(),
                Value::String(resolve_compact_pubkey_b58(mint, resolver)),
            );
        }
        if let Some(owner) = &tb.owner {
            m.insert(
                "owner".into(),
                Value::String(resolve_compact_pubkey_b58(owner, resolver)),
            );
        }
        if let Some(pid) = &tb.program_id {
            m.insert(
                "programId".into(),
                Value::String(resolve_compact_pubkey_b58(pid, resolver)),
            );
        }
        let divisor = 10u128.pow(u32::from(tb.decimals));
        let ui_amount = if tb.decimals == 0 {
            tb.amount as f64
        } else {
            (tb.amount as f64) / (divisor as f64)
        };
        let mut amt_str = String::with_capacity(20);
        let _ = write!(amt_str, "{}", tb.amount);
        let ui_amount_string = format_ui_amount_string(tb.amount, tb.decimals, divisor);
        let mut uia = serde_json::Map::with_capacity(4);
        uia.insert("amount".into(), Value::String(amt_str));
        uia.insert("decimals".into(), Value::from(tb.decimals));
        uia.insert("uiAmount".into(), Value::from(ui_amount));
        uia.insert("uiAmountString".into(), Value::String(ui_amount_string));
        m.insert("uiTokenAmount".into(), Value::Object(uia));
        out.push(Value::Object(m));
    }
    out
}

fn resolve_compact_pubkey_b58(
    pk: &blockzilla_primitives::CompactPubkey,
    resolver: &dyn PubkeyResolver,
) -> String {
    match pk {
        blockzilla_primitives::CompactPubkey::Raw(bytes) => format_pubkey_bs58(bytes),
        blockzilla_primitives::CompactPubkey::Id(id) => match resolver.resolve_pubkey(*id) {
            Some(bytes) => format_pubkey_bs58(&bytes),
            None => format!("unknown_pubkey_id:{id}"),
        },
    }
}

fn reward_type_name(rt: i32) -> Value {
    match rt {
        0 => Value::String("Fee".into()),
        1 => Value::String("Rent".into()),
        2 => Value::String("Staking".into()),
        3 => Value::String("Voting".into()),
        _ => Value::Null,
    }
}

pub fn resolve_owned_blockhash(
    hash: &OwnedCompactRecentBlockhash,
    resolver: Option<&BlockhashResolver>,
) -> Result<[u8; 32]> {
    match hash {
        OwnedCompactRecentBlockhash::Nonce(bytes) => Ok(*bytes),
        OwnedCompactRecentBlockhash::Id(id) => {
            let r = resolver
                .ok_or_else(|| anyhow::anyhow!("missing blockhash resolver for Id({id})"))?;
            Ok(r.resolve(*id)?)
        }
    }
}

pub fn make_signed_version<'a>(
    lookups: Option<&'a [ResolvedAddressTableLookup<'a>]>,
    config: Option<blockzilla_compact::CompactTransactionConfig>,
) -> SignedMessageVersion<'a> {
    if let Some(cfg) = config {
        SignedMessageVersion::V1 {
            config: SignedTransactionConfig {
                priority_fee: cfg.priority_fee,
                compute_unit_limit: cfg.compute_unit_limit,
                loaded_accounts_data_size_limit: cfg.loaded_accounts_data_size_limit,
                heap_size: cfg.heap_size,
            },
        }
    } else if let Some(ls) = lookups {
        SignedMessageVersion::V0 {
            address_table_lookups: ls,
        }
    } else {
        SignedMessageVersion::Legacy
    }
}

pub fn build_signed_instructions<'a>(
    ixs: &'a [blockzilla_archive_v2::ArchiveV2HotInstruction],
    data: &'a [Vec<u8>],
) -> Vec<SignedInstruction<'a>> {
    ixs.iter()
        .zip(data)
        .map(|(ix, d)| SignedInstruction {
            program_id_index: ix.program_id_index,
            accounts: &ix.accounts,
            data: d,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_bs58_encode_matches_bs58_exact_all_edge_cases() {
        assert_eq!(fast_bs58_encode(&[]), bs58::encode(&[]).into_string());
        for len in 1..=72 {
            let zeros = vec![0u8; len];
            assert_eq!(fast_bs58_encode(&zeros), bs58::encode(&zeros).into_string());
            let ones = vec![0xffu8; len];
            assert_eq!(fast_bs58_encode(&ones), bs58::encode(&ones).into_string());
        }
        let mut state = 0x1234_5678_9abc_def0u64;
        for len in 1..=260 {
            let mut buf = Vec::with_capacity(len);
            for i in 0..len {
                if i < (len % 5) && len % 7 == 0 {
                    buf.push(0);
                } else {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    buf.push((state >> 56) as u8);
                }
            }
            assert_eq!(
                fast_bs58_encode(&buf),
                bs58::encode(&buf).into_string(),
                "mismatch at len={len}"
            );
        }
        // Exercise heap fallback (> stack_limbs / stack_out)
        let big: Vec<u8> = (0..1200u32).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
        assert_eq!(fast_bs58_encode(&big), bs58::encode(&big).into_string());
    }
}
