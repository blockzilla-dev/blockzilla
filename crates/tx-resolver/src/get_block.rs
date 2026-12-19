//! Remote `getBlock` HTTP client resolver (supports Blockzilla `/block/:slot.json` and Solana JSON-RPC `getBlock`).

use crate::render::{GetTransactionOptions, ResolvedTransaction, TransactionEncoding};
use crate::wire::{
    extract_first_signature_from_wire, extract_message_hash_from_wire_with_algo,
};
use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde_json::{Value, json};
use tx_index::{
    MessageHash32, MessageHashAlgo, Pubkey32, Signature64, SlotTxBatchPlan,
    TX_INDEX_OVERFLOW_SENTINEL, TxLocator, format_pubkey_bs58, parse_signature,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteGetBlockMode {
    /// Blockzilla `get-block` HTTP endpoint: `GET {base_url}/block/{slot}.json`.
    BlockzillaHttp,
    /// Standard Solana JSON-RPC `POST {base_url}` with `method: "getBlock"`.
    SolanaJsonRpc,
}

#[derive(Clone)]
pub struct RemoteGetBlockResolver {
    client: reqwest::Client,
    base_url: String,
    bearer_token: Option<String>,
    mode: RemoteGetBlockMode,
}

impl RemoteGetBlockResolver {
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        mode: RemoteGetBlockMode,
    ) -> Result<Self> {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        let mut builder = reqwest::Client::builder();
        if base_url.starts_with("http://127.0.0.1")
            || base_url.starts_with("http://localhost")
            || base_url.starts_with("http://[::1]")
        {
            builder = builder.no_proxy();
        }
        let client = builder.build()?;
        Ok(Self {
            client,
            base_url,
            bearer_token,
            mode,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn build_blockzilla_url(&self, slot: u64, opts: GetTransactionOptions) -> String {
        let encoding = match opts.encoding {
            TransactionEncoding::Json => "json",
            TransactionEncoding::Base64 => "base64",
        };
        let mut url = format!("{}/block/{slot}.json?encoding={encoding}", self.base_url);
        if let Some(v) = opts.max_supported_transaction_version {
            url.push_str(&format!("&maxSupportedTransactionVersion={v}"));
        }
        url
    }

    async fn fetch_block_value(
        &self,
        slot: u64,
        opts: GetTransactionOptions,
    ) -> Result<Option<Value>> {
        let encoding = match opts.encoding {
            TransactionEncoding::Json => "json",
            TransactionEncoding::Base64 => "base64",
        };
        match self.mode {
            RemoteGetBlockMode::BlockzillaHttp => {
                let url = self.build_blockzilla_url(slot, opts);
                let mut req = self.client.get(&url);
                if let Some(tok) = &self.bearer_token {
                    req = req.bearer_auth(tok);
                }
                let resp = req.send().await.context("GET remote getBlock")?;
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                if !resp.status().is_success() {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    bail!("remote getBlock HTTP {status}: {body}");
                }
                let mut val: Value = resp.json().await.context("parse remote getBlock JSON")?;
                if let Some(res) = val.as_object_mut().and_then(|m| m.remove("result")) {
                    if res.is_null() {
                        return Ok(None);
                    }
                    return Ok(Some(res));
                }
                Ok(Some(val))
            }
            RemoteGetBlockMode::SolanaJsonRpc => {
                let mut cfg = json!({
                    "encoding": encoding,
                    "transactionDetails": "full",
                    "rewards": true,
                });
                if let Some(v) = opts.max_supported_transaction_version {
                    cfg.as_object_mut()
                        .unwrap()
                        .insert("maxSupportedTransactionVersion".into(), json!(v));
                }
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getBlock",
                    "params": [slot, cfg],
                });
                let mut req = self.client.post(&self.base_url).json(&body);
                if let Some(tok) = &self.bearer_token {
                    req = req.bearer_auth(tok);
                }
                let resp = req.send().await.context("POST remote JSON-RPC getBlock")?;
                if !resp.status().is_success() {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    bail!("remote getBlock RPC {status}: {text}");
                }
                let mut val: Value = resp.json().await?;
                if let Some(err) = val.get("error") {
                    bail!("remote getBlock RPC error: {err}");
                }
                let res = val
                    .as_object_mut()
                    .and_then(|m| m.remove("result"))
                    .unwrap_or(Value::Null);
                if res.is_null() {
                    return Ok(None);
                }
                Ok(Some(res))
            }
        }
    }

    pub async fn resolve_by_signature(
        &self,
        slot: u64,
        tx_index: u16,
        expected_sig: &Signature64,
        opts: GetTransactionOptions,
    ) -> Result<Option<ResolvedTransaction>> {
        let Some(block) = self.fetch_block_value(slot, opts).await? else {
            return Ok(None);
        };
        Self::resolve_by_signature_from_block_value_with_algo(
            &block,
            slot,
            tx_index,
            expected_sig,
            opts.hash_algo,
        )
    }

    /// Slice `transactions[tx_index]` from a `getBlock` JSON payload and verify exact 64B signature.
    /// When `tx_index == TX_INDEX_OVERFLOW_SENTINEL` on a mega-block (`> 65535` txs), scans `65535..len`.
    pub fn resolve_by_signature_from_block_value(
        block: &Value,
        slot: u64,
        tx_index: u16,
        expected_sig: &Signature64,
    ) -> Result<Option<ResolvedTransaction>> {
        Self::resolve_by_signature_from_block_value_with_algo(
            block,
            slot,
            tx_index,
            expected_sig,
            MessageHashAlgo::Blake3,
        )
    }

    pub fn resolve_by_signature_from_block_value_with_algo(
        block: &Value,
        slot: u64,
        tx_index: u16,
        expected_sig: &Signature64,
        hash_algo: MessageHashAlgo,
    ) -> Result<Option<ResolvedTransaction>> {
        let block_time = block.get("blockTime").and_then(|v| v.as_i64());
        let Some(arr) = block.get("transactions").and_then(|t| t.as_array()) else {
            return Ok(None);
        };
        let start = usize::from(tx_index);
        if start >= arr.len() {
            return Ok(None);
        }
        let end = if tx_index == TX_INDEX_OVERFLOW_SENTINEL && arr.len() > start + 1 {
            arr.len()
        } else {
            start + 1
        };
        for (idx, tx_entry) in arr[start..end].iter().enumerate() {
            let real_idx = start + idx;
            let tx_ref = tx_entry.get("transaction").unwrap_or(&Value::Null);
            let is_v1 = tx_entry
                .get("version")
                .and_then(Value::as_u64)
                == Some(1);

            let (sig, msg_hash) = extract_ids_from_tx_value(tx_ref, is_v1, hash_algo)?;
            if &sig != expected_sig {
                continue;
            }
            let tx_val = tx_ref.clone();
            let version_val = tx_entry
                .get("version")
                .cloned()
                .unwrap_or_else(|| Value::String("legacy".to_owned()));
            let meta_val = tx_entry.get("meta").cloned().unwrap_or(Value::Null);
            return Ok(Some(ResolvedTransaction {
                slot,
                block_time,
                tx_index: u32::try_from(real_idx).context("tx_index exceeds u32::MAX")?,
                signature: sig,
                message_hash: msg_hash,
                version: version_val,
                transaction: tx_val,
                meta: meta_val,
            }));
        }
        Ok(None)
    }

    pub async fn resolve_by_message_hash(
        &self,
        slot: u64,
        tx_index: u16,
        expected_msg_hash: &MessageHash32,
        opts: GetTransactionOptions,
    ) -> Result<Option<ResolvedTransaction>> {
        let fetch_opts = if opts.encoding == TransactionEncoding::Base64 {
            opts
        } else {
            GetTransactionOptions {
                encoding: TransactionEncoding::Base64,
                max_supported_transaction_version: opts.max_supported_transaction_version,
                hash_algo: opts.hash_algo,
            }
        };
        let Some(block) = self.fetch_block_value(slot, fetch_opts).await? else {
            return Ok(None);
        };
        let Some(resolved_b64) = Self::resolve_by_message_hash_from_base64_block_value_with_algo(
            &block,
            slot,
            tx_index,
            expected_msg_hash,
            opts.hash_algo,
        )?
        else {
            return Ok(None);
        };

        if opts.encoding == TransactionEncoding::Json {
            return self
                .resolve_by_signature(slot, tx_index, &resolved_b64.signature, opts)
                .await;
        }
        Ok(Some(resolved_b64))
    }

    /// Slice `transactions[tx_index]` from a `base64` `getBlock` JSON payload and verify exact 32B `message_hash`.
    /// When `tx_index == TX_INDEX_OVERFLOW_SENTINEL` on a mega-block (`> 65535` txs), scans `65535..len`.
    pub fn resolve_by_message_hash_from_base64_block_value(
        block: &Value,
        slot: u64,
        tx_index: u16,
        expected_msg_hash: &MessageHash32,
    ) -> Result<Option<ResolvedTransaction>> {
        Self::resolve_by_message_hash_from_base64_block_value_with_algo(
            block,
            slot,
            tx_index,
            expected_msg_hash,
            MessageHashAlgo::Blake3,
        )
    }

    pub fn resolve_by_message_hash_from_base64_block_value_with_algo(
        block: &Value,
        slot: u64,
        tx_index: u16,
        expected_msg_hash: &MessageHash32,
        hash_algo: MessageHashAlgo,
    ) -> Result<Option<ResolvedTransaction>> {
        let block_time = block.get("blockTime").and_then(|v| v.as_i64());
        let Some(arr) = block.get("transactions").and_then(|t| t.as_array()) else {
            return Ok(None);
        };
        let start = usize::from(tx_index);
        if start >= arr.len() {
            return Ok(None);
        }
        let end = if tx_index == TX_INDEX_OVERFLOW_SENTINEL && arr.len() > start + 1 {
            arr.len()
        } else {
            start + 1
        };
        for (idx, tx_entry) in arr[start..end].iter().enumerate() {
            let real_idx = start + idx;
            let tx_ref = tx_entry.get("transaction").unwrap_or(&Value::Null);
            let is_v1 = tx_entry
                .get("version")
                .and_then(Value::as_u64)
                == Some(1);
            let (sig, Some(msg_hash)) = extract_ids_from_tx_value(tx_ref, is_v1, hash_algo)? else {
                continue;
            };
            if &msg_hash != expected_msg_hash {
                continue;
            }
            let tx_val = tx_ref.clone();
            let version_val = tx_entry
                .get("version")
                .cloned()
                .unwrap_or_else(|| Value::String("legacy".to_owned()));
            let meta_val = tx_entry.get("meta").cloned().unwrap_or(Value::Null);
            return Ok(Some(ResolvedTransaction {
                slot,
                block_time,
                tx_index: u32::try_from(real_idx).context("tx_index exceeds u32::MAX")?,
                signature: sig,
                message_hash: Some(msg_hash),
                version: version_val,
                transaction: tx_val,
                meta: meta_val,
            }));
        }
        Ok(None)
    }

    pub async fn resolve_by_locator(
        &self,
        locator: TxLocator,
        opts: GetTransactionOptions,
    ) -> Result<Option<ResolvedTransaction>> {
        let Some(block) = self.fetch_block_value(locator.slot(), opts).await? else {
            return Ok(None);
        };
        Self::resolve_by_locator_from_block_value_with_algo(&block, locator, opts.hash_algo)
    }

    pub fn resolve_by_locator_from_block_value(
        block: &Value,
        locator: TxLocator,
    ) -> Result<Option<ResolvedTransaction>> {
        Self::resolve_by_locator_from_block_value_with_algo(
            block,
            locator,
            MessageHashAlgo::Blake3,
        )
    }

    pub fn resolve_by_locator_from_block_value_with_algo(
        block: &Value,
        locator: TxLocator,
        hash_algo: MessageHashAlgo,
    ) -> Result<Option<ResolvedTransaction>> {
        let block_time = block.get("blockTime").and_then(|v| v.as_i64());
        let Some(arr) = block.get("transactions").and_then(|t| t.as_array()) else {
            return Ok(None);
        };
        let idx = locator.tx_index() as usize;
        let Some(tx_entry) = arr.get(idx) else {
            return Ok(None);
        };
        let tx_val = tx_entry.get("transaction").cloned().unwrap_or(Value::Null);
        let version_val = tx_entry
            .get("version")
            .cloned()
            .unwrap_or_else(|| json!("legacy"));
        let is_v1 = version_val.as_u64() == Some(1);
        let (sig, msg_hash) = extract_ids_from_tx_value(&tx_val, is_v1, hash_algo)?;
        let meta_val = tx_entry.get("meta").cloned().unwrap_or(Value::Null);
        Ok(Some(ResolvedTransaction {
            slot: locator.slot(),
            block_time,
            tx_index: locator.tx_index(),
            signature: sig,
            message_hash: msg_hash,
            version: version_val,
            transaction: tx_val,
            meta: meta_val,
        }))
    }

    /// Batched fetch by locators: fetches each unique slot once from remote `getBlock` (zero `BTreeMap`).
    pub async fn resolve_batch_by_locators(
        &self,
        locators: &[TxLocator],
        opts: GetTransactionOptions,
    ) -> Result<Vec<(TxLocator, Option<ResolvedTransaction>)>> {
        if locators.is_empty() {
            return Ok(Vec::new());
        }
        let plan = SlotTxBatchPlan::from_locators(locators);
        let mut results: Vec<(TxLocator, Option<ResolvedTransaction>)> =
            locators.iter().map(|&l| (l, None)).collect();
        for planned in plan.slots {
            let Some(block) = self.fetch_block_value(planned.slot, opts).await? else {
                continue;
            };
            for (pos, tx_idx) in planned.targets {
                if let Some(loc) = TxLocator::try_new(planned.slot, tx_idx) {
                    results[pos].1 = Self::resolve_by_locator_from_block_value_with_algo(
                        &block,
                        loc,
                        opts.hash_algo,
                    )?;
                }
            }
        }
        Ok(results)
    }

    /// Dense-slot filtered fetch over remote JSON `getBlock` (matches static + loaded addresses).
    pub async fn resolve_slot_for_account(
        &self,
        slot: u64,
        account: &Pubkey32,
        opts: GetTransactionOptions,
    ) -> Result<Vec<ResolvedTransaction>> {
        let json_opts = GetTransactionOptions {
            encoding: TransactionEncoding::Json,
            max_supported_transaction_version: opts.max_supported_transaction_version,
            hash_algo: opts.hash_algo,
        };
        let Some(block) = self.fetch_block_value(slot, json_opts).await? else {
            return Ok(Vec::new());
        };
        let target_b58 = format_pubkey_bs58(account);
        let Some(arr) = block.get("transactions").and_then(|t| t.as_array()) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (idx, tx_entry) in arr.iter().enumerate() {
            let mut matched = false;
            if let Some(keys) = tx_entry
                .pointer("/transaction/message/accountKeys")
                .and_then(|v| v.as_array())
            {
                matched = keys.iter().any(|k| k.as_str() == Some(target_b58.as_str()));
            }
            if !matched {
                for ptr in ["/meta/loadedAddresses/writable", "/meta/loadedAddresses/readonly"] {
                    if let Some(keys) = tx_entry.pointer(ptr).and_then(|v| v.as_array())
                        && keys.iter().any(|k| k.as_str() == Some(target_b58.as_str()))
                    {
                        matched = true;
                        break;
                    }
                }
            }
            if matched
                && let Some(loc) = TxLocator::try_new(slot, idx as u32)
                && let Some(res) = Self::resolve_by_locator_from_block_value(&block, loc)?
            {
                out.push(res);
            }
        }
        Ok(out)
    }
}

fn extract_ids_from_tx_value(
    tx_val: &Value,
    is_v1: bool,
    hash_algo: MessageHashAlgo,
) -> Result<(Signature64, Option<MessageHash32>)> {
    if let Some(arr) = tx_val.as_array()
        && let Some(b64) = arr.first().and_then(|v| v.as_str())
    {
        let wire = BASE64.decode(b64).context("decode base64 transaction")?;
        let sig = extract_first_signature_from_wire(&wire, Some(is_v1))?;
        let msg = extract_message_hash_from_wire_with_algo(&wire, Some(is_v1), hash_algo)?;
        return Ok((sig, Some(msg)));
    }
    if let Some(sigs) = tx_val.get("signatures").and_then(|v| v.as_array())
        && let Some(first_str) = sigs.first().and_then(|v| v.as_str())
    {
        let sig = parse_signature(first_str).map_err(anyhow::Error::msg)?;
        return Ok((sig, None));
    }
    bail!("unsupported transaction format in remote getBlock response")
}
