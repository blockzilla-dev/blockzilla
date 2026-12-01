//! Minimal tutorial reader that exports USDC token balances over HTTPS.
//!
//! For production exports with parallel workers and custom mints, use:
//! `blockzilla token-dump --epoch 1094 --mint EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`

use std::{error::Error, num::NonZeroU32};

use blockzilla_compact_v2_reader::archive::{
    ArchiveInstructionSourceExt, CompactV2Archive, ExecutionStatus, ScanRequest, TokenBalanceSide,
};
use serde_json::json;

const ARCHIVE_BASE: &str =
    "https://pub-97348740d6ef467aa2f1b4b62daa98dc.r2.dev/compact-v2/blockzilla-20261004";
const USDC_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

fn encode_32(bytes: [u8; 32]) -> String {
    let mut out = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let len = usize::from(five8::encode_32(&bytes, &mut out));
    String::from_utf8(out[..len].to_vec()).expect("five8 ASCII")
}

fn encode_64(bytes: &[u8; 64]) -> String {
    let mut out = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
    let len = usize::from(five8::encode_64(bytes, &mut out));
    String::from_utf8(out[..len].to_vec()).expect("five8 ASCII")
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let epoch: u64 = args.next().as_deref().unwrap_or("1094").parse()?;
    let max_blocks: u32 = args.next().as_deref().unwrap_or("20").parse()?;
    let max_blocks = NonZeroU32::new(max_blocks).ok_or("max-blocks must be at least 1")?;

    let mut mint = [0u8; 32];
    five8::decode_32(USDC_MINT, &mut mint).map_err(|_| "USDC mint must be 32 bytes")?;

    let cache = std::env::current_dir()?.join(".blockzilla-cache");
    let epoch_url = format!("{ARCHIVE_BASE}/epoch-{epoch}");
    let mut archive = CompactV2Archive::open_epoch_url(&epoch_url, epoch, &cache)?;

    let range = archive.bounded_range(0, max_blocks)?;
    let request = ScanRequest::bounded(range)
        .without_instructions()
        .without_required_signers()
        .with_token_balances_for([mint]);

    let mut rows = 0u64;
    let receipt = archive.for_each_block(&request, |block| {
        for tx in block.transaction_views() {
            let status = match tx.header.status {
                ExecutionStatus::Succeeded => "succeeded",
                ExecutionStatus::Failed => "failed",
                ExecutionStatus::Unknown(_) => "unknown",
            };
            let signature = tx.primary_signature.map(encode_64);
            for balance in tx.token_balances {
                let side = match balance.side {
                    TokenBalanceSide::Pre => "pre",
                    TokenBalanceSide::Post => "post",
                };
                println!(
                    "{}",
                    json!({
                        "slot": block.header.slot,
                        "tx_index": tx.header.tx_index,
                        "signature": signature,
                        "execution_status": status,
                        "side": side,
                        "account_index": balance.account_index,
                        "mint": balance.mint.map(encode_32),
                        "owner": balance.owner.map(encode_32),
                        "amount": balance.amount.to_string(),
                        "decimals": balance.decimals,
                    })
                );
                rows += 1;
            }
        }
        Ok(())
    })?;

    eprintln!(
        "Read {} blocks and wrote {} USDC token balance rows",
        receipt.blocks, rows
    );
    Ok(())
}
