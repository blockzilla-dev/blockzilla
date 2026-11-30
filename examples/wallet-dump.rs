//! Minimal tutorial reader that exports transactions signed by one well-known wallet.
//!
//! For production exports with parallel workers and custom keys, use:
//! `blockzilla wallet-dump --epoch 1094 --key FpwQQhQQoEaVu3WU2qZMfF1hx48YyfwsLoRgXG83E99Q`

use std::{error::Error, num::NonZeroU32};

use blockzilla_compact_v2_reader::archive::{
    ArchiveInstructionSourceExt, CompactV2Archive, ScanRequest,
};
use serde_json::json;

const ARCHIVE_BASE: &str =
    "https://pub-97348740d6ef467aa2f1b4b62daa98dc.r2.dev/compact-v2/blockzilla-20261004";
const EXAMPLE_SIGNER_WALLET: &str = "FpwQQhQQoEaVu3WU2qZMfF1hx48YyfwsLoRgXG83E99Q";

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

    let mut wallet = [0u8; 32];
    five8::decode_32(EXAMPLE_SIGNER_WALLET, &mut wallet)
        .map_err(|_| "wallet pubkey must be 32 bytes")?;

    let cache = std::env::current_dir()?.join(".blockzilla-cache");
    let epoch_url = format!("{ARCHIVE_BASE}/epoch-{epoch}");
    let mut archive = CompactV2Archive::open_epoch_url(&epoch_url, epoch, &cache)?;

    let range = archive.bounded_range(0, max_blocks)?;
    let request = ScanRequest::bounded(range)
        .without_instructions()
        .with_required_signer(wallet);

    let mut matched = 0u64;
    let receipt = archive.for_each_block(&request, |block| {
        for tx in block.transaction_views() {
            if tx.required_signers.contains(&wallet) {
                let signature = tx.primary_signature.map(encode_64);
                println!(
                    "{}",
                    json!({
                        "signature": signature,
                        "slot": block.header.slot,
                        "status": format!("{:?}", tx.header.status),
                        "tx_index": tx.header.tx_index,
                    })
                );
                matched += 1;
            }
        }
        Ok(())
    })?;

    eprintln!(
        "Read {} blocks and matched {} signed transactions",
        receipt.blocks, matched
    );
    Ok(())
}
