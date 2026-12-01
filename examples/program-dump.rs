//! Minimal tutorial reader that exports Pump.fun outer and CPI calls over HTTPS.
//!
//! For production exports with parallel workers and custom keys, use:
//! `blockzilla program-dump --epoch 1095 --key 6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P`

use std::{error::Error, num::NonZeroU32};

use blockzilla_compact_v2_reader::archive::{
    ArchiveInstructionSourceExt, CompactV2Archive, ScanRequest,
};
use serde_json::json;

const ARCHIVE_BASE: &str =
    "https://pub-97348740d6ef467aa2f1b4b62daa98dc.r2.dev/compact-v2/blockzilla-20261004";
const PUMP_FUN_PROGRAM: &str = "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P";

fn encode_64(bytes: &[u8; 64]) -> String {
    let mut out = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
    let len = usize::from(five8::encode_64(bytes, &mut out));
    String::from_utf8(out[..len].to_vec()).expect("five8 ASCII")
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let epoch: u64 = args.next().as_deref().unwrap_or("1095").parse()?;
    let max_blocks: u32 = args.next().as_deref().unwrap_or("20").parse()?;
    let max_blocks = NonZeroU32::new(max_blocks).ok_or("max-blocks must be at least 1")?;

    let mut program = [0u8; 32];
    five8::decode_32(PUMP_FUN_PROGRAM, &mut program)
        .map_err(|_| "Pump.fun program ID must be 32 bytes")?;

    let cache = std::env::current_dir()?.join(".blockzilla-cache");
    let epoch_url = format!("{ARCHIVE_BASE}/epoch-{epoch}");
    let mut archive = CompactV2Archive::open_epoch_url(&epoch_url, epoch, &cache)?;

    let range = archive.bounded_range(0, max_blocks)?;
    let mut request = ScanRequest::bounded(range)
        .with_instruction_programs_for([program])
        .with_selected_primary_signatures();
    request.require_complete_cpi = true;

    let mut matched = 0u64;
    let receipt = archive.for_each_block(&request, |block| {
        for tx in block.transaction_views() {
            if tx
                .instructions
                .iter()
                .any(|ix| ix.program_id == Some(program))
            {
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
        "Read {} blocks and matched {} Pump.fun transactions",
        receipt.blocks, matched
    );
    Ok(())
}
