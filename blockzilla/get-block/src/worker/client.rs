//! Local reconstruction from a checked resolution object and a parts frame.
//! The renderer uses the same codec as the Worker. It does not fetch objects.

use super::*;
use crate::slot_resolution::{self, LocatorV1};

pub const PARTS_HEADER_LEN: usize = 64;
pub const MAX_PARTS_BYTES: usize = PARTS_HEADER_LEN + 16 * 1024 * 1024 + 8 * 1024 * 1024;

/// Wall time and, where available, CPU time for this process. CPU time includes
/// all process threads; it is not a Cloudflare CPU billing measurement.
#[derive(Debug, Serialize)]
pub struct ClientStepTime {
    pub elapsed_ms: f64,
    pub process_cpu_ms: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct ClientRenderProfile {
    pub slot: u64,
    pub transactions: u32,
    pub resolution_bytes: usize,
    pub parts_bytes: usize,
    pub compressed_block_bytes: usize,
    pub decoded_block_bytes: usize,
    pub signature_bytes: usize,
    pub json_bytes: usize,
    pub resolution_decode: ClientStepTime,
    pub parts_validate: ClientStepTime,
    pub block_decode: ClientStepTime,
    pub access_decode: ClientStepTime,
    pub json_render: ClientStepTime,
    pub total: ClientStepTime,
}

#[derive(Debug, Serialize)]
pub struct ClientWorkload {
    pub slot: u64,
    pub transactions: usize,
    pub instructions: usize,
    pub proof_transactions: usize,
    pub ambiguous_tower_instructions: usize,
    pub raw_instruction_bytes: usize,
    pub max_raw_instruction_bytes: usize,
}

/// Count proof inputs separately from the timed renderer. This does not
/// estimate a native or Worker CPU cost from the input byte count.
pub fn inspect_resolution_parts_workload(
    resolution_bytes: &[u8],
    parts_bytes: &[u8],
) -> std::result::Result<ClientWorkload, String> {
    let resolution = slot_resolution::decode(resolution_bytes)?;
    let locator = resolution.locator();
    let (compressed, _) = validated_parts(&locator, parts_bytes)?;
    let (_, block) = stored::decode_block(
        &offline_source(),
        locator.hot.slot,
        &locator.hot.into(),
        compressed,
    )?;
    let schema = match locator.message_schema {
        slot_resolution::MESSAGE_CURRENT => MessageSchema::Current,
        slot_resolution::MESSAGE_MAY24 => MessageSchema::May24,
        _ => return Err("unsupported client message schema".into()),
    };
    let mut result = ClientWorkload {
        slot: locator.hot.slot,
        transactions: block.tx_rows.len(),
        instructions: 0,
        proof_transactions: 0,
        ambiguous_tower_instructions: 0,
        raw_instruction_bytes: 0,
        max_raw_instruction_bytes: 0,
    };
    for row in &block.tx_rows {
        let message = decode_message(&block, &row, schema)?;
        let instructions = match &message {
            ArchiveV2HotMessagePayload::Legacy(message) => &message.instructions,
            ArchiveV2HotMessagePayload::V0(message) => &message.instructions,
            ArchiveV2HotMessagePayload::V1(message) => &message.instructions,
        };
        let mut proof = false;
        result.instructions += instructions.len();
        for instruction in instructions {
            match &instruction.data {
                ArchiveV2HotInstructionData::VoteTowerSync(_)
                | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { .. } => {
                    result.ambiguous_tower_instructions += 1;
                    proof = true;
                }
                ArchiveV2HotInstructionData::Raw(bytes)
                | ArchiveV2HotInstructionData::UnknownSystem(bytes)
                | ArchiveV2HotInstructionData::UnknownVote(bytes) => {
                    result.raw_instruction_bytes += bytes.len();
                    result.max_raw_instruction_bytes =
                        result.max_raw_instruction_bytes.max(bytes.len());
                }
                _ => {}
            }
        }
        result.proof_transactions += usize::from(proof);
    }
    Ok(result)
}

struct StepTimer {
    wall: f64,
    cpu: Option<f64>,
}

impl StepTimer {
    fn start() -> Self {
        Self {
            wall: now_ms(),
            cpu: process_cpu_ms(),
        }
    }

    fn finish(self) -> ClientStepTime {
        ClientStepTime {
            elapsed_ms: (now_ms() - self.wall).max(0.0),
            process_cpu_ms: self
                .cpu
                .zip(process_cpu_ms())
                .and_then(|(start, end)| (end >= start).then_some(end - start)),
        }
    }
}

#[cfg(all(target_os = "macos", target_pointer_width = "64"))]
fn process_cpu_ms() -> Option<f64> {
    unsafe extern "C" {
        fn clock() -> std::ffi::c_ulong;
    }
    // The macOS SDK defines clock_t as unsigned long and CLOCKS_PER_SEC as
    // 1,000,000. No pointer crosses this C ABI boundary.
    let value = unsafe { clock() };
    (value != std::ffi::c_ulong::MAX).then_some(value as f64 / 1000.0)
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
fn process_cpu_ms() -> Option<f64> {
    unsafe extern "C" {
        fn clock() -> std::ffi::c_long;
    }
    // Linux uses signed long clock_t and the POSIX 1,000,000 ticks per second.
    let value = unsafe { clock() };
    (value >= 0).then_some(value as f64 / 1000.0)
}

#[cfg(not(all(
    any(target_os = "macos", target_os = "linux"),
    target_pointer_width = "64"
)))]
fn process_cpu_ms() -> Option<f64> {
    None
}

/// Render a full Base64 JSON-RPC getBlock response with id 1 from two local files.
/// The caller must trust the downloaded resolution source. SHA256 detects a
/// mismatch between the parts frame and that resolution; it is not a signature.
pub async fn render_resolution_parts_json(
    resolution_bytes: &[u8],
    parts_bytes: &[u8],
    include_rewards: bool,
) -> std::result::Result<Vec<u8>, String> {
    render_resolution_parts_json_profiled(resolution_bytes, parts_bytes, include_rewards)
        .await
        .map(|(json, _)| json)
}

pub async fn render_resolution_parts_json_profiled(
    resolution_bytes: &[u8],
    parts_bytes: &[u8],
    include_rewards: bool,
) -> std::result::Result<(Vec<u8>, ClientRenderProfile), String> {
    let total = StepTimer::start();
    let stage = StepTimer::start();
    let resolution = slot_resolution::decode_checked(resolution_bytes)?;
    let locator = resolution.locator();
    let resolution_decode = stage.finish();

    let stage = StepTimer::start();
    let (compressed, signatures) = validated_parts(&locator, parts_bytes)?;
    let parts_validate = stage.finish();

    let source = offline_source();
    let row: ArchiveV2HotBlockIndexRow = locator.hot.into();
    let stage = StepTimer::start();
    let (decoded_len, block) = stored::decode_block(&source, locator.hot.slot, &row, compressed)?;
    if block.header.parent_slot != locator.parent_slot {
        return Err("parts block parent differs from the resolution".into());
    }
    let block_decode = stage.finish();

    let stage = StepTimer::start();
    let access: FullAccessData = resolution.into_access(signatures.to_vec())?.into();
    validate_access_blob(&access, &row)?;
    if block
        .tx_rows
        .iter()
        .map(|tx| tx.signature_count)
        .ne(access.signature_counts.iter().copied())
    {
        return Err("parts transaction signature counts differ from the resolution".into());
    }
    let access_decode = stage.finish();
    let fetched = FetchedHotBlock {
        epoch: locator.epoch,
        index_row: ArchiveV2GetBlockIndexRow {
            block_offset: row.compressed_offset,
            block_len: row.compressed_len,
            access_offset: 0,
            access_len: 0,
        },
        row,
        decoded_len,
        block,
        access: Some(FetchedAccess::Full(access)),
        message_schema: match locator.message_schema {
            slot_resolution::MESSAGE_CURRENT => MessageSchema::Current,
            slot_resolution::MESSAGE_MAY24 => MessageSchema::May24,
            _ => return Err("unsupported client message schema".into()),
        },
        metadata_schema: match locator.metadata_schema {
            slot_resolution::METADATA_CURRENT => MetadataSchema::Current,
            slot_resolution::METADATA_LEGACY => MetadataSchema::Legacy,
            _ => return Err("unsupported client metadata schema".into()),
        },
    };
    let stage = StepTimer::start();
    let full_access = fetched
        .access
        .as_ref()
        .and_then(FetchedAccess::full)
        .ok_or("client block access is missing")?;
    let mut writer = JsonByteWriter::with_capacity(full_json_capacity_hint(&fetched, full_access));
    stream_json_rpc_success_prefix(&mut writer);
    block_base64::stream_full_value_into(
        &source,
        &fetched,
        GetBlockConfig {
            transaction_details: TransactionDetails::Full,
            rewards: include_rewards,
        },
        &mut writer,
    )
    .await?;
    stream_json_rpc_success_suffix(&mut writer, &Value::from(1))?;
    let json = writer.into_inner();
    let json_render = stage.finish();
    if source.storage_metrics.snapshot() != StorageSnapshot::default() {
        return Err("client renderer attempted an archive operation".into());
    }
    let profile = ClientRenderProfile {
        slot: locator.hot.slot,
        transactions: locator.hot.tx_count,
        resolution_bytes: resolution_bytes.len(),
        parts_bytes: parts_bytes.len(),
        compressed_block_bytes: compressed.len(),
        decoded_block_bytes: decoded_len,
        signature_bytes: signatures.len(),
        json_bytes: json.len(),
        resolution_decode,
        parts_validate,
        block_decode,
        access_decode,
        json_render,
        total: total.finish(),
    };
    Ok((json, profile))
}

fn validated_parts<'a>(
    locator: &LocatorV1,
    bytes: &'a [u8],
) -> std::result::Result<(&'a [u8], &'a [u8]), String> {
    if bytes.len() < PARTS_HEADER_LEN || bytes.len() > MAX_PARTS_BYTES || &bytes[..8] != b"BZPART2!"
    {
        return Err("invalid client parts header or byte length".into());
    }
    let number = |offset| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
    let hot_len = locator.hot.compressed_len as usize;
    let sig_len = locator.signature_bytes()?;
    let expected = PARTS_HEADER_LEN
        .checked_add(hot_len)
        .and_then(|length| length.checked_add(sig_len))
        .ok_or("client parts byte length overflows")?;
    if number(8) != locator.hot.slot
        || number(16) != hot_len as u64
        || number(24) != sig_len as u64
        || bytes.len() != expected
    {
        return Err("client parts slot or byte lengths differ from the resolution".into());
    }
    if Sha256::digest(locator.wincode_bytes()?).as_slice() != &bytes[32..64] {
        return Err("client parts locator SHA256 differs from the resolution".into());
    }
    let hot_end = PARTS_HEADER_LEN + hot_len;
    Ok((&bytes[PARTS_HEADER_LEN..hot_end], &bytes[hot_end..]))
}

pub(super) fn offline_source() -> WorkerSource {
    WorkerSource {
        archive_prefix: String::new(),
        backend: ArchiveBackend::S3(S3Source::default()),
        profile: None,
        backend_read: BackendReadTracker::default(),
        storage_metrics: StorageMetrics::default(),
        stored_compact: true,
        use_dense_slot_index: true,
        cache: None,
        object_sizes: Rc::new(RefCell::new(BTreeMap::new())),
        message_schema_overrides: BTreeMap::new(),
        metadata_schema_override: None,
        cache_write_bytes: Rc::new(Cell::new(0)),
        resolution: None,
        native_reader: None,
        slot_bundle: None,
        foundation_lookup: None,
        foundation_prepared: Rc::new(RefCell::new(None)),
        index_mirror: None,
    }
}
