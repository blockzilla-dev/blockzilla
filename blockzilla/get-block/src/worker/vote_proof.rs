//! Recover ambiguous TowerSync instruction bytes from transaction signatures.
//!
//! The archive decoder can retain both the current and the historical wire
//! forms. Use the same whole-message serializer and proof as the native reader
//! before exposing either form as Solana JSON instruction data.
#[allow(dead_code)]
#[path = "../../../../crates/compact-v2/blockzilla-compact-v2-reader/src/signed_message.rs"]
pub(super) mod signed_message;

use super::*;
use blockzilla_archive_v2::ArchiveV2HotInstruction;
use signed_message::{
    MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS, ResolvedAddressTableLookup, SelectedSignedMessage,
    SignedInstructionCandidates, SignedMessageCandidates, SignedMessageError, SignedMessageVersion,
    SignedTransactionConfig, VoteHashResolver, reconstruct_instruction_data_candidates,
};
#[cfg(not(target_arch = "wasm32"))]
use signed_message::select_signed_message_candidate_ed25519;
#[cfg(target_arch = "wasm32")]
use signed_message::select_signed_message_candidate;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(inline_js = r#"
let _nodeCrypto = null;
let _nodeCryptoChecked = false;
const ED25519_SPKI_PREFIX = new Uint8Array([
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);
function getNodeCrypto() {
    if (!_nodeCryptoChecked) {
        _nodeCryptoChecked = true;
        try {
            const p = globalThis.process;
            const c = p && typeof p.getBuiltinModule === 'function'
                ? p.getBuiltinModule('node:crypto')
                : null;
            if (c && typeof c.createPublicKey === 'function' && typeof c.verify === 'function') {
                _nodeCrypto = c;
            }
        } catch (_) {
            _nodeCrypto = null;
        }
    }
    return _nodeCrypto;
}
export function bzNativeEd25519Verify(pubkey32, sig64, message) {
    const c = getNodeCrypto();
    if (!pubkey32) return c !== null;
    if (!c) return false;
    try {
        const der = new Uint8Array(44);
        der.set(ED25519_SPKI_PREFIX, 0);
        der.set(pubkey32, 12);
        const keyObj = c.createPublicKey({ key: der, format: 'der', type: 'spki' });
        return c.verify(null, message, keyObj, sig64) === true;
    } catch (_) {
        return false;
    }
}
"#)]
extern "C" {
    fn bzNativeEd25519Verify(pubkey32: &JsValue, sig64: &JsValue, message: &JsValue) -> bool;
}

#[cfg(target_arch = "wasm32")]
pub(super) fn native_ed25519_available() -> bool {
    bzNativeEd25519Verify(&JsValue::NULL, &JsValue::NULL, &JsValue::NULL)
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn native_ed25519_available() -> bool {
    false
}

#[cfg(target_arch = "wasm32")]
fn verify_ed25519_native(signer: &[u8; 32], signature: &[u8; 64], message: &[u8]) -> bool {
    // SAFETY: `bzNativeEd25519Verify` is a synchronous JS/BoringSSL call that
    // never re-enters WASM or grows linear memory while views are alive.
    unsafe {
        let pk_view = js_sys::Uint8Array::view(signer);
        let sig_view = js_sys::Uint8Array::view(signature);
        let msg_view = js_sys::Uint8Array::view(message);
        bzNativeEd25519Verify(pk_view.as_ref(), sig_view.as_ref(), msg_view.as_ref())
    }
}

#[cfg(target_arch = "wasm32")]
fn select_signed_message_candidate_ed25519(
    message: &SignedMessageCandidates<'_>,
    max_combinations: usize,
    signatures: &[[u8; 64]],
) -> std::result::Result<SelectedSignedMessage, SignedMessageError> {
    let required = usize::from(message.header.num_required_signatures);
    if signatures.len() != required {
        return Err(SignedMessageError::RequiredSignatureCountMismatch {
            required,
            signatures: signatures.len(),
        });
    }
    let first_signature = signatures.first().ok_or(SignedMessageError::NoSignatures)?;
    let signer_pubkeys = message.static_account_keys.get(..required).ok_or(
        SignedMessageError::RequiredSignaturesExceedStaticKeys {
            required: message.header.num_required_signatures,
            static_keys: message.static_account_keys.len(),
        },
    )?;
    let first_signer = signer_pubkeys
        .first()
        .ok_or(SignedMessageError::NoSignatures)?;
    let selected = select_signed_message_candidate(message, max_combinations, |signed_message| {
        verify_ed25519_native(first_signer, first_signature, signed_message)
    })?;
    for (signer_index, (signer, signature)) in signer_pubkeys
        .iter()
        .zip(signatures)
        .enumerate()
        .skip(1)
    {
        if !verify_ed25519_native(signer, signature, &selected.signed_message) {
            return Err(SignedMessageError::SignatureVerificationFailed { signer_index });
        }
    }
    Ok(selected)
}

/// Resolve a TowerSync message only when its erased wire form needs proof.
pub(super) fn resolve_message(
    message: &mut ArchiveV2HotMessagePayload,
    resolver: &mut Resolver<'_>,
    signatures: &[u8],
) -> std::result::Result<(), String> {
    if !instructions(message).iter().any(|ix| ambiguous(&ix.data)) {
        return Ok(());
    }

    let selected = {
        let (header, static_keys, recent_hash, lookups) = match &*message {
            ArchiveV2HotMessagePayload::Legacy(message) => (
                message.header,
                &message.account_keys,
                &message.recent_blockhash,
                &[][..],
            ),
            ArchiveV2HotMessagePayload::V0(message) => (
                message.header,
                &message.account_keys,
                &message.recent_blockhash,
                message.address_table_lookups.as_slice(),
            ),
            ArchiveV2HotMessagePayload::V1(message) => (
                message.header,
                &message.account_keys,
                &message.recent_blockhash,
                &[][..],
            ),
        };
        let signatures = checked_signatures(header.num_required_signatures, signatures)?;
        if static_keys.len() > 256 {
            return Err("TowerSync signed message has more than 256 static account keys".into());
        }
        let mut resolved_keys = Vec::with_capacity(static_keys.len());
        for key in static_keys {
            resolved_keys.push(resolver.resolve_pubkey_bytes(*key)?);
        }
        let recent_hash = resolver.resolve_recent_blockhash_bytes(recent_hash)?;
        let mut resolved_lookups = Vec::with_capacity(lookups.len());
        for lookup in lookups {
            resolved_lookups.push(ResolvedAddressTableLookup {
                account_key: resolver.resolve_pubkey_bytes(lookup.account_key)?,
                writable_indexes: &lookup.writable_indexes,
                readonly_indexes: &lookup.readonly_indexes,
            });
        }
        select_message(
            message,
            &resolved_keys,
            recent_hash,
            &resolved_lookups,
            &VoteResolver(resolver),
            &signatures,
        )?
    };
    apply_selection(message, selected)
}

/// Resolve an ambiguous `VoteTowerSync` message and return its already-verified
/// serialized wire bytes directly so `block_base64` skips a second pass of key
/// resolution and message serialization.
pub(super) fn resolve_message_wire(
    message: &ArchiveV2HotMessagePayload,
    resolver: &mut Resolver<'_>,
    signatures: &[u8],
    resolved_keys: &mut Vec<[u8; 32]>,
    lookup_keys: &mut Vec<[u8; 32]>,
    wire_message: &mut Vec<u8>,
) -> std::result::Result<Option<u8>, String> {
    if !instructions(message).iter().any(|ix| ambiguous(&ix.data)) {
        return Ok(None);
    }

    let (header, static_keys, recent_hash, lookups) = match message {
        ArchiveV2HotMessagePayload::Legacy(message) => (
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &[][..],
        ),
        ArchiveV2HotMessagePayload::V0(message) => (
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            message.address_table_lookups.as_slice(),
        ),
        ArchiveV2HotMessagePayload::V1(message) => (
            message.header,
            &message.account_keys,
            &message.recent_blockhash,
            &[][..],
        ),
    };
    let signatures = checked_signatures(header.num_required_signatures, signatures)?;
    if static_keys.len() > 256 {
        return Err("TowerSync signed message has more than 256 static account keys".into());
    }
    resolved_keys.clear();
    resolved_keys.reserve(static_keys.len());
    for key in static_keys {
        resolved_keys.push(resolver.resolve_pubkey_bytes(*key)?);
    }
    let recent_hash = resolver.resolve_recent_blockhash_bytes(recent_hash)?;
    lookup_keys.clear();
    lookup_keys.reserve(lookups.len());
    for lookup in lookups {
        lookup_keys.push(resolver.resolve_pubkey_bytes(lookup.account_key)?);
    }
    let resolved_lookups: Vec<ResolvedAddressTableLookup<'_>> = lookups
        .iter()
        .zip(lookup_keys.iter())
        .map(|(lookup, &account_key)| ResolvedAddressTableLookup {
            account_key,
            writable_indexes: &lookup.writable_indexes,
            readonly_indexes: &lookup.readonly_indexes,
        })
        .collect();
    let selected = select_message(
        message,
        resolved_keys,
        recent_hash,
        &resolved_lookups,
        &VoteResolver(resolver),
        &signatures,
    )?;
    *wire_message = selected.signed_message;
    Ok(Some(header.num_required_signatures))
}

fn checked_signatures(required: u8, bytes: &[u8]) -> std::result::Result<Vec<[u8; 64]>, String> {
    let expected = usize::from(required)
        .checked_mul(64)
        .ok_or_else(|| "TowerSync signature byte count overflows".to_string())?;
    if bytes.len() != expected {
        return Err(format!(
            "TowerSync message requires {required} signatures ({expected} bytes), but the archive supplied {} bytes",
            bytes.len()
        ));
    }
    bytes
        .chunks_exact(64)
        .map(|bytes| {
            bytes
                .try_into()
                .map_err(|_| "TowerSync signature does not have 64 bytes".to_string())
        })
        .collect()
}

struct VoteResolver<'r, 's>(&'r Resolver<'s>);

impl VoteHashResolver for VoteResolver<'_, '_> {
    fn resolve_vote_hash(
        &self,
        block_id: u32,
        kind: signed_message::VoteHashKind,
    ) -> std::result::Result<[u8; 32], SignedMessageError> {
        let worker_kind = match kind {
            signed_message::VoteHashKind::Bank => VoteHashKind::Bank,
            signed_message::VoteHashKind::BlockId => VoteHashKind::BlockId,
        };
        self.0
            .resolve_vote_hash_ref(ArchiveV2VoteHashRef::Block(block_id), worker_kind)
            .map_err(|_| SignedMessageError::MissingVoteHash { block_id, kind })
    }
}

fn select_message(
    message: &ArchiveV2HotMessagePayload,
    static_keys: &[[u8; 32]],
    recent_blockhash: [u8; 32],
    lookups: &[ResolvedAddressTableLookup<'_>],
    vote_hashes: &dyn VoteHashResolver,
    signatures: &[[u8; 64]],
) -> std::result::Result<SelectedSignedMessage, String> {
    let (header, version) = match message {
        ArchiveV2HotMessagePayload::Legacy(message) => {
            (message.header, SignedMessageVersion::Legacy)
        }
        ArchiveV2HotMessagePayload::V0(message) => (
            message.header,
            SignedMessageVersion::V0 {
                address_table_lookups: lookups,
            },
        ),
        ArchiveV2HotMessagePayload::V1(message) => (
            message.header,
            SignedMessageVersion::V1 {
                config: SignedTransactionConfig {
                    priority_fee: message.config.priority_fee,
                    compute_unit_limit: message.config.compute_unit_limit,
                    loaded_accounts_data_size_limit: message.config.loaded_accounts_data_size_limit,
                    heap_size: message.config.heap_size,
                },
            },
        ),
    };
    let instructions = instructions(message);
    let choices = instructions
        .iter()
        .map(|instruction| {
            reconstruct_instruction_data_candidates(&instruction.data, Some(vote_hashes)).map_err(
                |error| format!("reconstruct TowerSync signed-message instruction: {error}"),
            )
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let candidates = instructions
        .iter()
        .zip(&choices)
        .map(
            |(instruction, data_candidates)| SignedInstructionCandidates {
                program_id_index: instruction.program_id_index,
                accounts: &instruction.accounts,
                data_candidates,
            },
        )
        .collect::<Vec<_>>();
    select_signed_message_candidate_ed25519(
        &SignedMessageCandidates {
            version,
            header,
            static_account_keys: static_keys,
            recent_blockhash,
            instructions: &candidates,
        },
        MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS,
        signatures,
    )
    .map_err(|error| format!("prove TowerSync instruction bytes: {error}"))
}

fn apply_selection(
    message: &mut ArchiveV2HotMessagePayload,
    selected: SelectedSignedMessage,
) -> std::result::Result<(), String> {
    let instructions = match message {
        ArchiveV2HotMessagePayload::Legacy(message) => &mut message.instructions,
        ArchiveV2HotMessagePayload::V0(message) => &mut message.instructions,
        ArchiveV2HotMessagePayload::V1(message) => &mut message.instructions,
    };
    if selected.instruction_data.len() != instructions.len() {
        return Err("TowerSync proof instruction count differs from the decoded message".into());
    }
    for (instruction, bytes) in instructions.iter_mut().zip(selected.instruction_data) {
        if ambiguous(&instruction.data) {
            instruction.data = ArchiveV2HotInstructionData::Raw(bytes);
        }
    }
    Ok(())
}

fn instructions(message: &ArchiveV2HotMessagePayload) -> &[ArchiveV2HotInstruction] {
    match message {
        ArchiveV2HotMessagePayload::Legacy(message) => &message.instructions,
        ArchiveV2HotMessagePayload::V0(message) => &message.instructions,
        ArchiveV2HotMessagePayload::V1(message) => &message.instructions,
    }
}

fn ambiguous(data: &ArchiveV2HotInstructionData) -> bool {
    matches!(
        data,
        ArchiveV2HotInstructionData::VoteTowerSync(_)
            | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { .. }
    )
}
