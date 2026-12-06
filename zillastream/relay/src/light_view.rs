//! Ultra-light binary block stream (`BZL1` / `light-block-v1`) for downstream ZillaNodes.
//!
//! Encodes each confirmed/finalized/invalidated block ONCE into a shared `Bytes` buffer
//! containing only non-vote `(signature, ok)` outcomes, blockhash ancestry, heights, and
//! a compact priority-fee summary (~34 KiB at 64B sigs or ~10 KiB at 16B prefixes).

use crate::{
    bank_server::{Position, STATUS_INTERVAL, accepted, code},
    bank_store::BankStore,
    landed_view::LandedView,
    server::Api,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json,
    body::Body,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use blockzilla_bank_stream_v2::Frame;
use blockzilla_stream_decoder::BankLightSummary;
use bytes::Bytes;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::OnceCell;

pub const LIGHT_MAGIC: &[u8; 4] = b"BZL1";
pub const LIGHT_HEADER_LEN: usize = 156;

pub const KIND_CONFIRMED: u8 = 1;
pub const KIND_FINALIZED: u8 = 2;
pub const KIND_INVALIDATED: u8 = 3;
pub const KIND_GAP: u8 = 4;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LightQuery {
    pub after: Option<String>,
    /// Signature width in bytes: `64` (default, full exact Ed25519 signature) or `16` (128-bit prefix).
    pub sig_bytes: Option<u8>,
}

/// Encode one `BZL1` frame preceded by its 4-byte little-endian byte length.
pub fn encode_light_frame(
    kind: u8,
    sig_bytes: u8,
    slot: u64,
    bank_id: u64,
    parent_slot: u64,
    blockhash: &[u8; 32],
    parent_blockhash: &[u8; 32],
    block_height: u64,
    last_valid_block_height: u64,
    observed_at_unix_ms: u64,
    cursor: &str,
    summary: Option<&BankLightSummary>,
) -> Result<Bytes> {
    ensure!(sig_bytes == 64 || sig_bytes == 16, "invalid_sig_bytes");
    let cursor_bytes = cursor.as_bytes();
    let cursor_len = u16::try_from(cursor_bytes.len()).context("cursor_too_long")?;
    let (fees, hot_accounts, txs) = match summary {
        Some(s) => (
            s.fee_percentiles,
            s.hot_accounts.as_slice(),
            s.transactions.as_slice(),
        ),
        None => ([0u64; 4], &[][..], &[][..]),
    };
    let hot_count = u16::try_from(hot_accounts.len()).context("too_many_hot_accounts")?;
    let tx_count = u16::try_from(txs.len()).context("too_many_light_txs")?;

    let payload_len = LIGHT_HEADER_LEN
        + cursor_bytes.len()
        + hot_accounts.len() * 40
        + txs.len() * (usize::from(sig_bytes) + 1);
    let len_u32 = u32::try_from(payload_len).context("light_frame_too_large")?;

    let mut out = Vec::with_capacity(4 + payload_len);
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(LIGHT_MAGIC);
    out.push(kind);
    out.push(sig_bytes);
    out.extend_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(&bank_id.to_le_bytes());
    out.extend_from_slice(&parent_slot.to_le_bytes());
    out.extend_from_slice(blockhash);
    out.extend_from_slice(parent_blockhash);
    out.extend_from_slice(&block_height.to_le_bytes());
    out.extend_from_slice(&last_valid_block_height.to_le_bytes());
    out.extend_from_slice(&observed_at_unix_ms.to_le_bytes());
    for fee in fees {
        out.extend_from_slice(&fee.to_le_bytes());
    }
    out.extend_from_slice(&hot_count.to_le_bytes());
    out.extend_from_slice(&tx_count.to_le_bytes());
    out.extend_from_slice(&cursor_len.to_le_bytes());
    out.extend_from_slice(cursor_bytes);

    for (pubkey, fee) in hot_accounts {
        out.extend_from_slice(pubkey);
        out.extend_from_slice(&fee.to_le_bytes());
    }
    let width = usize::from(sig_bytes);
    for tx in txs {
        out.extend_from_slice(&tx.signature[..width]);
        out.push(u8::from(tx.ok));
    }
    Ok(Bytes::from(out))
}

async fn render_control(
    view: &LandedView,
    store: &BankStore,
    frame: &Frame,
    sig_bytes: u8,
) -> Result<Option<Bytes>> {
    let event = &frame.envelope.event;
    match event.kind.as_str() {
        "invalidate" => {
            let bank = &event.bank;
            let bytes = encode_light_frame(
                KIND_INVALIDATED,
                sig_bytes,
                bank.slot,
                bank.bank_id,
                bank.parent_slot,
                &bank.blockhash,
                &bank.parent_blockhash,
                event.block_height.unwrap_or(0),
                0,
                event.observed_at_unix_ms,
                &frame.cursor,
                None,
            )?;
            return Ok(Some(bytes));
        }
        "confirmed" | "root" => {}
        _ => return Ok(None),
    }

    let cache_key = format!("{}:{sig_bytes}", frame.sha256);
    let cell: Arc<OnceCell<Option<Bytes>>> = view.get_or_create_light_cell(&cache_key);
    let bytes = cell
        .get_or_try_init(|| async {
            let is_root = event.kind == "root";
            let already_confirmed = is_root && store.retained_confirmation_before(frame);
            let bank = &event.bank;
            let block_height = event.block_height.unwrap_or(0);
            let last_valid_block_height = event
                .recent_blockhash
                .as_ref()
                .map_or(0, |r| r.last_valid_block_height);

            if already_confirmed {
                // Header-only finality upgrade (156 bytes + cursor) when confirmed txs were already sent.
                let encoded = encode_light_frame(
                    KIND_FINALIZED,
                    sig_bytes,
                    bank.slot,
                    bank.bank_id,
                    bank.parent_slot,
                    &bank.blockhash,
                    &bank.parent_blockhash,
                    block_height,
                    last_valid_block_height,
                    event.observed_at_unix_ms,
                    &frame.cursor,
                    None,
                )?;
                return Ok(Some(encoded));
            }

            let digest = event
                .payload_frame_sha256
                .as_deref()
                .context("missing_payload_frame")?;
            let payload = store.chunk(digest).context("dependency_unavailable")?;
            ensure!(payload.source == frame.source, "source_changed");
            event.matches_payload(&payload)?;

            let permit = view.acquire_decoder_permit().await?;
            let cursor = frame.cursor.clone();
            let observed_at = event.observed_at_unix_ms;
            let kind = if is_root {
                KIND_FINALIZED
            } else {
                KIND_CONFIRMED
            };
            let bank_owned = bank.clone();
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let summary = blockzilla_stream_decoder::bank_light_summary(&payload)?;
                let encoded = encode_light_frame(
                    kind,
                    sig_bytes,
                    bank_owned.slot,
                    bank_owned.bank_id,
                    bank_owned.parent_slot,
                    &bank_owned.blockhash,
                    &bank_owned.parent_blockhash,
                    block_height,
                    last_valid_block_height,
                    observed_at,
                    &cursor,
                    Some(&summary),
                )?;
                Ok::<_, anyhow::Error>(Some(encoded))
            })
            .await?
        })
        .await?;
    Ok(bytes.clone())
}

fn failure(status_code: StatusCode, error: &str) -> Response {
    (status_code, Json(json!({"error": error}))).into_response()
}

pub(crate) async fn events(
    State(api): State<Api>,
    query: std::result::Result<Query<LightQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let banks = api.banks.unwrap();
    let store = banks.store;
    let view = banks.public_views.unwrap();

    let Ok(Query(query)) = query else {
        return failure(StatusCode::BAD_REQUEST, "invalid_query");
    };
    let sig_bytes = query.sig_bytes.unwrap_or(64);
    if sig_bytes != 64 && sig_bytes != 16 {
        return failure(StatusCode::BAD_REQUEST, "sig_bytes_must_be_64_or_16");
    }

    let mut after = match accepted(&store, Position { after: query.after }, &headers) {
        Ok(cursor) => cursor,
        Err(error) => {
            let error = code(&error);
            let status = if matches!(error, "source_changed" | "replay_unavailable") {
                StatusCode::GONE
            } else {
                StatusCode::BAD_REQUEST
            };
            return failure(status, error);
        }
    };

    if store.head().status == "failed" {
        return failure(StatusCode::GONE, "source_failed");
    }

    let stream = async_stream::stream! {
        let mut next_poll = tokio::time::Instant::now() + STATUS_INTERVAL;
        loop {
            let notified = store.notify.notified();
            let head = store.head();
            if head.status == "failed" {
                let slot = head.latest_confirmed.as_ref().map_or(0, |c| c.bank.slot);
                if let Ok(gap) = encode_light_frame(
                    KIND_GAP, sig_bytes, slot, 0, 0, &[0; 32], &[0; 32], 0, 0, head.sampled_at_unix_ms, &after, None
                ) {
                    yield Ok::<Bytes, std::io::Error>(gap);
                }
                break;
            }
            if head.status == "live" {
                match store.after(&after) {
                    Ok(Some(frame)) => {
                        let next = frame.cursor.clone();
                        let kind = frame.envelope.event.kind.clone();
                        if matches!(kind.as_str(), "confirmed" | "root" | "invalidate") {
                            let res = render_control(&view, &store, &frame, sig_bytes).await;
                            drop(frame);
                            if store.head().status != "live" {
                                continue;
                            }
                            match res {
                                Ok(Some(bytes)) => yield Ok(bytes),
                                Ok(None) => (),
                                Err(_) => {
                                    let slot = store.head().latest_confirmed.as_ref().map_or(0, |c| c.bank.slot);
                                    if let Ok(gap) = encode_light_frame(
                                        KIND_GAP, sig_bytes, slot, 0, 0, &[0; 32], &[0; 32], 0, 0, store.head().sampled_at_unix_ms, &after, None
                                    ) {
                                        yield Ok(gap);
                                    }
                                    break;
                                }
                            }
                        }
                        after = next;
                        continue;
                    }
                    Ok(None) => (),
                    Err(_) => {
                        let slot = head.latest_confirmed.as_ref().map_or(0, |c| c.bank.slot);
                        if let Ok(gap) = encode_light_frame(
                            KIND_GAP, sig_bytes, slot, 0, 0, &[0; 32], &[0; 32], 0, 0, head.sampled_at_unix_ms, &after, None
                        ) {
                            yield Ok(gap);
                        }
                        break;
                    }
                }
            }
            if tokio::time::Instant::now() >= next_poll {
                next_poll = tokio::time::Instant::now() + STATUS_INTERVAL;
            }
            tokio::select! {
                _ = notified => {},
                _ = tokio::time::sleep_until(next_poll) => {},
            }
        }
    };

    let mut response = Body::from_stream(stream).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert("x-accel-buffering", "no".parse().unwrap());
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_stream_decoder::LightTxOutcome;

    #[test]
    fn encodes_exact_bzl1_sizes_for_64_and_16_byte_signatures() {
        let summary = BankLightSummary {
            fee_percentiles: [1_000, 5_000, 15_000, 50_000],
            hot_accounts: vec![([0xAA; 32], 25_000)],
            transactions: vec![
                LightTxOutcome {
                    signature: [0x11; 64],
                    ok: true,
                },
                LightTxOutcome {
                    signature: [0x22; 64],
                    ok: false,
                },
            ],
        };
        let f64 = encode_light_frame(
            KIND_CONFIRMED,
            64,
            100,
            100,
            99,
            &[1; 32],
            &[2; 32],
            500,
            650,
            10_000,
            "s:p1:0",
            Some(&summary),
        )
        .unwrap();
        let expected_64 = 4 + LIGHT_HEADER_LEN + 6 + 40 + 2 * 65;
        assert_eq!(f64.len(), expected_64);
        assert_eq!(&f64[4..8], b"BZL1");

        let f16 = encode_light_frame(
            KIND_CONFIRMED,
            16,
            100,
            100,
            99,
            &[1; 32],
            &[2; 32],
            500,
            650,
            10_000,
            "s:p1:0",
            Some(&summary),
        )
        .unwrap();
        let expected_16 = 4 + LIGHT_HEADER_LEN + 6 + 40 + 2 * 17;
        assert_eq!(f16.len(), expected_16);
    }
}
