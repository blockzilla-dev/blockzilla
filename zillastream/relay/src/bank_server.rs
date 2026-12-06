use crate::{bank_store::BankStore, server::Api};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    body::Body,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use blockzilla_bank_stream_v2::{self as v2, Notice};
use serde::Deserialize;
use serde_json::json;
use std::{path::PathBuf, sync::Arc, time::Duration};
// Keep delivery margin inside the unchanged five-second health lifetime.
pub(crate) const STATUS_INTERVAL: Duration = Duration::from_secs(1);
#[derive(Clone)]
pub struct BankApi {
    pub store: Arc<BankStore>,
    pub origin: bool,
    pub output: Option<PathBuf>,
    pub public_views: Option<Arc<crate::landed_view::LandedView>>,
    pub hot_upstream: Option<(crate::upstream::Upstream, reqwest::Client)>,
    pub direct_beam: bool,
}
pub fn routes(origin: bool, public_views: bool) -> Router<Api> {
    let mut r = Router::new()
        .route("/v2/banks/head", get(head))
        .route("/v2/banks/events", get(events))
        .route("/v2/banks/beam", get(beam))
        .route("/v2/banks/chunks/{sha}", get(chunk))
        .route(
            "/v2/banks/finalized/events",
            get(crate::finalized_view::events),
        )
        .route(
            "/v2/banks/finalized/blocks/{id}",
            get(crate::finalized_view::block),
        );
    // Provider-to-relay bootstrap is protected by the origin's mTLS and key.
    // It is never installed on the public relay or in the consumer contract.
    if origin {
        r = r
            .route("/v2/banks/state", get(bootstrap))
            .route(
                "/v2/banks/ack",
                post(ack).layer(DefaultBodyLimit::max(16 * 1024)),
            )
            .route("/v2/banks/coverage-gaps", get(coverage_gaps));
    }
    if !origin && public_views {
        r = r
            .route("/v2/blockhashes", get(crate::signing_view::events))
            .route("/v2/landed-blocks", get(crate::landed_view::events));
    }
    r
}
pub(crate) async fn replay_head(banks: &BankApi) -> Result<v2::Head> {
    if banks.direct_beam {
        let raw = direct_source(banks)?;
        return tokio::task::spawn_blocking(move || raw.beam_head()).await?;
    }
    let mut head = banks.store.head();
    if banks.origin {
        if let Some(output) = banks.output.clone() {
            let expected = banks.store.source.clone();
            let floor = tokio::task::spawn_blocking(move || -> Result<String> {
                let raw = crate::bank_source::BankSource::open(&output)?;
                ensure!(raw.source == expected, "source_changed");
                raw.replay_floor_cursor()
            })
            .await??;
            let source_floor = v2::parse_cursor(&floor)?.1;
            if head
                .earliest_after
                .as_deref()
                .map(v2::parse_cursor)
                .transpose()?
                .is_none_or(|(_, n, _)| source_floor < n)
            {
                head.earliest_after = Some(floor);
            }
        }
    }
    Ok(head)
}
async fn head(State(api): State<Api>) -> Response {
    let banks = api.banks.unwrap();
    match replay_head(&banks).await {
        Ok(head) => Json(head).into_response(),
        Err(_) if banks.direct_beam => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"source_unavailable"})),
        )
            .into_response(),
        Err(error) => failure(
            if code(&error) == "source_changed" {
                StatusCode::GONE
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            if code(&error) == "source_changed" {
                "source_changed"
            } else {
                "source_unavailable"
            },
            &banks.store,
        ),
    }
}
async fn bootstrap(State(api): State<Api>) -> impl IntoResponse {
    let banks = api.banks.unwrap();
    if banks.direct_beam {
        return replay_failure(
            StatusCode::GONE,
            "bootstrap_not_available_direct_mode",
            &banks,
        )
        .await;
    }
    Json(banks.store.bootstrap()).into_response()
}

async fn ack(
    State(api): State<Api>,
    body: std::result::Result<Json<crate::consumer_ack::Request>, JsonRejection>,
) -> Response {
    let banks = api.banks.unwrap();
    if banks.direct_beam {
        return replay_failure(StatusCode::GONE, "ack_not_available_direct_mode", &banks).await;
    }
    let request = match body {
        Ok(Json(request)) => request,
        Err(error) => return failure(error.status(), "invalid_consumer_ack", &banks.store),
    };
    let Some(output) = banks.output.clone() else {
        return failure(StatusCode::NOT_FOUND, "ack_not_available", &banks.store);
    };
    let store = banks.store.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<_> {
        // An origin has a fixed consumer set. An HTTP request never creates it.
        crate::consumer_ack::configuration(&output)?;
        let expected = store.source.clone();
        crate::consumer_ack::submit(
            &output,
            &expected,
            request,
            |cursor| {
                if store.after(cursor).is_ok() {
                    return Ok(());
                }
                let mut raw = crate::bank_source::BankSource::open(&output)?;
                ensure!(raw.source == expected, "source_changed");
                raw.seek(cursor)
            },
            |sequence| {
                if sequence == 0 {
                    return Ok(());
                }
                let raw = crate::bank_source::BankSource::open(&output)?;
                ensure!(raw.source == expected, "source_changed");
                ensure!(
                    raw.coverage_gap_exists(sequence)?,
                    "coverage_gap_not_committed"
                );
                Ok(())
            },
        )
    })
    .await;
    match result {
        Ok(Ok(receipt)) => Json(receipt).into_response(),
        Ok(Err(error)) => {
            let code = error.to_string();
            let status = match code.as_str() {
                "source_changed" | "ack_binding_changed" => StatusCode::GONE,
                "unknown_consumer" => StatusCode::FORBIDDEN,
                "ack_not_configured" => StatusCode::SERVICE_UNAVAILABLE,
                "ack_regressed"
                | "ack_cursor_conflict"
                | "ack_cursor_not_committed"
                | "ack_gap_not_committed" => StatusCode::CONFLICT,
                "invalid_consumer_ack" | "invalid_cursor" => StatusCode::BAD_REQUEST,
                _ => {
                    return failure(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "ack_unavailable",
                        &banks.store,
                    );
                }
            };
            replay_failure(status, &code, &banks).await
        }
        Err(_) => failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ack_unavailable",
            &banks.store,
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoveragePosition {
    #[serde(default)]
    after: u64,
    #[serde(default = "coverage_page_size")]
    limit: usize,
}
fn coverage_page_size() -> usize {
    256
}
async fn coverage_gaps(
    State(api): State<Api>,
    query: std::result::Result<Query<CoveragePosition>, QueryRejection>,
) -> Response {
    let banks = api.banks.unwrap();
    let position = match query {
        Ok(Query(position))
            if position.after <= v2::SAFE && (1..=256).contains(&position.limit) =>
        {
            position
        }
        _ => {
            return failure(
                StatusCode::BAD_REQUEST,
                "invalid_coverage_position",
                &banks.store,
            );
        }
    };
    let Some(output) = banks.output.clone() else {
        return failure(
            StatusCode::NOT_FOUND,
            "coverage_not_available",
            &banks.store,
        );
    };
    let expected = banks.store.source.clone();
    let direct_beam = banks.direct_beam;
    match tokio::task::spawn_blocking(move || -> Result<_> {
        let raw = crate::bank_source::BankSource::open(&output)?;
        ensure!(raw.source == expected, "source_changed");
        if direct_beam {
            raw.validate_beam_authority()?;
        }
        raw.coverage_gaps_after(position.after, position.limit)
    })
    .await
    {
        Ok(Ok(page)) => Json(page).into_response(),
        Ok(Err(error)) => {
            let code = error.to_string();
            let status = if matches!(
                code.as_str(),
                "source_changed" | "replay_unavailable" | "coverage_replay_unavailable"
            ) {
                StatusCode::GONE
            } else {
                StatusCode::BAD_REQUEST
            };
            replay_failure(status, &code, &banks).await
        }
        Err(_) => failure(
            StatusCode::INTERNAL_SERVER_ERROR,
            "coverage_unavailable",
            &banks.store,
        ),
    }
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Position {
    after: Option<String>,
}

#[derive(Deserialize)]
enum RecoveryFormat {
    #[serde(rename = "1")]
    V1,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventsPosition {
    after: Option<String>,
    recovery: Option<RecoveryFormat>,
}

pub(crate) fn requested_after(p: Position, h: &HeaderMap) -> Result<Option<String>> {
    ensure!(
        h.get_all("last-event-id").iter().count() <= 1,
        "invalid_cursor"
    );
    let header = h.get("last-event-id").map(|v| v.to_str()).transpose()?;
    if let (Some(q), Some(h)) = (p.after.as_deref(), header) {
        ensure!(q == h, "cursor_conflict");
    }
    Ok(p.after.or_else(|| header.map(str::to_owned)))
}
pub(crate) fn accepted(store: &BankStore, p: Position, h: &HeaderMap) -> Result<String> {
    let after = requested_after(p, h)?.unwrap_or_else(|| store.latest());
    store.after(&after)?;
    Ok(after)
}
async fn accepted_replay(banks: &BankApi, p: Position, h: &HeaderMap) -> Result<String> {
    if banks.direct_beam {
        let mut raw = direct_source(banks)?;
        let requested = requested_after(p, h)?;
        return tokio::task::spawn_blocking(move || {
            let after = requested.map(Ok).unwrap_or_else(|| {
                raw.beam_head()?
                    .cursor
                    .ok_or_else(|| anyhow::anyhow!("source_not_started"))
            })?;
            raw.seek(&after)?;
            Ok(after)
        })
        .await?;
    }
    let after = requested_after(p, h)?.unwrap_or_else(|| banks.store.latest());
    match banks.store.after(&after) {
        Ok(_) => Ok(after),
        Err(error)
            if error.to_string() == "replay_unavailable"
                && banks.origin
                && banks.output.is_some() =>
        {
            let output = banks.output.clone().unwrap();
            let expected = banks.store.source.clone();
            let cursor = after.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut raw = crate::bank_source::BankSource::open(&output)?;
                ensure!(raw.source == expected, "source_changed");
                raw.seek(&cursor)
            })
            .await??;
            Ok(after)
        }
        Err(error) => Err(error),
    }
}
async fn replay_after(banks: &BankApi, after: &str) -> Result<Option<Arc<v2::Frame>>> {
    if banks.direct_beam {
        let mut raw = direct_source(banks)?;
        let after = after.to_owned();
        return tokio::task::spawn_blocking(move || {
            ensure!(raw.health()? != "failed", "source_failed");
            raw.seek(&after)?;
            let frame = raw.next()?;
            if let Some(frame) = &frame {
                raw.require_retained(frame)?;
            }
            Ok(frame.map(Arc::new))
        })
        .await?;
    }
    match banks.store.after(after) {
        Ok(frame) => Ok(frame),
        Err(error)
            if error.to_string() == "replay_unavailable"
                && banks.origin
                && banks.output.is_some() =>
        {
            let output = banks.output.clone().unwrap();
            let expected = banks.store.source.clone();
            let cursor = after.to_owned();
            // One bounded source frame per request stream. No detached replay
            // queue or new cache: release the frame before waiting on SSE.
            tokio::task::spawn_blocking(move || -> Result<_> {
                let mut raw = crate::bank_source::BankSource::open(&output)?;
                ensure!(raw.source == expected, "source_changed");
                raw.seek(&cursor)?;
                raw.next().map(|frame| frame.map(Arc::new))
            })
            .await?
        }
        Err(error) => Err(error),
    }
}
pub(crate) fn code(e: &anyhow::Error) -> &'static str {
    match e.to_string().as_str() {
        "source_changed" => "source_changed",
        "replay_unavailable" => "replay_unavailable",
        "cursor_conflict" => "cursor_conflict",
        _ => "invalid_cursor",
    }
}
fn failure(status: StatusCode, error: &str, store: &BankStore) -> Response {
    (status, Json(json!({"error":error,"head":store.head()}))).into_response()
}
fn direct_source(banks: &BankApi) -> Result<crate::bank_source::BankSource> {
    ensure!(
        banks.origin && banks.direct_beam,
        "direct_beam_not_available"
    );
    let raw = crate::bank_source::BankSource::open(
        banks
            .output
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("source_unavailable"))?,
    )?;
    ensure!(raw.source == banks.store.source, "source_changed");
    raw.validate_beam_authority()?;
    Ok(raw)
}
pub(crate) async fn replay_failure(status: StatusCode, error: &str, banks: &BankApi) -> Response {
    match replay_head(banks).await {
        Ok(head) => (status, Json(json!({"error":error,"head":head}))).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"source_unavailable"})),
        )
            .into_response(),
    }
}
/// The existing frame header bounds each record. Do not insert status text,
/// heartbeats or a second serialization into the canonical binary stream.
async fn beam(
    State(api): State<Api>,
    position: std::result::Result<Query<Position>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let banks = api.banks.unwrap();
    if !banks.direct_beam {
        return failure(
            StatusCode::NOT_FOUND,
            "direct_beam_not_available",
            &banks.store,
        );
    }
    let Ok(Query(position)) = position else {
        return replay_failure(StatusCode::BAD_REQUEST, "invalid_cursor", &banks).await;
    };
    let mut after = match accepted_replay(&banks, position, &headers).await {
        Ok(after) => after,
        Err(error) => {
            let code = code(&error);
            return replay_failure(
                if matches!(code, "replay_unavailable" | "source_changed") {
                    StatusCode::GONE
                } else {
                    StatusCode::BAD_REQUEST
                },
                code,
                &banks,
            )
            .await;
        }
    };
    let start = after.clone();
    match replay_head(&banks).await {
        Ok(head) if head.status == "failed" => {
            return replay_failure(StatusCode::GONE, "source_failed", &banks).await;
        }
        Err(_) => {
            return replay_failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "source_unavailable",
                &banks,
            )
            .await;
        }
        _ => {}
    }
    let stream = async_stream::stream! {
        loop {
            // Floor and membership are read for every frame, including after
            // a slow reader resumes. A mid-body failure closes the response.
            match replay_after(&banks,&after).await {
                Ok(Some(frame))=>{ after=frame.cursor.clone();yield Ok::<bytes::Bytes,std::io::Error>(frame.wire.clone()); }
                Ok(None)=>tokio::time::sleep(Duration::from_millis(20)).await,
                Err(error)=>{yield Err(std::io::Error::other(error));break;}
            }
        }
    };
    let mut response = Body::from_stream(stream).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/vnd.blockzilla.stream.v2".parse().unwrap(),
    );
    response
        .headers_mut()
        .insert("x-blockzilla-start-cursor", start.parse().unwrap());
    response
}
async fn events(
    State(api): State<Api>,
    p: std::result::Result<Query<EventsPosition>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let banks = api.banks.unwrap();
    let store = banks.store.clone();
    let p = match p {
        Ok(Query(p)) => p,
        Err(_) => return replay_failure(StatusCode::BAD_REQUEST, "invalid_cursor", &banks).await,
    };
    let recovery = p.recovery.is_some();
    let mut after = match accepted_replay(&banks, Position { after: p.after }, &headers).await {
        Ok(v) => v,
        Err(e) => {
            let c = code(&e);
            return replay_failure(
                if matches!(c, "source_changed" | "replay_unavailable") {
                    StatusCode::GONE
                } else {
                    StatusCode::BAD_REQUEST
                },
                c,
                &banks,
            )
            .await;
        }
    };
    if replay_head(&banks)
        .await
        .is_ok_and(|head| head.status == "failed")
    {
        return replay_failure(StatusCode::GONE, "source_failed", &banks).await;
    }
    let start = after.clone();
    let stream = async_stream::stream! {
        let first_head=match replay_head(&banks).await {Ok(head)=>head,Err(_)=>{yield Ok::<bytes::Bytes,std::io::Error>(format!("event: gap\ndata: {}\n\n",json!({"error":"source_unavailable","head":store.head()})).into());return;}};
        yield Ok::<bytes::Bytes,std::io::Error>(format!("event: status\ndata: {}\n\n",serde_json::to_string(&first_head).unwrap()).into());
        let mut next_status=tokio::time::Instant::now()+STATUS_INTERVAL;
        loop {
            let head=match replay_head(&banks).await { Ok(head)=>head,Err(_)=>{yield Ok(format!("event: gap\ndata: {}\n\n",json!({"error":"source_unavailable"})).into());break;} };
            if head.status=="failed" {
                let error=match store.error().as_deref() {Some("source_changed")=>"source_changed",Some("dependency_unavailable")=>"dependency_unavailable",_=>"source_failed"};
                yield Ok(format!("event: gap\ndata: {}\n\n",json!({"error":error,"head":head})).into());break;
            }
            if tokio::time::Instant::now()>=next_status {
                let head=match replay_head(&banks).await {Ok(head)=>head,Err(_)=>{yield Ok(format!("event: gap\ndata: {}\n\n",json!({"error":"source_unavailable","head":store.head()})).into());break;}};
                yield Ok(format!("event: status\ndata: {}\n\n",serde_json::to_string(&head).unwrap()).into());
                next_status=tokio::time::Instant::now()+STATUS_INTERVAL;
            }
            let ready=store.notify.notified();
            match replay_after(&banks,&after).await {
                Ok(Some(f))=>{
                    after=f.cursor.clone();
                    let notice = if recovery {
                        serde_json::to_string(&v2::RecoveryStreamNotice::from_frame(&f))
                    } else {
                        serde_json::to_string(&Notice::from_frame(&f))
                    }.unwrap();
                    // Hold only the notice while a slow SSE reader waits.
                    drop(f);yield Ok(format!("id: {after}\nevent: chunk\ndata: {notice}\n\n").into());
                }
                Ok(None)=>{tokio::select! { _=ready=>{},_=tokio::time::sleep_until(next_status)=>{} }}
                Err(e)=>{let error=if code(&e)=="invalid_cursor" {"replay_unavailable"}else{code(&e)};
                    let head=replay_head(&banks).await.ok();
                    yield Ok(format!("event: gap\ndata: {}\n\n",json!({"error":error,"head":head})).into());break;}
            }
        }
    };
    let mut r = Body::from_stream(stream).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        "text/event-stream; charset=utf-8".parse().unwrap(),
    );
    r.headers_mut()
        .insert("x-blockzilla-start-cursor", start.parse().unwrap());
    if recovery {
        r.headers_mut().insert(
            "x-blockzilla-notice-format",
            header::HeaderValue::from_static(v2::RECOVERY_NOTICE_FORMAT),
        );
    }
    r
}
async fn chunk(State(api): State<Api>, Path(sha): Path<String>) -> Response {
    let banks = api.banks.unwrap();
    if !v2::is_digest(&sha) {
        return replay_failure(StatusCode::BAD_REQUEST, "invalid_cursor", &banks).await;
    }
    if banks.direct_beam {
        let raw = match direct_source(&banks) {
            Ok(raw) => raw,
            Err(_) => {
                return replay_failure(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "source_unavailable",
                    &banks,
                )
                .await;
            }
        };
        return match tokio::task::spawn_blocking(move || raw.retained_chunk(&sha)).await {
            Ok(Ok(Some(frame))) => block_response(&frame),
            _ => replay_failure(StatusCode::GONE, "dependency_unavailable", &banks).await,
        };
    }
    let f = if let Some(f) = banks.store.chunk(&sha) {
        Some(f)
    } else if let Some(output) = banks.output {
        let sha = sha.clone();
        match tokio::task::spawn_blocking(move || {
            crate::bank_source::BankSource::open(&output)?.chunk(&sha)
        })
        .await
        {
            Ok(Ok(Some(f))) => Some(Arc::new(f)),
            Ok(Ok(None)) => None,
            _ => return failure(StatusCode::GONE, "dependency_unavailable", &banks.store),
        }
    } else {
        None
    };
    let Some(f) = f else {
        return failure(StatusCode::GONE, "dependency_unavailable", &banks.store);
    };
    block_response(&f)
}

pub(crate) fn block_response(f: &v2::Frame) -> Response {
    let mut r = f.wire.clone().into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/vnd.blockzilla.stream.v2".parse().unwrap(),
    );
    r.headers_mut().insert(
        header::CONTENT_LENGTH,
        f.wire.len().to_string().parse().unwrap(),
    );
    r.headers_mut()
        .insert(header::ETAG, format!("\"{}\"", f.sha256).parse().unwrap());
    r
}
