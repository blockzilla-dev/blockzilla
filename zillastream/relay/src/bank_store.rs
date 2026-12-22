//! A control pins its exact payload. Frame/spool/head commits have one boundary.
use crate::{
    source::bounded_file,
    store::{atomic, now_ms},
};
use anyhow::{Context, Result, ensure};
use blockzilla_bank_stream_v2::{
    self as v2, Frame, Head, SourceIdentity,
    chain::{BankState, Chain},
    finalized::BlockId,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::{self, File},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use tokio::sync::Notify;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    pub source: SourceIdentity,
    pub cursor: String,
    pub chain: Chain,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    schema: String,
    source: SourceIdentity,
    base: String,
    events: Vec<String>,
    frames: Vec<String>,
    chain: Chain,
}
#[derive(Clone)]
struct State {
    base: String,
    events: VecDeque<Arc<Frame>>,
    frames: BTreeMap<String, Arc<Frame>>,
    chain: Chain,
    selected_at: Instant,
    selected_age: u64,
    status: String,
    health_at: Instant,
    error: Option<String>,
}

pub struct BankStore {
    state: Mutex<State>,
    writer: Mutex<()>,
    pub source: SourceIdentity,
    pub notify: Notify,
    pub limit: usize,
    spool: Option<DiskSpool>,
}
struct DiskSpool {
    path: PathBuf,
    _lock: File,
}
pub const MAX_BATCH_EVENTS: usize = 64;
pub const MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHECKPOINT_BYTES: usize = 64 * 1024 * 1024;
const MAX_FINALIZED_WINDOW: usize = 128;

#[derive(Debug)]
pub(crate) struct FinalizedWindow {
    pub tip: Option<BlockId>,
    pub frames: Vec<Arc<Frame>>,
}

fn finalized_root(chain: &Chain) -> Result<Option<&BankState>> {
    let in_capture =
        |bank: &BankState| chain.boundary.is_none_or(|(slot, _)| bank.bank.slot > slot);
    let rooted = chain
        .banks
        .values()
        .filter(|bank| bank.rooted && in_capture(bank));
    let Some(tip) = rooted.clone().max_by_key(|bank| bank.block_height) else {
        return Ok(None);
    };
    ensure!(
        rooted
            .clone()
            .all(|bank| bank.confirmed && !bank.invalidated)
            && rooted
                .clone()
                .filter(|bank| bank.block_height == tip.block_height)
                .count()
                == 1,
        "finalized_conflict"
    );

    // Detached roots below the retained boundary do not prove a path into the
    // capture. Every retained root inside it must be on the same exact chain.
    // Index parent identities once so this check is linear in the snapshot.
    let key = |bank: &BankState| (bank.bank.slot, bank.bank.blockhash);
    let mut banks = HashMap::with_capacity(chain.banks.len());
    for bank in chain.banks.values().filter(|bank| !bank.invalidated) {
        banks
            .entry(key(bank))
            .and_modify(|entry| *entry = None)
            .or_insert(Some(bank));
    }
    let lowest_root = rooted.clone().map(|bank| bank.block_height).min().unwrap();
    let mut remaining = rooted.count();
    let mut bank = tip;
    loop {
        ensure!(
            in_capture(bank) && banks.get(&key(bank)).is_some_and(Option::is_some),
            "finalized_conflict"
        );
        bank.bank.validate().context("finalized_conflict")?;
        if bank.rooted {
            remaining -= 1;
            if remaining == 0 {
                return Ok(Some(tip));
            }
        }
        ensure!(bank.block_height > lowest_root, "finalized_conflict");
        let parent = banks
            .get(&(bank.bank.parent_slot, bank.bank.parent_blockhash))
            .copied()
            .context("replay_unavailable")?
            .context("finalized_conflict")?;
        ensure!(
            parent.block_height.checked_add(1) == Some(bank.block_height),
            "finalized_conflict"
        );
        bank = parent;
    }
}

impl BankStore {
    fn empty_state(source: &SourceIdentity, base: String, limit: usize) -> Result<State> {
        source.validate()?;
        ensure!(
            v2::parse_cursor(&base)?.0 == source.session_id,
            "source_changed"
        );
        ensure!(
            (v2::MAX_FRAME..=16 * 1024 * 1024 * 1024).contains(&limit),
            "invalid_replay_budget"
        );
        let now = Instant::now();
        Ok(State {
            base,
            events: VecDeque::new(),
            frames: BTreeMap::new(),
            chain: Chain::default(),
            selected_at: now,
            selected_age: 0,
            status: "starting".into(),
            health_at: now,
            error: None,
        })
    }
    fn new(
        source: SourceIdentity,
        state: State,
        limit: usize,
        spool: Option<DiskSpool>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(state),
            writer: Mutex::new(()),
            source,
            notify: Notify::new(),
            limit,
            spool,
        })
    }
    pub fn open_memory(source: SourceIdentity, base: String, limit: usize) -> Result<Arc<Self>> {
        let state = Self::empty_state(&source, base, limit)?;
        Ok(Self::new(source, state, limit, None))
    }
    pub fn open(
        source: SourceIdentity,
        base: String,
        limit: usize,
        spool: PathBuf,
    ) -> Result<Arc<Self>> {
        let mut state = Self::empty_state(&source, base, limit)?;
        fs::create_dir_all(&spool)?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(spool.join("LOCK"))?;
        use std::os::fd::AsRawFd;
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "bank_spool_in_use"
        );
        if spool.join("CHECKPOINT.json").exists() {
            let cp: Checkpoint = serde_json::from_slice(&bounded_file(
                &spool.join("CHECKPOINT.json"),
                MAX_CHECKPOINT_BYTES,
            )?)?;
            ensure!(
                cp.schema == "blockzilla-bank-spool-v2"
                    && cp.source == source
                    && cp.events.len() <= 65536
                    && cp.frames.len() <= 131072,
                "checkpoint_source_changed"
            );
            state.base = cp.base;
            state.chain = cp.chain;
            ensure!(
                v2::parse_cursor(&state.base)?.0 == source.session_id,
                "source_changed"
            );
            for sha in cp.frames {
                ensure!(v2::is_digest(&sha), "invalid_checkpoint_digest");
                let f = v2::decode(
                    bounded_file(&spool.join(format!("{sha}.frame")), v2::MAX_FRAME)?.into(),
                )?;
                ensure!(
                    f.sha256 == sha && f.source == source,
                    "checkpoint_frame_changed"
                );
                state.frames.insert(sha, Arc::new(f));
            }
            let mut sequence = v2::parse_cursor(&state.base)?.1;
            for cursor in cp.events {
                let (_, n, sha) = v2::parse_cursor(&cursor)?;
                let frame = state.frames.get(sha).context("dependency_unavailable")?;
                ensure!(
                    n == sequence + 1 && frame.cursor == cursor,
                    "checkpoint_event_gap"
                );
                sequence = n;
                state.events.push_back(frame.clone());
            }
            state.chain.validate(
                &source,
                state.events.back().map_or(&state.base, |f| &f.cursor),
            )?;
            Self::validate_dependencies(&state)?;
            ensure!(Self::bytes(&state) <= limit, "replay_budget_shrunk");
            if let Some(latest) = &state.chain.latest {
                v2::clock_check(latest.observed_at_unix_ms, now_ms())?;
                state.selected_age = now_ms().saturating_sub(latest.observed_at_unix_ms);
            }
        }
        for entry in fs::read_dir(&spool)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type()?.is_file()
                && ((name
                    .strip_suffix(".frame")
                    .is_some_and(|s| v2::is_digest(s) && !state.frames.contains_key(s)))
                    || name == "CHECKPOINT.tmp")
            {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(Self::new(
            source,
            state,
            limit,
            Some(DiskSpool {
                path: spool,
                _lock: lock,
            }),
        ))
    }
    fn bytes(s: &State) -> usize {
        s.frames.values().map(|f| f.wire.len()).sum()
    }
    fn trim(s: &mut State, limit: usize) -> Result<()> {
        // Count each dependency once per reference. Rebuilding a complete pin set
        // for every evicted event makes a full replay window quadratic to trim.
        let mut pins: BTreeMap<String, usize> = BTreeMap::new();
        for f in &s.events {
            *pins.entry(f.sha256.clone()).or_default() += 1;
            if let Some(sha) = &f.envelope.event.payload_frame_sha256 {
                *pins.entry(sha.clone()).or_default() += 1;
            }
        }
        if let Some(head) = &s.chain.latest {
            *pins.entry(head.payload_frame_sha256.clone()).or_default() += 1;
            *pins
                .entry(v2::parse_cursor(&head.event_cursor)?.2.into())
                .or_default() += 1;
        }
        s.frames.retain(|sha, _| pins.contains_key(sha));
        let mut bytes = Self::bytes(s);
        while bytes > limit || s.events.len() > 65536 {
            let old = s.events.pop_front().context("dependency_unavailable")?;
            s.base = old.cursor.clone();
            ensure!(!s.events.is_empty(), "dependency_unavailable");
            for sha in
                std::iter::once(&old.sha256).chain(old.envelope.event.payload_frame_sha256.iter())
            {
                let references = pins.get_mut(sha).context("dependency_unavailable")?;
                *references -= 1;
                if *references == 0 {
                    pins.remove(sha);
                    if let Some(f) = s.frames.remove(sha) {
                        bytes -= f.wire.len();
                    }
                }
            }
        }
        Ok(())
    }
    fn validate_dependencies(s: &State) -> Result<()> {
        for f in &s.events {
            if let Some(sha) = &f.envelope.event.payload_frame_sha256 {
                f.envelope
                    .event
                    .matches_payload(s.frames.get(sha).context("dependency_unavailable")?)?;
            }
        }
        if let Some(h) = &s.chain.latest {
            let control = s
                .frames
                .get(v2::parse_cursor(&h.event_cursor)?.2)
                .context("head_control_unavailable")?;
            ensure!(
                v2::ConfirmedObservation::from_frame(control)? == *h,
                "head_control_changed"
            );
            control.envelope.event.matches_payload(
                s.frames
                    .get(&h.payload_frame_sha256)
                    .context("dependency_unavailable")?,
            )?;
        }
        Ok(())
    }
    fn save(&self, s: &State, previous: &BTreeMap<String, Arc<Frame>>) -> Result<()> {
        let Some(spool) = &self.spool else {
            return Ok(());
        };
        // Existing dependencies were checked at restore or their original
        // admission. New controls are checked against their exact payload below.
        // Retention only removes frames with no remaining references.
        for (sha, f) in &s.frames {
            if !previous.contains_key(sha) {
                atomic(&spool.path.join(format!("{sha}.frame")), &f.wire)?;
            }
        }
        let cp = Checkpoint {
            schema: "blockzilla-bank-spool-v2".into(),
            source: self.source.clone(),
            base: s.base.clone(),
            events: s.events.iter().map(|f| f.cursor.clone()).collect(),
            frames: s.frames.keys().cloned().collect(),
            chain: s.chain.clone(),
        };
        let bytes = serde_json::to_vec(&cp)?;
        ensure!(bytes.len() <= MAX_CHECKPOINT_BYTES, "checkpoint_too_large");
        atomic(&spool.path.join("CHECKPOINT.json"), &bytes)?;
        for sha in previous.keys() {
            if !s.frames.contains_key(sha) {
                fs::remove_file(spool.path.join(format!("{sha}.frame")))?;
            }
        }
        File::open(&spool.path)?.sync_all()?;
        Ok(())
    }
    pub fn latest(&self) -> String {
        let s = self.state.lock().unwrap();
        s.events
            .back()
            .map_or_else(|| s.base.clone(), |f| f.cursor.clone())
    }
    pub fn needs_bootstrap(&self) -> bool {
        let s = self.state.lock().unwrap();
        s.frames.is_empty() && s.events.is_empty() && s.chain.banks.is_empty()
    }
    pub fn set_health(&self, status: &str, error: Option<String>) {
        if let ("failed", Some(spool)) = (status, &self.spool) {
            let report = serde_json::json!({"state":"failed","source":self.source,"error":error,"updated_unix_ms":now_ms()});
            let _ = atomic(
                &spool.path.join("SOURCE-ERROR.json"),
                &serde_json::to_vec(&report).unwrap(),
            );
        }
        let mut s = self.state.lock().unwrap();
        s.status = status.into();
        s.error = error;
        s.health_at = Instant::now();
        drop(s);
        self.notify.notify_waiters();
    }
    pub fn error(&self) -> Option<String> {
        self.state.lock().unwrap().error.clone()
    }
    pub fn head(&self) -> Head {
        let s = self.state.lock().unwrap();
        let now = now_ms();
        let latest = s.chain.latest.clone();
        let observed = latest.as_ref().map(|h| h.observed_at_unix_ms);
        let lag = observed.map(|t| now.saturating_sub(t));
        let mut status = if s.status == "failed" || s.chain.reconciliate {
            "failed"
        } else if latest.is_none() {
            "starting"
        } else {
            "stale"
        };
        if status != "failed"
            && s.status == "live"
            && s.health_at.elapsed() <= Duration::from_millis(v2::DEFAULT_MAX_LAG_MS)
            && s.selected_age
                .saturating_add(s.selected_at.elapsed().as_millis() as u64)
                <= v2::DEFAULT_MAX_LAG_MS
            && lag.is_some_and(|n| n <= v2::DEFAULT_MAX_LAG_MS)
            && observed.is_some_and(|t| v2::clock_check(t, now).is_ok())
        {
            status = "live";
        }
        Head {
            schema: v2::HEAD.into(),
            profile: v2::PROFILE.into(),
            source: self.source.clone(),
            cursor: Some(
                s.events
                    .back()
                    .map_or_else(|| s.base.clone(), |f| f.cursor.clone()),
            ),
            earliest_after: Some(s.base.clone()),
            status: status.into(),
            sampled_at_unix_ms: now,
            source_observed_at_unix_ms: observed,
            source_lag_ms: lag,
            latest_confirmed: latest,
        }
    }
    pub fn bootstrap(&self) -> Bootstrap {
        let s = self.state.lock().unwrap();
        Bootstrap {
            source: self.source.clone(),
            cursor: s
                .events
                .back()
                .map_or_else(|| s.base.clone(), |f| f.cursor.clone()),
            chain: s.chain.clone(),
        }
    }
    pub fn install_bootstrap(&self, b: Bootstrap, dependencies: Vec<Frame>) -> Result<()> {
        let _writer = self.writer.lock().unwrap();
        let previous = self.state.lock().unwrap().clone();
        let old = &previous;
        ensure!(
            b.source == self.source
                && old.events.is_empty()
                && old.frames.is_empty()
                && old.chain.banks.is_empty()
                && (old.base == b.cursor
                    || old.base == v2::cursor(&self.source.session_id, 0, "-")),
            "invalid_bootstrap"
        );
        let mut s = old.clone();
        s.base = b.cursor.clone();
        s.chain = b.chain;
        s.chain.validate(&self.source, &b.cursor)?;
        ensure!(
            s.chain.banks.len() <= v2::chain::MAX_BANKS,
            "bank_queue_overflow"
        );
        for f in dependencies {
            ensure!(f.source == self.source, "source_changed");
            s.frames.insert(f.sha256.clone(), Arc::new(f));
        }
        if let Some(latest) = &s.chain.latest {
            v2::clock_check(latest.observed_at_unix_ms, now_ms())?;
            s.selected_at = Instant::now();
            s.selected_age = now_ms().saturating_sub(latest.observed_at_unix_ms);
        }
        ensure!(Self::bytes(&s) <= self.limit, "dependency_unavailable");
        Self::validate_dependencies(&s)?;
        self.save(&s, &old.frames)?;
        self.publish(s);
        Ok(())
    }
    fn publish(&self, mut s: State) {
        let mut current = self.state.lock().unwrap();
        // Health can change while disk I/O runs. Preserve the latest factual
        // health sample; a durable frame commit cannot refresh source health.
        s.status = current.status.clone();
        s.health_at = current.health_at;
        s.error = current.error.clone();
        *current = s;
    }
    pub fn admit(&self, f: Frame, dependency: Option<Frame>) -> Result<()> {
        self.admit_batch(vec![(f, dependency)])
    }
    /// Publish one bounded batch atomically. A durable store syncs all frames
    /// and the checkpoint first. A failed batch leaves the boundary intact.
    pub fn admit_batch(&self, batch: Vec<(Frame, Option<Frame>)>) -> Result<()> {
        ensure!(
            !batch.is_empty() && batch.len() <= MAX_BATCH_EVENTS,
            "invalid_batch_size"
        );
        let bytes: usize = batch
            .iter()
            .map(|(f, dep)| f.wire.len() + dep.as_ref().map_or(0, |f| f.wire.len()))
            .sum();
        ensure!(bytes <= MAX_BATCH_BYTES, "batch_too_large");
        let _writer = self.writer.lock().unwrap();
        let mut s = self.state.lock().unwrap().clone();
        let previous = self
            .spool
            .as_ref()
            .map(|_| s.frames.clone())
            .unwrap_or_default();
        for (f, dependency) in batch {
            ensure!(f.source == self.source, "source_changed");
            v2::clock_check(f.envelope.event.observed_at_unix_ms, now_ms())?;
            if s.events.back().is_some_and(|p| p.cursor == f.cursor) {
                continue;
            }
            let previous = s.events.back().map_or(&s.base, |p| &p.cursor);
            ensure!(
                f.envelope.event.sequence == v2::parse_cursor(previous)?.1 + 1,
                "event_sequence_gap"
            );
            let prior = s.chain.latest.clone();
            if let Some(dep) = dependency {
                ensure!(
                    dep.source == self.source && f.envelope.event.source_sequence > 0,
                    "source_changed"
                );
                s.frames.insert(dep.sha256.clone(), Arc::new(dep));
            }
            if f.envelope.event.kind == "block" {
                s.chain.add_payload(&f)?;
            } else {
                let sha = f
                    .envelope
                    .event
                    .payload_frame_sha256
                    .as_ref()
                    .context("missing_payload_frame")?;
                let payload = s.frames.get(sha).context("dependency_unavailable")?;
                s.chain.apply_control(&f, payload)?;
            }
            if s.chain.latest != prior {
                let t = s
                    .chain
                    .latest
                    .as_ref()
                    .map_or(now_ms(), |h| h.observed_at_unix_ms);
                s.selected_age = now_ms().saturating_sub(t);
                s.selected_at = Instant::now();
            }
            let f = Arc::new(f);
            s.frames.insert(f.sha256.clone(), f.clone());
            s.events.push_back(f);
        }
        Self::trim(&mut s, self.limit)?;
        self.save(&s, &previous)?;
        self.publish(s);
        self.notify.notify_waiters();
        Ok(())
    }
    pub fn after(&self, cursor: &str) -> Result<Option<Arc<Frame>>> {
        let (session, n, _) = v2::parse_cursor(cursor)?;
        ensure!(session == self.source.session_id, "source_changed");
        let s = self.state.lock().unwrap();
        if cursor == s.base {
            return Ok(s.events.front().cloned());
        }
        let base = v2::parse_cursor(&s.base)?.1;
        ensure!(n >= base, "replay_unavailable");
        // The durable event window is consecutive. Its offset gives a constant
        // time lookup, but the exact saved cursor (including digest) must match.
        let i = n
            .checked_sub(base)
            .and_then(|offset| offset.checked_sub(1))
            .and_then(|offset| usize::try_from(offset).ok())
            .context("invalid_cursor")?;
        ensure!(
            s.events.get(i).is_some_and(|f| f.cursor == cursor),
            "invalid_cursor"
        );
        Ok(s.events.get(i + 1).cloned())
    }
    pub fn chunk(&self, sha: &str) -> Option<Arc<Frame>> {
        self.state.lock().unwrap().frames.get(sha).cloned()
    }
    fn finalized_state(&self) -> Result<MutexGuard<'_, State>> {
        let state = self.state.lock().unwrap();
        ensure!(
            state.status != "failed" && !state.chain.reconciliate,
            "source_failed"
        );
        Ok(state)
    }
    pub(crate) fn finalized_tip(&self) -> Result<Option<BlockId>> {
        let chain = self.finalized_state()?.chain.clone();
        Ok(finalized_root(&chain)?.map(|root| BlockId::from(&root.bank)))
    }
    pub(crate) fn finalized_window(&self, after: Option<&BlockId>) -> Result<FinalizedWindow> {
        let chain = self.finalized_state()?.chain.clone();
        let Some(root) = finalized_root(&chain)? else {
            ensure!(after.is_none(), "replay_unavailable");
            return Ok(FinalizedWindow {
                tip: None,
                frames: Vec::new(),
            });
        };
        let tip = Some(BlockId::from(&root.bank));
        let path = if let Some(after) = after {
            if Some(*after) == tip {
                Vec::new()
            } else {
                let mut anchors = chain
                    .banks
                    .values()
                    .filter(|bank| !bank.invalidated && BlockId::from(&bank.bank) == *after);
                let anchor = anchors.next().context("replay_unavailable")?;
                ensure!(anchors.next().is_none(), "finalized_conflict");
                chain
                    .rooted_path_after(&root.bank, &anchor.bank, anchor.block_height)
                    .context("replay_unavailable")?
            }
        } else {
            vec![root.clone()]
        };

        // Ancestry is checked outside the store lock. A writer may trim the
        // window before this lookup, in which case it is a gap for this batch.
        let state = self.finalized_state()?;
        let mut frames = Vec::new();
        let mut bytes = 0;
        for bank in path.iter().take(MAX_FINALIZED_WINDOW) {
            let frame = state
                .frames
                .get(&bank.payload_frame_sha256)
                .context("replay_unavailable")?;
            bytes += frame.wire.len();
            if bytes > MAX_BATCH_BYTES {
                break;
            }
            let event = &frame.envelope.event;
            ensure!(
                frame.source == self.source
                    && frame.sha256 == bank.payload_frame_sha256
                    && event.kind == "block"
                    && event.bank == bank.bank
                    && event.block_height == Some(bank.block_height)
                    && event.payload_sha256 == bank.payload_sha256,
                "finalized_conflict"
            );
            frames.push(frame.clone());
        }
        Ok(FinalizedWindow { tip, frames })
    }
    pub(crate) fn retained_confirmation_before(&self, root: &Frame) -> bool {
        let event = &root.envelope.event;
        let Some(digest) = event.payload_frame_sha256.as_deref() else {
            return false;
        };
        let state = self.state.lock().unwrap();
        let block_sequence = state
            .frames
            .get(digest)
            .map_or(0, |block| block.envelope.event.sequence);
        state
            .events
            .iter()
            .rev()
            .map(|frame| &frame.envelope.event)
            .skip_while(|earlier| earlier.sequence >= event.sequence)
            .take_while(|earlier| earlier.sequence > block_sequence)
            .any(|earlier| {
                earlier.kind == "confirmed"
                    && earlier.payload_frame_sha256.as_deref() == Some(digest)
            })
    }
    pub fn metrics(&self) -> serde_json::Value {
        let s = self.state.lock().unwrap();
        let times: Vec<_> = s
            .events
            .iter()
            .filter(|f| f.envelope.event.kind == "block")
            .map(|f| f.envelope.event.observed_at_unix_ms)
            .collect();
        serde_json::json!({"replay_bytes":Self::bytes(&s),"replay_limit_bytes":self.limit,"retained_events":s.events.len(),"retained_frames":s.frames.len(),"replay_duration_ms":times.first().zip(times.last()).map(|(a,b)|b.saturating_sub(*a)),"earliest_after":s.base})
    }
}
