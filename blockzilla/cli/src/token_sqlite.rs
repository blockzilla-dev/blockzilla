//! High-throughput batched SQLite writer for zero-copy token event streams.
//!
//! Runs SQLite ingestion on a dedicated writer thread fed by recycled batch
//! buffers from the ordered `TokenEventTracker` thread, keeping the 4-stage
//! pipeline (HTTP range streams -> parallel decode -> ordered tracker -> SQLite)
//! completely overlapped.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::mpsc::{Receiver, SyncSender, sync_channel},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use blockzilla_compact_v2_reader::{
    SourceError,
    token_events::{PubkeyId, TokenEventSink, TokenProgramKind},
};
use clap::ValueEnum;
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};

const BATCH_ROW_FLUSH_THRESHOLD: usize = 100_000;
const BATCH_BLOCK_FLUSH_THRESHOLD: usize = 4_096;
const CHANNEL_DEPTH: usize = 8;
const MULTI_INSERT_ROWS: usize = 32;

/// Secondary SQLite index set created after bulk loading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub(crate) enum SqliteIndexMode {
    /// Build all secondary indexes (pubkey base58, mints, accounts by mint/owner,
    /// events by mint+slot, src+slot, and dst+slot).
    #[default]
    Full,
    /// Build compact indexes for pubkey lookups and mint-scoped time-range queries
    /// (skips the two large per-account src/dst event indexes).
    Minimal,
    /// Skip all secondary indexes (keep primary keys and views only).
    None,
}

const BASE_SCHEMA: &str = r#"
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE pubkeys (
    id          INTEGER PRIMARY KEY,
    address     BLOB NOT NULL,
    address_b58 TEXT NOT NULL
);

CREATE TABLE mints (
    mint_id             INTEGER PRIMARY KEY,
    program             INTEGER NOT NULL,
    decimals            INTEGER NOT NULL,
    mint_authority_id   INTEGER,
    freeze_authority_id INTEGER,
    created_slot        INTEGER NOT NULL,
    created_tx_index    INTEGER NOT NULL
);

CREATE TABLE token_accounts (
    account_id       INTEGER NOT NULL,
    generation       INTEGER NOT NULL,
    mint_id          INTEGER NOT NULL,
    owner_id         INTEGER,
    program          INTEGER NOT NULL,
    created_slot     INTEGER NOT NULL,
    created_tx_index INTEGER NOT NULL,
    closed_slot      INTEGER,
    PRIMARY KEY (account_id, generation)
) WITHOUT ROWID;

CREATE TABLE token_events (
    id       INTEGER PRIMARY KEY,
    slot     INTEGER NOT NULL,
    tx_index INTEGER NOT NULL,
    ix_order INTEGER NOT NULL,
    kind     INTEGER NOT NULL,
    program  INTEGER NOT NULL,
    mint_id  INTEGER NOT NULL,
    src_id   INTEGER,
    dst_id   INTEGER,
    amount   NOT NULL
);
"#;

const SECONDARY_INDEXES_MINIMAL: &str = r#"
CREATE INDEX idx_pubkeys_b58 ON pubkeys(address_b58);
CREATE INDEX idx_mints_slot ON mints(created_slot);
CREATE INDEX idx_token_accounts_mint ON token_accounts(mint_id);
CREATE INDEX idx_token_events_mint_slot ON token_events(mint_id, slot, tx_index);
"#;

const SECONDARY_INDEXES_FULL_EXTRA: &str = r#"
CREATE INDEX idx_token_accounts_owner ON token_accounts(owner_id) WHERE owner_id IS NOT NULL;
CREATE INDEX idx_token_events_src ON token_events(src_id, slot) WHERE src_id IS NOT NULL;
CREATE INDEX idx_token_events_dst ON token_events(dst_id, slot) WHERE dst_id IS NOT NULL;
"#;

const CONVENIENCE_VIEWS: &str = r#"
CREATE VIEW v_mints AS
SELECT
    m.mint_id,
    pm.address_b58 AS mint,
    CASE m.program WHEN 1 THEN 'token-2022' ELSE 'spl-token' END AS program,
    m.decimals,
    pa.address_b58 AS mint_authority,
    pf.address_b58 AS freeze_authority,
    m.created_slot,
    m.created_tx_index
FROM mints m
LEFT JOIN pubkeys pm ON pm.id = m.mint_id
LEFT JOIN pubkeys pa ON pa.id = m.mint_authority_id
LEFT JOIN pubkeys pf ON pf.id = m.freeze_authority_id;

CREATE VIEW v_token_accounts AS
SELECT
    a.account_id,
    a.generation,
    pa.address_b58 AS token_account,
    pm.address_b58 AS mint,
    po.address_b58 AS owner,
    CASE a.program WHEN 1 THEN 'token-2022' ELSE 'spl-token' END AS program,
    a.created_slot,
    a.created_tx_index,
    a.closed_slot
FROM token_accounts a
LEFT JOIN pubkeys pa ON pa.id = a.account_id
LEFT JOIN pubkeys pm ON pm.id = a.mint_id
LEFT JOIN pubkeys po ON po.id = a.owner_id;

CREATE VIEW v_token_events AS
SELECT
    e.id,
    e.slot,
    e.tx_index,
    e.ix_order,
    CASE e.kind WHEN 1 THEN 'transfer' WHEN 2 THEN 'mint' WHEN 3 THEN 'burn' ELSE 'other' END AS kind,
    CASE e.program WHEN 1 THEN 'token-2022' ELSE 'spl-token' END AS program,
    pm.address_b58 AS mint,
    ps.address_b58 AS src,
    pd.address_b58 AS dst,
    e.amount
FROM token_events e
LEFT JOIN pubkeys pm ON pm.id = e.mint_id
LEFT JOIN pubkeys ps ON ps.id = e.src_id
LEFT JOIN pubkeys pd ON pd.id = e.dst_id;
"#;

#[derive(Clone, Copy)]
struct MintRow {
    mint_id: PubkeyId,
    program: u8,
    decimals: u8,
    mint_authority_id: Option<PubkeyId>,
    freeze_authority_id: Option<PubkeyId>,
    slot: u64,
    tx_index: u32,
}

#[derive(Clone, Copy)]
struct AccountRow {
    account_id: PubkeyId,
    generation: u32,
    mint_id: PubkeyId,
    owner_id: Option<PubkeyId>,
    program: u8,
    slot: u64,
    tx_index: u32,
}

#[derive(Clone, Copy)]
struct CloseRow {
    account_id: PubkeyId,
    generation: u32,
    slot: u64,
}

#[derive(Clone, Copy)]
struct OwnerChangeRow {
    account_id: PubkeyId,
    generation: u32,
    new_owner_id: PubkeyId,
}

#[derive(Clone, Copy)]
struct EventRow {
    slot: u64,
    tx_index: u32,
    ix_order: u16,
    kind: u8, // 1 = transfer, 2 = mint, 3 = burn
    program: u8,
    mint_id: PubkeyId,
    src_id: Option<PubkeyId>,
    dst_id: Option<PubkeyId>,
    amount: u64,
}

#[derive(Default)]
struct SqliteBatch {
    mints: Vec<MintRow>,
    accounts: Vec<AccountRow>,
    closes: Vec<CloseRow>,
    owner_changes: Vec<OwnerChangeRow>,
    events: Vec<EventRow>,
    blocks: usize,
}

impl SqliteBatch {
    fn row_count(&self) -> usize {
        self.mints.len()
            + self.accounts.len()
            + self.closes.len()
            + self.owner_changes.len()
            + self.events.len()
    }

    fn clear(&mut self) {
        self.mints.clear();
        self.accounts.clear();
        self.closes.clear();
        self.owner_changes.clear();
        self.events.clear();
        self.blocks = 0;
    }
}

/// Detailed SQLite write phase timings.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SqliteFinalizeStats {
    pub writer_sql_elapsed: Duration,
    pub pubkey_insert_elapsed: Duration,
    pub index_build_elapsed: Duration,
    pub pubkeys_written: usize,
    pub file_bytes: u64,
}

pub(crate) struct SqliteTokenSink {
    final_path: PathBuf,
    partial_path: PathBuf,
    current: SqliteBatch,
    batch_tx: Option<SyncSender<SqliteBatch>>,
    free_rx: Receiver<SqliteBatch>,
    writer_handle: Option<JoinHandle<Result<(Connection, Duration)>>>,
}

impl SqliteTokenSink {
    pub(crate) fn create(path: PathBuf, overwrite: bool) -> Result<Self> {
        if path.exists() {
            ensure!(
                overwrite,
                "SQLite output already exists: {} (pass --overwrite to replace)",
                path.display()
            );
            fs::remove_file(&path)
                .with_context(|| format!("remove existing SQLite file {}", path.display()))?;
            for suffix in ["-wal", "-shm"] {
                let side = PathBuf::from(format!("{}{suffix}", path.display()));
                let _ = fs::remove_file(side);
            }
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("create parent directory {}", parent.display()))?;
        }
        let partial_path = PathBuf::from(format!("{}.partial", path.display()));
        if partial_path.exists() {
            fs::remove_file(&partial_path)?;
        }

        let conn = open_bulk_connection(&partial_path)?;
        conn.execute_batch(BASE_SCHEMA)
            .context("create SQLite token tables")?;

        let (batch_tx, batch_rx) = sync_channel::<SqliteBatch>(CHANNEL_DEPTH);
        let (free_tx, free_rx) = sync_channel::<SqliteBatch>(CHANNEL_DEPTH);
        for _ in 0..CHANNEL_DEPTH {
            let _ = free_tx.send(SqliteBatch::default());
        }

        let writer_handle = thread::Builder::new()
            .name("token-sqlite-writer".into())
            .spawn(move || run_writer_thread(conn, batch_rx, free_tx))
            .context("spawn SQLite writer thread")?;

        Ok(Self {
            final_path: path,
            partial_path,
            current: SqliteBatch::default(),
            batch_tx: Some(batch_tx),
            free_rx,
            writer_handle: Some(writer_handle),
        })
    }

    #[inline]
    fn flush_if_needed(&mut self) -> Result<(), SourceError> {
        if self.current.row_count() >= BATCH_ROW_FLUSH_THRESHOLD
            || self.current.blocks >= BATCH_BLOCK_FLUSH_THRESHOLD
        {
            self.flush_batch()?;
        }
        Ok(())
    }

    fn flush_batch(&mut self) -> Result<(), SourceError> {
        if self.current.row_count() == 0 {
            self.current.blocks = 0;
            return Ok(());
        }
        let next = self.free_rx.try_recv().unwrap_or_default();
        let batch = std::mem::replace(&mut self.current, next);
        if let Some(tx) = &self.batch_tx {
            tx.send(batch)
                .map_err(|_| SourceError::Protocol("SQLite writer thread stopped early".into()))?;
        }
        Ok(())
    }

    pub(crate) fn finish(
        mut self,
        pubkeys: &[(PubkeyId, [u8; 32])],
        meta: &[(&str, String)],
        index_mode: SqliteIndexMode,
        encode_workers: usize,
    ) -> Result<SqliteFinalizeStats> {
        self.flush_batch()
            .map_err(|e| anyhow::anyhow!("flush final SQLite batch: {e}"))?;
        drop(self.batch_tx.take());
        let (mut conn, writer_sql_elapsed) = self
            .writer_handle
            .take()
            .expect("writer handle exists")
            .join()
            .map_err(|_| anyhow::anyhow!("SQLite writer thread panicked"))??;

        // Parallel base58 encoding before single-transaction 32-row batched pubkey insert.
        let t_pk = Instant::now();
        let encoded_b58 = encode_pubkeys_parallel(pubkeys, encode_workers);
        {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if !pubkeys.is_empty() {
                let multi_sql = multi_row_insert_sql(
                    "INSERT OR REPLACE INTO pubkeys (id, address, address_b58) VALUES ",
                    "(?, ?, ?)",
                    MULTI_INSERT_ROWS,
                );
                let mut stmt_multi = tx.prepare(&multi_sql)?;
                let mut stmt_one = tx.prepare(
                    "INSERT OR REPLACE INTO pubkeys (id, address, address_b58) VALUES (?1, ?2, ?3)",
                )?;
                let mut pos = 0usize;
                while pos + MULTI_INSERT_ROWS <= pubkeys.len() {
                    let mut p = 1usize;
                    for i in pos..pos + MULTI_INSERT_ROWS {
                        let (id, raw) = &pubkeys[i];
                        stmt_multi.raw_bind_parameter(p, i64::from(*id))?;
                        stmt_multi.raw_bind_parameter(p + 1, &raw[..])?;
                        stmt_multi.raw_bind_parameter(p + 2, encoded_b58[i].as_str())?;
                        p += 3;
                    }
                    stmt_multi.raw_execute()?;
                    pos += MULTI_INSERT_ROWS;
                }
                for i in pos..pubkeys.len() {
                    let (id, raw) = &pubkeys[i];
                    stmt_one.execute(params![i64::from(*id), &raw[..], encoded_b58[i].as_str()])?;
                }
            }
            {
                let mut stmt =
                    tx.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)")?;
                for (k, v) in meta {
                    stmt.execute(params![*k, v.as_str()])?;
                }
            }
            tx.commit()?;
        }
        let pubkey_insert_elapsed = t_pk.elapsed();

        let t_idx = Instant::now();
        if index_mode != SqliteIndexMode::None {
            // Enable SQLite's 8-thread parallel PMA sorter for CREATE INDEX:
            // SQLite disables worker threads under `temp_store = MEMORY` and
            // only dispatches parallel sort runs when the PMA buffer reaches
            // `cache_size` (~4 MiB yields 8× parallel sorting).
            conn.execute_batch(
                "PRAGMA temp_store = FILE;
                 PRAGMA threads = 8;
                 PRAGMA cache_size = -4096;",
            )
            .context("configure SQLite parallel index-build pragmas")?;
        }
        match index_mode {
            SqliteIndexMode::Full => {
                conn.execute_batch(SECONDARY_INDEXES_MINIMAL)
                    .context("build minimal secondary SQLite indexes")?;
                conn.execute_batch(SECONDARY_INDEXES_FULL_EXTRA)
                    .context("build full secondary SQLite indexes")?;
            }
            SqliteIndexMode::Minimal => {
                conn.execute_batch(SECONDARY_INDEXES_MINIMAL)
                    .context("build minimal secondary SQLite indexes")?;
            }
            SqliteIndexMode::None => {}
        }
        conn.execute_batch(CONVENIENCE_VIEWS)
            .context("create SQLite convenience views")?;
        let index_build_elapsed = t_idx.elapsed();

        // Transition to safe WAL + NORMAL mode before atomic publish.
        conn.execute_batch(
            "PRAGMA locking_mode = NORMAL; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;",
        )
        .context("finalize SQLite pragmas")?;
        conn.close()
            .map_err(|(_, err)| anyhow::anyhow!("close SQLite connection: {err}"))?;

        fs::rename(&self.partial_path, &self.final_path).with_context(|| {
            format!(
                "rename {} -> {}",
                self.partial_path.display(),
                self.final_path.display()
            )
        })?;
        // Clean up any leftover partial WAL/SHM files if SQLite created them on mode switch.
        for suffix in ["-wal", "-shm"] {
            let side = PathBuf::from(format!("{}{suffix}", self.partial_path.display()));
            let _ = fs::remove_file(side);
        }
        let file_bytes = fs::metadata(&self.final_path)?.len();
        Ok(SqliteFinalizeStats {
            writer_sql_elapsed,
            pubkey_insert_elapsed,
            index_build_elapsed,
            pubkeys_written: pubkeys.len(),
            file_bytes,
        })
    }
}

impl Drop for SqliteTokenSink {
    fn drop(&mut self) {
        // Ensure background thread exits cleanly on error path and clean up partial file.
        drop(self.batch_tx.take());
        if let Some(handle) = self.writer_handle.take() {
            let _ = handle.join();
            let _ = fs::remove_file(&self.partial_path);
        }
    }
}

impl TokenEventSink for SqliteTokenSink {
    #[inline]
    fn on_mint_created(
        &mut self,
        slot: u64,
        tx_index: u32,
        program: TokenProgramKind,
        mint_id: PubkeyId,
        decimals: u8,
        mint_authority_id: Option<PubkeyId>,
        freeze_authority_id: Option<PubkeyId>,
    ) -> Result<(), SourceError> {
        self.current.mints.push(MintRow {
            mint_id,
            program: program.as_u8(),
            decimals,
            mint_authority_id,
            freeze_authority_id,
            slot,
            tx_index,
        });
        self.flush_if_needed()
    }

    #[inline]
    fn on_account_created(
        &mut self,
        slot: u64,
        tx_index: u32,
        program: TokenProgramKind,
        account_id: PubkeyId,
        generation: u32,
        mint_id: PubkeyId,
        owner_id: Option<PubkeyId>,
    ) -> Result<(), SourceError> {
        self.current.accounts.push(AccountRow {
            account_id,
            generation,
            mint_id,
            owner_id,
            program: program.as_u8(),
            slot,
            tx_index,
        });
        self.flush_if_needed()
    }

    #[inline]
    fn on_account_closed(
        &mut self,
        slot: u64,
        _tx_index: u32,
        account_id: PubkeyId,
        generation: u32,
    ) -> Result<(), SourceError> {
        self.current.closes.push(CloseRow {
            account_id,
            generation,
            slot,
        });
        self.flush_if_needed()
    }

    #[inline]
    fn on_account_owner_changed(
        &mut self,
        _slot: u64,
        _tx_index: u32,
        account_id: PubkeyId,
        generation: u32,
        new_owner_id: PubkeyId,
    ) -> Result<(), SourceError> {
        self.current.owner_changes.push(OwnerChangeRow {
            account_id,
            generation,
            new_owner_id,
        });
        self.flush_if_needed()
    }

    #[inline]
    fn on_transfer(
        &mut self,
        slot: u64,
        tx_index: u32,
        ix_order: u16,
        program: TokenProgramKind,
        mint_id: PubkeyId,
        src_id: PubkeyId,
        dst_id: PubkeyId,
        amount: u64,
    ) -> Result<(), SourceError> {
        self.current.events.push(EventRow {
            slot,
            tx_index,
            ix_order,
            kind: 1,
            program: program.as_u8(),
            mint_id,
            src_id: Some(src_id),
            dst_id: Some(dst_id),
            amount,
        });
        self.flush_if_needed()
    }

    #[inline]
    fn on_mint_to(
        &mut self,
        slot: u64,
        tx_index: u32,
        ix_order: u16,
        program: TokenProgramKind,
        mint_id: PubkeyId,
        dst_id: PubkeyId,
        amount: u64,
    ) -> Result<(), SourceError> {
        self.current.events.push(EventRow {
            slot,
            tx_index,
            ix_order,
            kind: 2,
            program: program.as_u8(),
            mint_id,
            src_id: None,
            dst_id: Some(dst_id),
            amount,
        });
        self.flush_if_needed()
    }

    #[inline]
    fn on_burn(
        &mut self,
        slot: u64,
        tx_index: u32,
        ix_order: u16,
        program: TokenProgramKind,
        mint_id: PubkeyId,
        src_id: PubkeyId,
        amount: u64,
    ) -> Result<(), SourceError> {
        self.current.events.push(EventRow {
            slot,
            tx_index,
            ix_order,
            kind: 3,
            program: program.as_u8(),
            mint_id,
            src_id: Some(src_id),
            dst_id: None,
            amount,
        });
        self.flush_if_needed()
    }

    #[inline]
    fn on_block_complete(&mut self, _slot: u64) -> Result<(), SourceError> {
        self.current.blocks += 1;
        self.flush_if_needed()
    }
}

fn open_bulk_connection(path: &Path) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .with_context(|| format!("open SQLite database {}", path.display()))?;
    conn.execute_batch(
        "PRAGMA page_size = 16384;
         PRAGMA journal_mode = MEMORY;
         PRAGMA synchronous = OFF;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -524288;
         PRAGMA mmap_size = 2147483648;
         PRAGMA locking_mode = EXCLUSIVE;
         PRAGMA foreign_keys = OFF;",
    )
    .context("configure SQLite bulk-load pragmas")?;
    Ok(conn)
}

fn multi_row_insert_sql(prefix: &str, tuple: &str, rows: usize) -> String {
    let mut sql = String::with_capacity(prefix.len() + rows * (tuple.len() + 2));
    sql.push_str(prefix);
    for i in 0..rows {
        if i > 0 {
            sql.push_str(", ");
        }
        sql.push_str(tuple);
    }
    sql
}

#[inline]
fn bind_amount_param(
    stmt: &mut rusqlite::Statement<'_>,
    param_idx: usize,
    amount: u64,
    buf: &mut itoa::Buffer,
) -> rusqlite::Result<()> {
    if amount <= i64::MAX as u64 {
        stmt.raw_bind_parameter(param_idx, amount as i64)
    } else {
        stmt.raw_bind_parameter(param_idx, buf.format(amount))
    }
}

fn run_writer_thread(
    mut conn: Connection,
    batch_rx: Receiver<SqliteBatch>,
    free_tx: SyncSender<SqliteBatch>,
) -> Result<(Connection, Duration)> {
    let mut sql_elapsed = Duration::ZERO;
    let mut num_buf = itoa::Buffer::new();

    let events_multi_sql = multi_row_insert_sql(
        "INSERT INTO token_events (slot, tx_index, ix_order, kind, program, mint_id, src_id, dst_id, amount) VALUES ",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        MULTI_INSERT_ROWS,
    );
    let accounts_multi_sql = multi_row_insert_sql(
        "INSERT OR REPLACE INTO token_accounts (account_id, generation, mint_id, owner_id, program, created_slot, created_tx_index, closed_slot) VALUES ",
        "(?, ?, ?, ?, ?, ?, ?, NULL)",
        MULTI_INSERT_ROWS,
    );

    while let Ok(mut batch) = batch_rx.recv() {
        let t0 = Instant::now();
        {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if !batch.mints.is_empty() {
                let mut stmt = tx.prepare_cached(
                    "INSERT OR IGNORE INTO mints
                     (mint_id, program, decimals, mint_authority_id, freeze_authority_id, created_slot, created_tx_index)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )?;
                for m in &batch.mints {
                    stmt.execute(params![
                        i64::from(m.mint_id),
                        i64::from(m.program),
                        i64::from(m.decimals),
                        m.mint_authority_id.map(i64::from),
                        m.freeze_authority_id.map(i64::from),
                        m.slot as i64,
                        i64::from(m.tx_index),
                    ])?;
                }
            }
            if !batch.accounts.is_empty() {
                let accounts = &batch.accounts;
                let mut pos = 0usize;
                if accounts.len() >= MULTI_INSERT_ROWS {
                    let mut stmt_multi = tx.prepare_cached(&accounts_multi_sql)?;
                    while pos + MULTI_INSERT_ROWS <= accounts.len() {
                        let mut p = 1usize;
                        for a in &accounts[pos..pos + MULTI_INSERT_ROWS] {
                            stmt_multi.raw_bind_parameter(p, i64::from(a.account_id))?;
                            stmt_multi.raw_bind_parameter(p + 1, i64::from(a.generation))?;
                            stmt_multi.raw_bind_parameter(p + 2, i64::from(a.mint_id))?;
                            stmt_multi.raw_bind_parameter(p + 3, a.owner_id.map(i64::from))?;
                            stmt_multi.raw_bind_parameter(p + 4, i64::from(a.program))?;
                            stmt_multi.raw_bind_parameter(p + 5, a.slot as i64)?;
                            stmt_multi.raw_bind_parameter(p + 6, i64::from(a.tx_index))?;
                            p += 7;
                        }
                        stmt_multi.raw_execute()?;
                        pos += MULTI_INSERT_ROWS;
                    }
                }
                if pos < accounts.len() {
                    let mut stmt = tx.prepare_cached(
                        "INSERT OR REPLACE INTO token_accounts
                         (account_id, generation, mint_id, owner_id, program, created_slot, created_tx_index, closed_slot)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
                    )?;
                    for a in &accounts[pos..] {
                        stmt.execute(params![
                            i64::from(a.account_id),
                            i64::from(a.generation),
                            i64::from(a.mint_id),
                            a.owner_id.map(i64::from),
                            i64::from(a.program),
                            a.slot as i64,
                            i64::from(a.tx_index),
                        ])?;
                    }
                }
            }
            if !batch.closes.is_empty() {
                let mut stmt = tx.prepare_cached(
                    "UPDATE token_accounts SET closed_slot = ?3 WHERE account_id = ?1 AND generation = ?2",
                )?;
                for c in &batch.closes {
                    stmt.execute(params![
                        i64::from(c.account_id),
                        i64::from(c.generation),
                        c.slot as i64,
                    ])?;
                }
            }
            if !batch.owner_changes.is_empty() {
                let mut stmt = tx.prepare_cached(
                    "UPDATE token_accounts SET owner_id = ?3 WHERE account_id = ?1 AND generation = ?2",
                )?;
                for o in &batch.owner_changes {
                    stmt.execute(params![
                        i64::from(o.account_id),
                        i64::from(o.generation),
                        i64::from(o.new_owner_id),
                    ])?;
                }
            }
            if !batch.events.is_empty() {
                let events = &batch.events;
                let mut pos = 0usize;
                if events.len() >= MULTI_INSERT_ROWS {
                    let mut stmt_multi = tx.prepare_cached(&events_multi_sql)?;
                    while pos + MULTI_INSERT_ROWS <= events.len() {
                        let mut p = 1usize;
                        for e in &events[pos..pos + MULTI_INSERT_ROWS] {
                            stmt_multi.raw_bind_parameter(p, e.slot as i64)?;
                            stmt_multi.raw_bind_parameter(p + 1, i64::from(e.tx_index))?;
                            stmt_multi.raw_bind_parameter(p + 2, i64::from(e.ix_order))?;
                            stmt_multi.raw_bind_parameter(p + 3, i64::from(e.kind))?;
                            stmt_multi.raw_bind_parameter(p + 4, i64::from(e.program))?;
                            stmt_multi.raw_bind_parameter(p + 5, i64::from(e.mint_id))?;
                            stmt_multi.raw_bind_parameter(p + 6, e.src_id.map(i64::from))?;
                            stmt_multi.raw_bind_parameter(p + 7, e.dst_id.map(i64::from))?;
                            bind_amount_param(&mut stmt_multi, p + 8, e.amount, &mut num_buf)?;
                            p += 9;
                        }
                        stmt_multi.raw_execute()?;
                        pos += MULTI_INSERT_ROWS;
                    }
                }
                if pos < events.len() {
                    let mut stmt = tx.prepare_cached(
                        "INSERT INTO token_events
                         (slot, tx_index, ix_order, kind, program, mint_id, src_id, dst_id, amount)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    )?;
                    for e in &events[pos..] {
                        stmt.raw_bind_parameter(1, e.slot as i64)?;
                        stmt.raw_bind_parameter(2, i64::from(e.tx_index))?;
                        stmt.raw_bind_parameter(3, i64::from(e.ix_order))?;
                        stmt.raw_bind_parameter(4, i64::from(e.kind))?;
                        stmt.raw_bind_parameter(5, i64::from(e.program))?;
                        stmt.raw_bind_parameter(6, i64::from(e.mint_id))?;
                        stmt.raw_bind_parameter(7, e.src_id.map(i64::from))?;
                        stmt.raw_bind_parameter(8, e.dst_id.map(i64::from))?;
                        bind_amount_param(&mut stmt, 9, e.amount, &mut num_buf)?;
                        stmt.raw_execute()?;
                    }
                }
            }
            tx.commit()?;
        }
        sql_elapsed += t0.elapsed();
        batch.clear();
        let _ = free_tx.try_send(batch);
    }
    Ok((conn, sql_elapsed))
}

fn encode_pubkeys_parallel(pubkeys: &[(PubkeyId, [u8; 32])], workers: usize) -> Vec<String> {
    if pubkeys.is_empty() {
        return Vec::new();
    }
    let encode_one = |raw: &[u8; 32]| -> String {
        let mut buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
        let len = usize::from(five8::encode_32(raw, &mut buf));
        // five8 produces valid ASCII base58 bytes.
        String::from_utf8(buf[..len].to_vec()).expect("five8 ASCII")
    };
    let n_workers = workers.clamp(1, 32).min(pubkeys.len().div_ceil(4_096));
    if n_workers <= 1 {
        return pubkeys.iter().map(|(_, raw)| encode_one(raw)).collect();
    }
    let chunk_size = pubkeys.len().div_ceil(n_workers);
    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(n_workers);
        for chunk in pubkeys.chunks(chunk_size) {
            handles.push(scope.spawn(move || {
                chunk
                    .iter()
                    .map(|(_, raw)| encode_one(raw))
                    .collect::<Vec<_>>()
            }));
        }
        let mut out = Vec::with_capacity(pubkeys.len());
        for h in handles {
            out.extend(h.join().expect("base58 worker panicked"));
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_sink_writes_events_views_and_large_u64_amounts() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("tokens.sqlite");
        let mut sink = SqliteTokenSink::create(db_path.clone(), false).unwrap();

        sink.on_mint_created(100, 1, TokenProgramKind::SplToken, 10, 6, Some(11), None)
            .unwrap();
        for i in 0u32..40 {
            sink.on_account_created(
                100,
                i,
                TokenProgramKind::SplToken,
                20 + i,
                1,
                10,
                Some(200 + i),
            )
            .unwrap();
        }
        sink.on_mint_to(100, 2, 0, TokenProgramKind::SplToken, 10, 20, u64::MAX)
            .unwrap();
        for i in 0u32..36 {
            sink.on_transfer(
                101,
                i,
                0,
                TokenProgramKind::SplToken,
                10,
                20,
                21 + (i % 10),
                500 + u64::from(i),
            )
            .unwrap();
        }
        sink.on_burn(102, 0, 0, TokenProgramKind::SplToken, 10, 30, 100)
            .unwrap();
        sink.on_account_closed(103, 0, 30, 1).unwrap();
        sink.on_block_complete(103).unwrap();

        let mut pubkeys = vec![(10, [10u8; 32]), (11, [11u8; 32])];
        for i in 0u32..40 {
            pubkeys.push((20 + i, [(20 + i) as u8; 32]));
        }
        let stats = sink
            .finish(
                &pubkeys,
                &[("epoch", "800".into())],
                SqliteIndexMode::Full,
                2,
            )
            .unwrap();
        assert_eq!(stats.pubkeys_written, 42);
        assert!(db_path.is_file());

        let conn = Connection::open(&db_path).unwrap();
        let event_count: i64 = conn
            .query_row("SELECT count(*) FROM token_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(event_count, 38);
        let acct_count: i64 = conn
            .query_row("SELECT count(*) FROM token_accounts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(acct_count, 40);
        let max_amt: String = conn
            .query_row(
                "SELECT CAST(amount AS TEXT) FROM token_events WHERE kind = 2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(max_amt, u64::MAX.to_string());
        let view_kind: String = conn
            .query_row(
                "SELECT kind FROM v_token_events WHERE slot = 101 LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(view_kind, "transfer");
    }
}
