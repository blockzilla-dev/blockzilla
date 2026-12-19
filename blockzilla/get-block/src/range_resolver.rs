//! Optimal 1D byte-range partitioning over sorted fixed-width record indices.
//!
//! Given sorted, strictly ascending record ordinals `id_0 < id_1 < ... < id_{k-1}`
//! of byte width `N`, this planner partitions the indices into contiguous byte
//! ranges `[first_record .. first_record + record_count)` that minimize:
//!
//!   sum_chunks (request_overhead_bytes + chunk_byte_len)
//!
//! subject to `chunk_byte_len <= max_range_bytes` and total read bytes bounded
//! by `max_total_bytes`.
//!
//! Because `dp[i] + (end_j - start_i) = (dp[i] - start_i) + end_j`, a sliding
//! monotonic deque solves the exact global optimum in `O(K)` time without
//! inflating isolated records to synthetic page grids or leaving tiny orphan
//! tail chunks when a dense run crosses `max_range_bytes`.

use std::collections::VecDeque;
use std::ops::Range;

pub const MAX_PLANNED_IDS: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangePlanConfig {
    /// Byte equivalent of one extra range request (`RTT * bandwidth`).
    /// Gaps up to this size are bridged when `max_range_bytes` and
    /// `max_total_bytes` allow; larger gaps split into separate requests.
    pub request_overhead_bytes: usize,
    /// Hard upper bound on the byte length of any single range request.
    pub max_range_bytes: usize,
    /// Hard upper bound on cumulative bytes across all planned ranges.
    pub max_total_bytes: usize,
}

impl RangePlanConfig {
    /// Local NVMe `pread` windows (`4 KiB` OS page gap, `64 KiB` max window).
    pub const LOCAL_PREAD: Self = Self {
        request_overhead_bytes: 4 * 1024,
        max_range_bytes: 64 * 1024,
        max_total_bytes: 16 * 1024 * 1024,
    };

    /// Native Cloudflare R2 binding range reads (`64 KiB` gap, `2 MiB` max chunk).
    pub const R2_RANGE: Self = Self {
        request_overhead_bytes: 64 * 1024,
        max_range_bytes: 2 * 1024 * 1024,
        max_total_bytes: 512 * 1024 * 1024,
    };

    /// Cross-provider HTTP/1.1 S3 range reads (`512 KiB` gap, `4 MiB` max chunk).
    pub const S3_HTTP_RANGE: Self = Self {
        request_overhead_bytes: 512 * 1024,
        max_range_bytes: 4 * 1024 * 1024,
        max_total_bytes: 512 * 1024 * 1024,
    };
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRange {
    pub first_record: u64,
    pub record_count: u64,
    /// Slice bounds `start..end` into the caller's sorted ID sequence.
    pub id_range: Range<usize>,
}

impl PlannedRange {
    #[inline]
    pub fn byte_offset<const N: usize>(&self) -> Option<u64> {
        self.first_record.checked_mul(N as u64)
    }

    #[inline]
    pub fn byte_len<const N: usize>(&self) -> Option<usize> {
        usize::try_from(self.record_count)
            .ok()
            .and_then(|count| count.checked_mul(N))
    }
}

/// Partition a sorted slice of unique record ordinals into optimal byte ranges.
pub fn plan_ranges<const N: usize>(
    sorted_unique_ids: &[u64],
    total_records: u64,
    config: RangePlanConfig,
) -> Result<Vec<PlannedRange>, String> {
    plan_ranges_by::<N>(
        sorted_unique_ids.len(),
        |index| sorted_unique_ids[index],
        total_records,
        config,
    )
}

/// Partition `len` strictly ascending record ordinals accessed via `id_at`
/// without requiring an intermediate `Vec<u64>`.
pub fn plan_ranges_by<const N: usize>(
    len: usize,
    id_at: impl Fn(usize) -> u64,
    total_records: u64,
    config: RangePlanConfig,
) -> Result<Vec<PlannedRange>, String> {
    if N == 0 {
        return Err("record byte width must be nonzero".into());
    }
    if config.max_range_bytes < N {
        return Err("max_range_bytes is smaller than one record".into());
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > MAX_PLANNED_IDS {
        return Err("too many registry records".into());
    }
    let min_required_bytes = len
        .checked_mul(N)
        .ok_or_else(|| "required record bytes overflow".to_string())?;
    if min_required_bytes > config.max_total_bytes {
        return Err("required registry records exceed the request byte limit".into());
    }
    let mut prev_id = id_at(0);
    if prev_id >= total_records {
        return Err(format!(
            "registry ID {prev_id} is outside {total_records} records"
        ));
    }
    prev_id
        .checked_add(1)
        .and_then(|end| end.checked_mul(N as u64))
        .ok_or_else(|| "registry byte offset overflow".to_string())?;
    for i in 1..len {
        let cur = id_at(i);
        if cur <= prev_id {
            return Err("registry IDs must be strictly ascending".into());
        }
        if cur >= total_records {
            return Err(format!(
                "registry ID {cur} is outside {total_records} records"
            ));
        }
        cur.checked_add(1)
            .and_then(|end| end.checked_mul(N as u64))
            .ok_or_else(|| "registry byte offset overflow".to_string())?;
        prev_id = cur;
    }

    let max_alpha = config.request_overhead_bytes as u64;
    let initial = solve_dp::<N>(len, &id_at, max_alpha, config.max_range_bytes);
    if total_planned_bytes::<N>(&initial)? <= config.max_total_bytes {
        return Ok(initial);
    }

    // Binary search the largest gap-penalty `alpha` whose optimal partition fits
    // within `config.max_total_bytes`. At `alpha = 0`, only contiguous runs merge,
    // which uses `min_required_bytes <= config.max_total_bytes`.
    let mut low = 0u64;
    let mut high = max_alpha.saturating_sub(1);
    let mut best = solve_dp::<N>(len, &id_at, 0, config.max_range_bytes);
    while low <= high {
        let mid = low + (high - low) / 2;
        let candidate = solve_dp::<N>(len, &id_at, mid, config.max_range_bytes);
        if total_planned_bytes::<N>(&candidate)? <= config.max_total_bytes {
            best = candidate;
            if mid == u64::MAX {
                break;
            }
            low = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            high = mid - 1;
        }
    }
    Ok(best)
}

pub fn total_planned_bytes<const N: usize>(ranges: &[PlannedRange]) -> Result<usize, String> {
    ranges.iter().try_fold(0usize, |acc, r| {
        let len = r
            .byte_len::<N>()
            .ok_or_else(|| "planned range byte length overflow".to_string())?;
        acc.checked_add(len)
            .ok_or_else(|| "total planned range bytes overflow".to_string())
    })
}

fn solve_dp<const N: usize>(
    len: usize,
    id_at: &impl Fn(usize) -> u64,
    alpha: u64,
    max_range_bytes: usize,
) -> Vec<PlannedRange> {
    let n_u64 = N as u64;
    let max_span = max_range_bytes as u64;
    let alpha_i128 = alpha as i128;

    let mut dp_cur: i128 = 0;
    let mut prev = vec![0usize; len + 1];
    // Stores candidate chunk start indices `i` with strictly increasing `f(i) = dp[i] - start_byte(i)`.
    let mut deque: VecDeque<(usize, i128, u64)> = VecDeque::with_capacity(len.min(1024));

    for j in 0..len {
        let start_j = id_at(j) * n_u64;
        let end_j = start_j + n_u64;
        let f_j = dp_cur - start_j as i128;

        // `>=` breaks exact cost ties in favor of larger `i` (tighter byte span, zero wasted gap).
        while let Some(&(_, back_f, _)) = deque.back() {
            if back_f >= f_j {
                deque.pop_back();
            } else {
                break;
            }
        }
        deque.push_back((j, f_j, start_j));

        while let Some(&(_, _, front_start)) = deque.front() {
            if end_j - front_start > max_span {
                deque.pop_front();
            } else {
                break;
            }
        }

        let &(best_i, best_f, _) = deque
            .front()
            .expect("j itself is always within max_range_bytes >= N");
        prev[j + 1] = best_i;
        dp_cur = best_f + alpha_i128 + end_j as i128;
    }

    // Count exact number of chunks first so `ranges` is allocated once with zero reallocations.
    let mut range_count = 0usize;
    let mut c = len;
    while c > 0 {
        range_count += 1;
        c = prev[c];
    }
    let mut ranges = Vec::with_capacity(range_count);
    let mut cur = len;
    while cur > 0 {
        let start_idx = prev[cur];
        let first_record = id_at(start_idx);
        let last_record = id_at(cur - 1);
        ranges.push(PlannedRange {
            first_record,
            record_count: last_record - first_record + 1,
            id_range: start_idx..cur,
        });
        cur = start_idx;
    }
    ranges.reverse();
    ranges
}
