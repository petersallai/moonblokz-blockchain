//! The FR46 deadline registry (Story 8.4; DEC-454, DEC-458, DEC-461).
//!
//! Computed, not stored (DEC-454): every state-changing root ends in
//! [`Blockchain::settle_call`], whose [`NextCall`] is the earliest of one term
//! per time-driven behaviour, each computed at the call from event-time state
//! and configuration — (i) parent recovery, (ii) the creation call, (iii) the
//! FR9 pacing release, (iv) the approval-evidence call, (v) the replenishment
//! request. `on_tick` reads the same terms (a behaviour is due iff its
//! instant is not after `now`) and fires one per call in the FR46 precedence
//! (DEC-458). The one stored schedule is the replenishment request's
//! (`replenishment_at`), because its jitter is drawn at the drop event
//! (DEC-461).

use super::creation::{Creation, reaches_threshold};
use super::evidence::is_clean_slot;
use super::*;
use moonblokz_chain_types::{MAX_PAYLOAD_SIZE, MIN_TRANSACTION_SIZE};
use rand_xoshiro::rand_core::RngCore;

/// `t_accept` before a root with a clock has seen the active head (genesis
/// takes no `now`): trigger (b)'s instant saturates, and the first root
/// records its own `now`.
pub(super) const T_ACCEPT_UNSET: u64 = u64::MAX;

/// The most transactions one block can carry: its payload, less the 2-byte
/// transaction count, over the smallest mempool transaction (DEC-461). The
/// cap of [`Blockchain::replenishment_snapshot`] — 19 / 22 / 14 on the 2015 B
/// tier (schnorr / `bls-min-sig` / `bls-min-pk`).
pub const REPLENISHMENT_SNAPSHOT_MAX: usize = (MAX_PAYLOAD_SIZE - 2) / MIN_TRANSACTION_SIZE;

/// The active head as one identity: its slot and its hash, so a slot reused
/// by another block is never mistaken for the same head (DEC-444).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct HeadMark {
    idx: u32,
    hash: [u8; 32],
}

impl<
    Crypto: CryptoTrait,
    Storage: StorageTrait,
    Config: ChainConfigTrait,
    const MAX_NODES: usize,
    const SNAKE_CHAIN_LENGTH_MAX: u32,
    const MAX_BLOCKS: usize,
    const MAX_BRANCH_COUNT: usize,
    const AVAILABLE_UTXO_BYTES: usize,
    const MEMPOOL_COMPACT_BYTES: usize,
    const MEMPOOL_MAX_ENTRIES: usize,
>
    Blockchain<
        Crypto,
        Storage,
        Config,
        MAX_NODES,
        SNAKE_CHAIN_LENGTH_MAX,
        MAX_BLOCKS,
        MAX_BRANCH_COUNT,
        AVAILABLE_UTXO_BYTES,
        MEMPOOL_COMPACT_BYTES,
        MEMPOOL_MAX_ENTRIES,
    >
{
    /// The active head's identity now; the zero hash when there is none.
    pub(super) fn head_mark(&self) -> HeadMark {
        let idx = self.active_chain_head_idx;
        HeadMark {
            idx,
            hash: self.blocks.get(idx).map_or([0; 32], |entry| *entry.hash()),
        }
    }

    /// The start of every state-changing root: the head the root's
    /// [`Self::settle_call`] compares against, after the start-of-root
    /// replenishment step (DEC-461) — a scheduled request whose instant has
    /// passed while the content was at or above the threshold is cancelled, so
    /// the root that drops it below draws a fresh jitter instead of firing at
    /// once. One `fill_bound` pass, only in that case.
    pub(super) fn begin_call(&mut self, now: u64) -> HeadMark {
        if self.replenishment_at <= now && !self.replenishment_below() {
            self.replenishment_at = u64::MAX;
        }
        self.head_mark()
    }

    /// The end of every state-changing root (AR4; DEC-444, DEC-448, DEC-450,
    /// DEC-461). When the active head differs from `before` — its slot or its
    /// hash — the head was accepted in this call: `t_accept = now` (also when
    /// none is recorded yet), and the next block's obligation is computed
    /// again (also after a failed computation, at most one read per call).
    /// Then the end-of-root replenishment rule. Returns the call's
    /// [`NextCall`]; `creation` and `release_refused` are what the tick's own
    /// attempts leave (every other root passes `Creation::Open`, `false`).
    pub(super) fn settle_call(
        &mut self,
        before: HeadMark,
        now: u64,
        creation: Creation,
        release_refused: bool,
    ) -> NextCall {
        let changed = self.head_mark() != before;
        if changed || self.t_accept == T_ACCEPT_UNSET {
            self.t_accept = now;
        }
        if changed || self.next_obligation.is_none() {
            self.next_obligation = self.obligation_for_next_block();
        }
        let below = self.settle_replenishment(now);
        self.next_call(now, creation, release_refused, below)
    }

    /// The one `NextCall` rule (AC1): the earliest of the armed terms; `Idle`
    /// when none is. A past instant calls back at once.
    fn next_call(
        &self,
        now: u64,
        creation: Creation,
        release_refused: bool,
        below: bool,
    ) -> NextCall {
        let recovery = match self.next_parent_recovery_call() {
            NextCall::At(at) => Some(at),
            NextCall::Idle => None,
        };
        let (create, evidence) = match creation {
            Creation::Refused => (None, None),
            Creation::Open | Creation::FillShort | Creation::FactSkipped { .. } => (
                self.creation_instant(now, creation),
                self.evidence_tip(now)
                    .map(|_| now)
                    .or_else(|| self.self_support_due().then_some(now)),
            ),
        };
        let release = if release_refused {
            None
        } else {
            self.release_call(now)
        };
        let replenishment =
            (below && self.replenishment_at != u64::MAX).then_some(self.replenishment_at);
        [recovery, create, release, evidence, replenishment]
            .into_iter()
            .flatten()
            .min()
            .map_or(NextCall::Idle, NextCall::At)
    }

    /// FR46 (DEC-461) — whether the mempool content is below the fill
    /// threshold: in Ready, the trigger-(a) RAM bound of what block `s` could
    /// carry ([`Self::fill_bound`], FR45 (1) and (3)) below ID 20 % of the
    /// limit. `s` is the next sequence, the head's + 1 saturating at the FR53
    /// ceiling (the measure, not a creation).
    pub(super) fn replenishment_below(&self) -> bool {
        if !self.is_ready() {
            return false;
        }
        let (Some(head), Some((percent, _, _))) = (
            self.blocks.get(self.active_chain_head_idx),
            self.creation_parameters(),
        ) else {
            return false;
        };
        let limit = self.enforceable_block_size_limit() as usize;
        self.fill_bound(head.sequence().saturating_add(1))
            .is_some_and(|(_, bound)| !reaches_threshold(bound, limit, percent))
    }

    /// ID 22 at the head's chain-info.
    fn replenishment_interval(&self) -> Option<u32> {
        let source = self.chain_info_at_head();
        let configuration = self.chain_config.active_configuration()?;
        Some(
            configuration
                .with_chain_info(&source)
                .mempool_replenishment_interval_ms(),
        )
    }

    /// The end-of-root replenishment rule (DEC-461): below the threshold with
    /// no request scheduled — the drop, a Ready entry, a restart — the first
    /// request waits a uniform `j ∈ [0, ID 22]` from the `replenishment`
    /// stream; at or above it a past instant is cancelled and a future one
    /// kept (an excursion above never brings a request sooner than ID 22
    /// after the last); outside Ready nothing is scheduled. Whether the
    /// content is below.
    fn settle_replenishment(&mut self, now: u64) -> bool {
        let below = self.replenishment_below();
        if !self.is_ready() {
            self.replenishment_at = u64::MAX;
        } else if below {
            if self.replenishment_at == u64::MAX
                && let Some(interval) = self.replenishment_interval()
            {
                let jitter = self.replenishment_jitter.next_u64() % (u64::from(interval) + 1);
                self.replenishment_at = now.saturating_add(jitter);
            }
        } else if self.replenishment_at <= now {
            self.replenishment_at = u64::MAX;
        }
        below
    }

    /// The tick's replenishment arm (precedence (5)): below the threshold
    /// with the scheduled instant reached, the request is due; the next one
    /// comes ID 22 later, with no jitter.
    pub(super) fn replenishment_tick(&mut self, now: u64) -> Option<TickOutcome> {
        if self.replenishment_at > now || !self.replenishment_below() {
            return None;
        }
        let interval = self.replenishment_interval()?;
        self.replenishment_at = now.saturating_add(u64::from(interval));
        Some(TickOutcome::SendMempoolReplenishmentRequest)
    }

    /// FR46 (DEC-461) — the replenishment request's content, read after
    /// [`TickOutcome::SendMempoolReplenishmentRequest`]: the `hash_crc32`
    /// values (IEEE CRC32 of the canonical transaction hash, FR30) of the
    /// transactions block `s` could include — non-Deferred, passing FR45 (1)
    /// and (3) — in FR45 priority order, at most `min(out.len(),`
    /// [`REPLENISHMENT_SNAPSHOT_MAX`]`)`. The count written; 0 outside Ready.
    /// Reads the mempool only, so it is valid whenever it is read.
    pub fn replenishment_snapshot(&self, out: &mut [u32]) -> usize {
        let cap = out.len().min(REPLENISHMENT_SNAPSHOT_MAX);
        let (true, Some(head), Some(w)) = (
            self.is_ready(),
            self.blocks.get(self.active_chain_head_idx),
            self.active_chain_length(),
        ) else {
            return 0;
        };
        let s = head.sequence().saturating_add(1);
        let clean_slot = is_clean_slot(s, self.verification_horizon());
        let mut written = 0;
        let mut cursor = None;
        while written < cap
            && let Some((slot, tx)) = self.mempool.top_after(cursor)
        {
            cursor = Some(slot);
            if super::creation::includable(&tx, s, w, clean_slot)
                && let Some(crc) = self.mempool.hash_crc32_at(slot)
            {
                out[written] = crc;
                written += 1;
            }
        }
        written
    }
}
