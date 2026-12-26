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
use super::twin::TwinScan;
use super::*;
use crate::creator::rank_of;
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

impl HeadMark {
    /// The identity of the block at `idx`; the zero hash when there is none.
    pub(super) fn of<const MAX_BLOCKS: usize, const UTXO_BYTES: usize>(
        blocks: &BlockTable<MAX_BLOCKS, UTXO_BYTES>,
        idx: u32,
    ) -> Self {
        HeadMark {
            idx,
            hash: blocks.get(idx).map_or([0; 32], |entry| *entry.hash()),
        }
    }
}

/// What a root's [`Blockchain::begin_call`] marks on the stack: the active
/// head (DEC-444), the grace anchor, the active block below the awaited
/// position (DEC-489), and the head the grace marker was last set against
/// (code review RD3), moved on by each grace restart in the root.
#[derive(Clone, Copy)]
pub(super) struct CallStart {
    pub(super) head: HeadMark,
    pub(super) anchor: HeadMark,
    pub(super) grace_head: HeadMark,
    /// No call has set `t_accept`: after the genesis call, which schedules
    /// nothing, record 8 is this call's.
    first: Note<bool>,
}

/// What record 8 says beside the wake-up: why this node may not create, and
/// which term won.
pub(super) struct Plan {
    pub(super) blocked: Cause,
    pub(super) why: Note<&'static str>,
}

impl Plan {
    fn waking(self, why: &'static str) -> Self {
        Self {
            why: logging::word(why),
            ..self
        }
    }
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
        HeadMark::of(&self.blocks, self.active_chain_head_idx)
    }

    /// The start of every state-changing root: the head the root's
    /// [`Self::settle_call`] compares against, after the start-of-root
    /// replenishment step (DEC-461) — a scheduled request whose instant has
    /// passed while the content was at or above the threshold is cancelled, so
    /// the root that drops it below draws a fresh jitter instead of firing at
    /// once. One `fill_bound` pass, only in that case. The grace anchor is
    /// marked beside the head (DEC-489).
    pub(super) fn begin_call(&mut self, now: u64) -> CallStart {
        if self.replenishment_at <= now && !self.replenishment_below() {
            self.replenishment_at = u64::MAX;
        }
        let head = self.head_mark();
        CallStart {
            head,
            anchor: self.anchor_mark(),
            grace_head: head,
            first: Note::new(|| self.t_accept == T_ACCEPT_UNSET),
        }
    }

    /// The end of every state-changing root (AR4; DEC-444, DEC-448, DEC-450,
    /// DEC-461). When the active head differs from `before` — its slot or its
    /// hash — the head was accepted in this call: `t_accept = now` (also when
    /// none is recorded yet), and the next block's obligation is computed
    /// again (also after a failed computation, at most one read per call).
    /// Then the end-of-root replenishment rule, and the grace origin on its
    /// fill pass (DEC-488). Returns the call's
    /// [`NextCall`]; `creation` and `release_refused` are what the tick's own
    /// attempts leave (every other root passes `Creation::Open`, `false`).
    ///
    /// First one unverified twin is settled (DEC-608); while another waits,
    /// the next call is due at once. A slot the call found corrupt is
    /// released before the settling (DEC-584), so all of
    /// this settles on the state the node keeps; last the active head is marked
    /// (DEC-582). What the tick's attempts left no longer holds after a release:
    /// the lost block may have refused them. A release that leaves the node
    /// outside Ready with an FR2 pick asks for the next tick at once, which
    /// re-enters (DEC-587): with only its head lost, no parent is missing, and
    /// nothing else would call.
    pub(super) fn settle_call(
        &mut self,
        mut before: CallStart,
        now: u64,
        mut creation: Creation,
        mut release_refused: bool,
        mut scan: Option<TwinScan>,
    ) -> NextCall {
        let mut released = false;
        let twin_waits = self.settle_twin();
        loop {
            // The memo of a twin scan stays true: no release makes a fact due.
            if self.release_corrupt_slot() {
                released = true;
                creation = Creation::Open;
                release_refused = false;
            }
            let (next, plan) = self.settle(&mut before, now, creation, release_refused, &mut scan);
            let pick = released && !self.is_ready() && self.evaluate_stopping_condition().is_some();
            // The release, the settling and the evaluation read blocks too and
            // can note the next slot. Each round frees one.
            if self.slot_faults.corrupt.get() == NONE_REF {
                self.mark_active_head();
                self.reentry_due |= pick;
                let (next, plan) = if self.reentry_due {
                    (NextCall::At(now), plan.waking("re-entry"))
                } else if twin_waits {
                    (NextCall::At(now), plan.waking("twin"))
                } else {
                    (next, plan)
                };
                if released && !self.is_ready() && !pick {
                    self.record_collecting();
                }
                self.record_support_state();
                self.record_next(&before, &next, plan);
                return next;
            }
        }
    }

    /// One pass of [`Self::settle_call`]: idempotent.
    fn settle(
        &mut self,
        before: &mut CallStart,
        now: u64,
        creation: Creation,
        release_refused: bool,
        scan: &mut Option<TwinScan>,
    ) -> (NextCall, Plan) {
        let changed = self.head_mark() != before.head;
        if changed || self.t_accept == T_ACCEPT_UNSET {
            self.t_accept = now;
        }
        if changed || self.next_obligation.is_none() {
            self.next_obligation = self.obligation_for_next_block();
        }
        let fill = self.settle_replenishment(now);
        self.settle_grace(before, now, fill, scan);
        let below = fill.is_some_and(|(_, reaches)| !reaches);
        self.next_call(now, creation, release_refused, below, scan)
    }

    /// The one `NextCall` rule (AC1): the earliest of the armed terms; `Idle`
    /// when none is. A past instant calls back at once.
    pub(super) fn next_call(
        &self,
        now: u64,
        creation: Creation,
        release_refused: bool,
        below: bool,
        scan: &mut Option<TwinScan>,
    ) -> (NextCall, Plan) {
        let recovery = match self.next_parent_recovery_call() {
            NextCall::At(at) => Some(at),
            NextCall::Idle => None,
        };
        let mut blocked = logging::cause("none");
        let (create, run) = match creation {
            Creation::Refused => {
                blocked = logging::cause("refused");
                (None, None)
            }
            Creation::Open | Creation::FillShort => (
                match self.creation_gate_open() {
                    Ok((_, s, rank)) => self.creation_instant_at(s, rank, now, creation, scan),
                    Err(closed) => {
                        blocked = logging::why(&closed);
                        None
                    }
                },
                self.run_step(now).map(|(_, step)| match step {
                    ApprovalStep::WaitUntil(at) => at,
                    _ => now,
                }),
            ),
        };
        let release = if release_refused {
            None
        } else {
            self.release_call(now)
        };
        let replenishment =
            (below && self.replenishment_at != u64::MAX).then_some(self.replenishment_at);
        let first = [
            (recovery, logging::word("parent-request")),
            (create, logging::word("creation")),
            (release, logging::word("release")),
            (run, logging::word("approval")),
            (self.grace_term(), logging::word("grace")),
            (replenishment, logging::word("replenishment")),
        ]
        .into_iter()
        .filter_map(|(at, why)| Some((at?, why)))
        .min_by_key(|(at, _)| *at);
        let (next, why) = match first {
            Some((at, why)) => (NextCall::At(at), why),
            None => (NextCall::Idle, logging::word("none")),
        };
        (next, Plan { blocked, why })
    }

    /// Record 8: what comes after the new head. Once per call that changed it;
    /// after the genesis call, which has no time, by the next one.
    pub(super) fn record_next(&self, before: &CallStart, next: &NextCall, plan: Plan) {
        let first = before.first.get() == Some(true) && self.is_ready();
        if !logging::ON || (self.head_mark() == before.head && !first) {
            return;
        }
        let top =
            |of: &dyn Fn() -> Option<u32>| logging::OrNone(self.is_ready().then(of).flatten());
        record!(
            debug,
            "next seq={} creator={} rank={} owes={} blocked={} at={} why={}",
            logging::OrNone(
                self.blocks
                    .get(self.active_chain_head_idx)
                    .map(|head| head.sequence().saturating_add(1))
            ),
            top(&|| self.vote_engine.top_creator()),
            top(&|| Some(rank_of(&self.vote_engine, self.local_node_id))),
            match self.next_obligation {
                None => "unknown",
                Some(TailObligation::None) => "none",
                Some(TailObligation::ChainConfig) => "chain-config",
                Some(TailObligation::Balance) => "balance",
                Some(TailObligation::Utxo) => "utxo",
            },
            plan.blocked,
            logging::OrNone(match next {
                NextCall::At(at) => Some(*at),
                NextCall::Idle => None,
            }),
            plan.why
        );
    }

    /// FR46 (DEC-461) — whether the mempool content is below the fill
    /// threshold: in Ready, the trigger-(a) RAM bound of what block `s` could
    /// carry ([`Self::fill_bound`], FR45 (1) and (3)) below ID 20 % of the
    /// limit. `s` is the next sequence, the head's + 1 saturating at the FR53
    /// ceiling (the measure, not a creation).
    pub(super) fn replenishment_below(&self) -> bool {
        self.next_fill().is_some_and(|(_, reaches)| !reaches)
    }

    /// The fill level of the next block, `S_head + 1` saturating at the FR53
    /// ceiling: [`Self::fill_level`]; `None` outside Ready.
    fn next_fill(&self) -> Option<(usize, bool)> {
        if !self.is_ready() {
            return None;
        }
        let head = self.blocks.get(self.active_chain_head_idx)?;
        self.fill_level(head.sequence().saturating_add(1))
    }

    /// FR45's RAM bound for block `s` ([`Self::fill_bound`], (1) and (3)):
    /// its candidate count and whether its payload reaches ID 20 % of the
    /// limit — the replenishment measure and the grace origin's (DEC-488).
    pub(super) fn fill_level(&self, s: u32) -> Option<(usize, bool)> {
        let (percent, _, _) = self.creation_parameters()?;
        let limit = self.enforceable_block_size_limit() as usize;
        self.fill_bound(s)
            .map(|(count, bound)| (count, reaches_threshold(bound, limit, percent)))
    }

    /// ID 22 at the head's chain-info.
    pub(super) fn replenishment_interval(&self) -> Option<u32> {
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
    /// kept (an excursion above never brings a request sooner than 2 × ID 22
    /// after the last); outside Ready nothing is scheduled. The fill level the
    /// rule measured ([`Self::next_fill`]), for the grace origin.
    fn settle_replenishment(&mut self, now: u64) -> Option<(usize, bool)> {
        let fill = self.next_fill();
        let below = fill.is_some_and(|(_, reaches)| !reaches);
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
        fill
    }

    /// The tick's replenishment arm (precedence (5)): below the threshold
    /// with the scheduled instant reached, the request is due; the next one
    /// comes 2 × ID 22 later, with no jitter: twice the wait a responder sets
    /// between two answers to one request (DEC-189, DEC-618), so a delay on the
    /// radio of up to ID 22 does not bring a request under it (DEC-617). The
    /// first request after a restart or a Ready entry can still come sooner.
    pub(super) fn replenishment_tick(&mut self, now: u64) -> Option<TickOutcome> {
        if self.replenishment_at > now || !self.replenishment_below() {
            return None;
        }
        let interval = self.replenishment_interval()?;
        self.replenishment_at = now.saturating_add(2 * u64::from(interval));
        record!(
            debug,
            "exchange state=requested hashes={}",
            self.replenishment_snapshot(&mut [0; REPLENISHMENT_SNAPSHOT_MAX])
        );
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
