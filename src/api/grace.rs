//! FR47 grace-period fallback cycle (Story 8.5; DEC-488..496).
//!
//! The schedule runs for the **awaited position** `P_g`: the open run's `p`
//! while a run is open at the head, else `S_head + 1` (DEC-489). Its anchor is
//! the active block at `P_g − 1`; a root that ends on another anchor restarts
//! the origin ([`Blockchain::settle_grace`]), compared against the mark
//! [`Blockchain::begin_call`] took on the stack — no stored identity.
//!
//! The origin is one event-time instant and its state (DEC-488): at an anchor
//! change `grace_base = now + ID 1`, unarmed; at the first includable moment
//! (FR45's RAM bound at `P_g` counts a candidate, the clean-slot filter
//! included, DEC-492) `max(grace_base, now)`, armed; armed and at the fill
//! threshold, `min(grace_base, now)`. Armed, `grace_base` is
//! `t_exp = min(t_fill, max(t_accept + ID 1, t_first))`. Rank `k ≥ 1` of the
//! creator order at `P_g − 1` is admitted at `t_exp + ID 2 + (k − 1) · ID 31`;
//! the rank marker records which ranks' held candidates the expiry tick has
//! evaluated (DEC-491). A head that moves on the same anchor restarts the
//! marker (code review RD3): the candidates' evaluation context changed, and
//! the ring keeps one support per block.

use super::schedule::{CallStart, HeadMark};
use super::twin::TwinScan;
use super::*;
use crate::creator::{admitted, rank_of};

/// The origin's state (DEC-488): one byte beside `grace_base`.
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum GraceState {
    /// No includable transaction seen since the anchor changed (or not
    /// Ready): no rank beyond the top is admitted, no expiry is due.
    Unarmed,
    /// `grace_base` is `t_exp`: rank `k ≥ 1` at `t_exp + ID 2 + (k − 1) · ID 31`.
    Armed,
}

/// How [`Blockchain::evaluate_support`] learns the grace admission of the
/// candidate's creator.
#[derive(Clone, Copy)]
pub(super) enum GraceCheck {
    /// Check it at this instant (an intake).
    At(u64),
    /// The caller ranked the creator within the admitted prefix (the expiry
    /// tick, on its own projection).
    Admitted,
}

/// The candidates one expiry tick ranks (DEC-491): the smallest ranks are
/// kept by bounded insertion; a rank that did not fit holds the marker below
/// it, so a later tick evaluates it.
const GRACE_CANDIDATES: usize = 8;

/// One ranked candidate: `(rank, idx, creator, first_voted_node)`.
type Candidate = (u32, u32, u32, u32);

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
    /// `(P_g, anchor)`: the awaited position and the active block at
    /// `P_g − 1` (DEC-489). RAM; `None` outside Ready, without a head, or at
    /// the FR53 ceiling, where no block follows the head.
    pub(super) fn grace_position(&self) -> Option<(u32, u32)> {
        if !self.is_ready() {
            return None;
        }
        let head = self.active_chain_head_idx;
        if self.active_open_run == NO_OPEN_RUN {
            let s_head = self.blocks.get(head)?.sequence();
            return Some((crate::snake_chain::next_sequence(s_head)?, head));
        }
        let p = self.active_open_run;
        Some((p, self.ancestor_at(head, p.checked_sub(1)?).ok()??))
    }

    /// The anchor's identity (slot and hash) for the root's start / end
    /// comparison; the empty mark outside Ready, so a Ready entry restarts.
    pub(super) fn anchor_mark(&self) -> HeadMark {
        let idx = self.grace_position().map_or(NONE_REF, |(_, anchor)| anchor);
        HeadMark::of(&self.blocks, idx)
    }

    /// IDs 1, 2 and 31 at the active head's chain-info.
    fn grace_parameters(&self) -> Option<(u32, u32, u32)> {
        let source = self.chain_info_at_head();
        let configuration = self.chain_config.active_configuration()?;
        let resolved = configuration.with_chain_info(&source);
        Some((
            resolved.inter_block_interval_ms(),
            resolved.grace_period_window_ms(),
            resolved.grace_period_step_ms(),
        ))
    }

    /// The start of the origin's lifetime part of [`Self::settle_grace`]: the
    /// not-Ready reset, the restart on an anchor change (D2) and the marker's
    /// restart on a head move over the same anchor (RD3). `start` is the
    /// root's marks, moved to the current anchor and head, so a second call in
    /// the same root restarts nothing (the intake runs it before its support
    /// decision, `receive_block`; the tick before its expiry arm, `on_tick`).
    pub(super) fn restart_grace_if_moved(&mut self, start: &mut CallStart, now: u64) {
        let anchor = self.anchor_mark();
        let head = self.head_mark();
        let moved = head != start.grace_head;
        start.grace_head = head;
        if !self.is_ready() {
            self.grace_told.forget();
            self.grace_state = GraceState::Unarmed;
            self.grace_marker = 0;
            start.anchor = anchor;
            return;
        }
        if anchor != start.anchor {
            self.restart_origin(now);
            start.anchor = anchor;
        } else if moved {
            self.grace_marker = 0;
        }
    }

    /// D2's restart: `grace_base = now + ID 1`, unarmed, marker 0.
    fn restart_origin(&mut self, now: u64) {
        let interval = self
            .grace_parameters()
            .map_or(0, |(interval, _, _)| interval);
        self.grace_base = now.saturating_add(u64::from(interval));
        self.grace_told.forget();
        self.grace_state = GraceState::Unarmed;
        self.grace_marker = 0;
    }

    /// DEC-488 — the origin at a root's end, after [`Self::restart_grace_if_moved`]:
    /// unarmed and a candidate countable, `grace_base = max(grace_base, now)`,
    /// armed; armed and the bound at the ID 20 threshold, `min(grace_base,
    /// now)`. `direct_fill` is the `(count, reaches)` pass the replenishment
    /// rule made for `S_head + 1`, the direct case's `P_g`; the run case makes
    /// its own at `P_g`. In the direct case a fact block due at `P_g`
    /// (DEC-478's scan) arms an unarmed schedule as a candidate does (DEC-501
    /// (a): the top has content to make, DEC-477), so a silent top is
    /// replaced with an empty mempool too; the scan runs only when no
    /// candidate armed it. A replay due at `P_g` arms it too (DEC-535), in
    /// the direct and the run case, before the fact scan: RAM only, but for
    /// a run opener's carry-forward (DEC-549, one read behind a RAM
    /// pre-filter).
    pub(super) fn settle_grace(
        &mut self,
        start: &mut CallStart,
        now: u64,
        direct_fill: Option<(usize, bool)>,
        scan: &mut Option<TwinScan>,
    ) {
        self.restart_grace_if_moved(start, now);
        if self.grace_position().is_none() {
            return;
        }
        let fill = if self.active_open_run == NO_OPEN_RUN {
            direct_fill
        } else {
            self.fill_level(self.active_open_run)
        };
        let Some((count, reaches)) = fill else {
            return;
        };
        let mut starts = None;
        if self.grace_state == GraceState::Unarmed {
            starts = if count > 0 {
                Some(logging::word("candidate"))
            } else if self.replay_due_at_awaited() {
                Some(logging::word("replay"))
            } else if self.fact_due_direct(scan) {
                Some(logging::word("fact"))
            } else {
                None
            };
        }
        if starts.is_some() {
            self.grace_base = self.grace_base.max(now);
            self.grace_state = GraceState::Armed;
        }
        if self.grace_state == GraceState::Armed && reaches {
            self.grace_base = self.grace_base.min(now);
        }
        self.record_grace(starts, now);
    }

    /// Record 19: the schedule starts, and the highest rank it admits by now.
    fn record_grace(&self, starts: Option<Note<&'static str>>, now: u64) {
        if !logging::ON {
            return;
        }
        if let Some(cause) = starts {
            record!(
                debug,
                "grace state=starts seq={} from={} cause={cause}",
                logging::OrNone(self.grace_position().map(|(p, _)| p)),
                self.grace_base
            );
        }
        let rank = self.grace_rank(now);
        if rank > 0 && self.grace_told.changes_to(rank) {
            record!(
                debug,
                "grace state=admits seq={} rank={rank}",
                logging::OrNone(self.grace_position().map(|(p, _)| p))
            );
        }
    }

    /// DEC-535 — whether `P_g` owes a replay: a chain-config replay (FR49)
    /// or a balance replay (FR50 trigger 1; Story 9.3 D4, DEC-540). In the
    /// direct case the recorded obligation of `S_head + 1`; a due
    /// carry-forward (FR51) arms there as a fill candidate
    /// ([`Self::fill_bound`]). In the run case: block `p − W` on the
    /// anchor's chain is a chain-config block (the opener's position owed
    /// it, so the run's proposer had content to make; a chain-config block
    /// can stand where nothing was owed, so its own kind would not do), or
    /// the opener at `p` is a balance block — for this kind the opener's
    /// type is exact: a balance block stands only where a balance block was
    /// owed (DEC-519; trigger 2 owes it as `Balance`, DEC-544, so it arms as
    /// trigger 1 does) —, or the opener carries a carry-forward (DEC-549:
    /// exact both ways under DEC-546 and the binding; RAM pre-filter first —
    /// the opener a transaction block, `p − W` with a set bit, which only a
    /// spend clears and nothing at or above `p` can spend — then one read
    /// of the opener). The opener is on the active chain, judged at Tier 3
    /// or, on a window-anchored node, in the pass's exact zone (Ready needs
    /// `S_head ≥ a + W + H − 1`, a run lies within `H` of the head, so
    /// `p ≥ a + W`); pending side heads and Stored-unjudged blocks are not on
    /// it, and re-entry to Collecting discards the run (DEC-511). Configuration
    /// check 21 keeps a chain-config drop off a clean slot, so DEC-492's
    /// filter needs no case for it.
    fn replay_due_at_awaited(&self) -> bool {
        if self.active_open_run == NO_OPEN_RUN {
            return matches!(
                self.next_obligation,
                Some(TailObligation::ChainConfig | TailObligation::Balance)
            );
        }
        let Some((p, anchor)) = self.grace_position() else {
            return false;
        };
        let kind = |idx: Option<u32>| {
            idx.and_then(|idx| self.blocks.get(idx))
                .map(|entry| entry.payload_type())
        };
        let opener = self
            .ancestor_at(self.active_chain_head_idx, p)
            .ok()
            .flatten();
        let opener_kind = kind(opener);
        // A balance opener settles it without the walk to `p − W`.
        if opener_kind == Some(PAYLOAD_TYPE_BALANCE) {
            return true;
        }
        let dropped = self
            .active_chain_length()
            .and_then(|w| p.checked_sub(w))
            .and_then(|s| self.ancestor_at(anchor, s).ok().flatten());
        kind(dropped) == Some(PAYLOAD_TYPE_CHAIN_CONFIG)
            || (opener_kind == Some(PAYLOAD_TYPE_TRANSACTION)
                && dropped.and_then(|idx| self.blocks.has_available_utxo(idx)) == Some(true)
                && opener.and_then(|idx| self.carries_carry_forward_at(idx)) == Some(true))
    }

    /// DEC-549 / DEC-550 — whether the block at `idx` carries a
    /// carry-forward: one read, in its own frame, behind the caller's RAM
    /// pre-filter; `None` on a failed read (it arms nothing, the next root
    /// looks again; it endorses nothing).
    #[inline(never)]
    pub(super) fn carries_carry_forward_at(&self, idx: u32) -> Option<bool> {
        #[cfg(test)]
        crate::approval::test_seams::count(&crate::approval::test_seams::CARRY_FORWARD_READS);
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        self.view_retained(idx, &mut buf)
            .map(|view| carry_forward_of(&view).is_some())
    }

    /// DEC-501 (a) — whether a fact block is due at `S_head + 1` on the
    /// head (the direct case only: a run's position belongs to its creator),
    /// on the root's one scan (DEC-532).
    fn fact_due_direct(&self, scan: &mut Option<TwinScan>) -> bool {
        self.active_open_run == NO_OPEN_RUN && self.fact_due_at_head(scan)
    }

    /// The instant rank `rank ≥ 1` is admitted, saturating; `None` while
    /// unarmed. The schedule's one formula: the first expiry, then one step
    /// per rank (rank 0, the top, is always admitted).
    pub(super) fn rank_instant(&self, rank: u32) -> Option<u64> {
        let (_, window, step) = self.grace_parameters()?;
        let first = match self.grace_state {
            GraceState::Unarmed => return None,
            GraceState::Armed => self.grace_base.saturating_add(u64::from(window)),
        };
        let later = u64::from(rank.checked_sub(1)?).saturating_mul(u64::from(step));
        Some(first.saturating_add(later))
    }

    /// `k(now)` (FR47, DEC-203): the highest admitted rank — 0 while unarmed
    /// or before the first expiry, every rank from it on when ID 31 is 0;
    /// capped at the roster (the registered-node watermark).
    pub(super) fn grace_rank(&self, now: u64) -> u32 {
        let (Some(first), Some((_, _, step))) = (self.rank_instant(1), self.grace_parameters())
        else {
            return 0;
        };
        let roster = self.node_info.max_known_node_id();
        if now < first {
            0
        } else if step == 0 {
            roster
        } else {
            let k = ((now - first) / u64::from(step)).saturating_add(1);
            u32::try_from(k).map_or(roster, |k| k.min(roster))
        }
    }

    /// The registry's grace term (DEC-491): the instant rank `g + 1` is
    /// admitted, while armed and `g + 1` is within the roster. Arithmetic, no
    /// read.
    pub(super) fn grace_term(&self) -> Option<u64> {
        let next = self.grace_marker.checked_add(1)?;
        if !self.is_ready() || next > self.node_info.max_known_node_id() {
            return None;
        }
        self.rank_instant(next)
    }

    /// [`GraceCheck`]'s answer for `creator`.
    pub(super) fn grace_admitted(
        &mut self,
        creator: u32,
        grace: GraceCheck,
    ) -> Result<(), Withheld> {
        match grace {
            GraceCheck::At(now) => self.grace_admits(creator, now),
            GraceCheck::Admitted => Ok(()),
        }
    }

    /// FR47 (DEC-203, DEC-489) — whether the grace expansion at `now` admits
    /// `creator` over the creator order at `P_g − 1`: the live engine when the
    /// head is the anchor, else DEC-238's scoped rewind of the run above it
    /// (a refused projection admits nothing; a failed restore re-enters at
    /// once, DEC-205). Rank 0 alone needs no rewind: the top's own block at
    /// `P_g` is never a support candidate.
    pub(super) fn grace_admits(&mut self, creator: u32, now: u64) -> Result<(), Withheld> {
        let answer = |admits| {
            if admits {
                Ok(())
            } else {
                Err(Withheld::NotAdmitted)
            }
        };
        let k = self.grace_rank(now);
        // The Story 6.4 support tests: every rank admitted, on the real order.
        #[cfg(test)]
        let k = if crate::approval::test_seams::grace_admits() {
            u32::MAX
        } else {
            k
        };
        let Some((p, anchor)) = self.grace_position() else {
            return answer(false);
        };
        let head = self.active_chain_head_idx;
        if anchor == head {
            return answer(admitted(&self.vote_engine, creator, k));
        }
        if k == 0 {
            return answer(false);
        }
        let opener = self
            .ancestor_at(head, p)
            .ok()
            .flatten()
            .ok_or(Withheld::MissingBlock)?;
        let (run_creator, _) = self.header_at(opener).ok_or(Withheld::Unreadable)?;
        let mut admits = false;
        match self.vote_projection(opener, head, run_creator, true, |bc, at_tip| {
            if !at_tip {
                admits = admitted(&bc.vote_engine, creator, k);
            }
            true
        }) {
            Projected::Done => answer(admits),
            // The closure refuses nothing: a read failed.
            Projected::Refused => Err(Withheld::Unreadable),
            Projected::RestoreFailed => {
                self.reenter_after_failed_restore();
                Err(Withheld::Restore)
            }
        }
    }

    /// DEC-491 — the expiry tick's support arm (precedence (3)): the held
    /// children of the anchor at `P_g` whose creators rank in `(g, k(now)]`
    /// at `P_g − 1` (one header read each, on one `vote_projection`),
    /// evaluated in rank order; the first support is returned and the marker
    /// `g` becomes its rank. When none emits, `g = k(now)` (below a rank that
    /// did not fit the candidate array, past it when that rank was the first
    /// one: code review RP3). A candidate the node already supported (ring
    /// `SameBlock`) is not signed again; a refused projection advances the
    /// marker (no loop). In the direct case (`P_g = S_head + 1`) every child
    /// of the head at `P_g` is unconnected, which no support evaluation
    /// accepts: the marker moves to `k` with no read, and the head move that
    /// connects one restarts it (code review RD3).
    #[inline(never)]
    pub(super) fn grace_tick(&mut self, now: u64) -> Option<SupportMessage> {
        let k = self.grace_rank(now);
        let g = self.grace_marker;
        if k <= g {
            return None;
        }
        let head = self.active_chain_head_idx;
        let Some((p, anchor)) = self.grace_position().filter(|&(_, anchor)| anchor != head) else {
            self.grace_marker = k;
            return None;
        };
        let mut ranked: [Candidate; GRACE_CANDIDATES] = [(0, 0, 0, 0); GRACE_CANDIDATES];
        let mut held = 0usize;
        let mut overflow = u32::MAX;
        let mut collect = |bc: &Self| {
            for idx in 0..MAX_BLOCKS as u32 {
                if !bc
                    .blocks
                    .get(idx)
                    .is_some_and(|entry| entry.parent_ref() == anchor && entry.sequence() == p)
                {
                    continue;
                }
                let Some((creator, first_voted)) = bc.header_at(idx) else {
                    continue;
                };
                let rank = rank_of(&bc.vote_engine, creator);
                if rank <= g || rank > k {
                    continue;
                }
                let candidate = (rank, idx, creator, first_voted);
                let mut at = held;
                while at > 0 && candidate.0 < ranked[at - 1].0 {
                    at -= 1;
                }
                if at == GRACE_CANDIDATES {
                    overflow = overflow.min(rank);
                    continue;
                }
                if held == GRACE_CANDIDATES {
                    overflow = overflow.min(ranked[GRACE_CANDIDATES - 1].0);
                } else {
                    held += 1;
                }
                ranked.copy_within(at..held - 1, at + 1);
                ranked[at] = candidate;
            }
        };
        let run_creator = self
            .ancestor_at(head, p)
            .ok()
            .flatten()
            .and_then(|opener| Some((opener, self.header_at(opener)?.0)));
        let projected = match run_creator {
            Some((opener, creator)) => {
                self.vote_projection(opener, head, creator, true, |bc, at_tip| {
                    if !at_tip {
                        collect(bc);
                    }
                    true
                })
            }
            None => Projected::Refused,
        };
        if matches!(projected, Projected::RestoreFailed) {
            self.reenter_after_failed_restore();
            return None;
        }
        for &(rank, idx, creator, first_voted) in &ranked[..held] {
            let same = self
                .blocks
                .get(idx)
                .map(|entry| NonConflictRing::key_of(entry.hash()))
                .is_some_and(|key| {
                    self.non_conflict.check(creator, p, key) == RingCheck::SameBlock
                });
            if same {
                continue;
            }
            if let Some(message) =
                self.decide_support(idx, creator, first_voted, GraceCheck::Admitted)
            {
                self.grace_marker = rank;
                return Some(message);
            }
        }
        self.grace_marker = marker_after(k, g, overflow);
        None
    }
}

/// The marker after an expiry tick that emitted nothing, `g < k`: `k`, or
/// below the first rank that did not fit the candidate array (`overflow`,
/// `u32::MAX` when all fitted); past that rank when it was `g + 1` itself
/// (every kept candidate had it: one creator's blocks at `P_g`), so the
/// marker always moves (code review RP3).
pub(super) fn marker_after(k: u32, g: u32, overflow: u32) -> u32 {
    let stop = overflow.saturating_sub(1);
    k.min(if stop > g { stop } else { overflow })
}
