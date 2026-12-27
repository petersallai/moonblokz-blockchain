//! FR9 pacing (Story 8.4; DEC-443, DEC-444, DEC-455..457): the verdict at
//! intake, the hold, and the release on the tick.
//!
//! A small transaction block — at least one ordinary transaction, its payload
//! below ID 20 % of the block-size limit — extending the active head before
//! `t_accept + ID 1` is held: judged by the whole step first, then stored with
//! its effects inverted (DEC-455), reported `Deferred`. Only `on_tick`
//! releases it (DEC-456): the continuation inside every other root skips the
//! held children of the head, and the release term of the `NextCall` rule
//! wakes the tick at the instant. The instant is measured from the head's
//! `t_accept`, so it needs no stored time (F2).

use super::creation::reaches_threshold;
use super::*;

/// The FR9 content parameters at the head's chain-info: the block-size limit
/// the threshold is measured against, ID 20 and ID 1.
#[derive(Clone, Copy)]
pub(super) struct Pacing {
    limit: usize,
    percent: u8,
    interval: u32,
}

/// What the tick's release did (AC4).
pub(super) enum Release {
    /// Nothing held is due, the released candidate was invalid and is gone,
    /// or the release ended unrelayed: a re-entry is due (the next behaviour
    /// waits for it), or a switch in the same call moved the head away (a
    /// side branch left pending by a local failure connected and outranked
    /// it; the creation waits for the next call, code review RD-A).
    None,
    /// The released block became, and stayed, the active head: relay it.
    Relayed(StoredBlock),
    /// The re-judge, or the rank read that picks the candidate, failed
    /// locally: the candidate stays Stored and the release term is not
    /// returned before the next state-changing call (the DEC-452 rule); the
    /// tick passes on to creation, so a persistent fault cannot loop it.
    Refused,
}

/// The FR37 vote step's verdict on a block about to be held (code review
/// RD4): the step's last fallible check, run and undone at intake so the hold
/// stores no block the whole step refuses (DEC-019).
pub(super) enum HeldVotes {
    /// The apply and its exact undo both ran: the block is held as valid.
    Valid,
    /// A read failed, the engine is unparameterized, or its result is not
    /// trusted: held without the mark, judged in full at the release.
    Local(ProcessingError),
    /// The apply refused on the block's own content: exact evidence.
    Invalid(ProcessingError),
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
    /// IDs 20 and 1 at the head's chain-info and the enforceable limit;
    /// `None` without a configuration.
    pub(super) fn pacing(&self) -> Option<Pacing> {
        let (percent, interval, _) = self.creation_parameters()?;
        Some(Pacing {
            limit: self.enforceable_block_size_limit() as usize,
            percent,
            interval,
        })
    }

    /// The release instant of the head's held children: `t_accept + ID 1`,
    /// with `now` as the origin while no root with a clock has seen the head
    /// (the head is then accepted in this root, F3).
    fn release_instant(&self, pacing: Pacing, now: u64) -> u64 {
        let origin = if self.t_accept == T_ACCEPT_UNSET {
            now
        } else {
            self.t_accept
        };
        origin.saturating_add(u64::from(pacing.interval))
    }

    /// AC3 — the wait `block`, an inbound direct extension of the active head
    /// in Ready, owes under FR9: `Some(origin + ID 1 − now)` when it is a
    /// transaction block — whatever it carries, a carry-forward-only block
    /// included (DEC-521, Story 9.5) — its payload (`2 + Σ len`, trigger
    /// (a)'s measure) below ID 20 % of the limit, arriving before the
    /// instant. Not inside a run open at the head (DEC-548): its type-1 block
    /// is the run's carry-forward replay, timed by FR29's ID 27. Intake runs
    /// before anything in its root moves the head, so the origin is the
    /// head's `t_accept` (F3).
    pub(super) fn pace_wait(&self, block: &BlockView<'_>, now: u64) -> Option<u64> {
        let pacing = self.pacing()?;
        if block.payload_type() != PAYLOAD_TYPE_TRANSACTION
            || reaches_threshold(block.len() - HEADER_SIZE, pacing.limit, pacing.percent)
            || self.active_open_run != NO_OPEN_RUN
        {
            return None;
        }
        let release = self.release_instant(pacing, now);
        (now < release).then(|| release - now)
    }

    /// RD4 — runs the FR37 vote step of the block at `idx`, judged `Valid` by
    /// the derive half and about to be held, then its exact undo, so the
    /// engine is as it was and the caller inverts the derive. Its errors are
    /// classified as the commit's (`is_evidence`); a failed undo leaves the
    /// engine untrusted and escalates, as a failed switch undo does
    /// (DEC-205).
    pub(super) fn judge_held_votes(
        &mut self,
        block: &BlockView<'_>,
        idx: u32,
        derivation: &BlockDerivation,
    ) -> HeldVotes {
        let name = logging::name_in(block);
        logging::trial("held-block", name);
        let votes = self.try_held_votes(block, idx, derivation);
        let (verdict, cause) = match &votes {
            HeldVotes::Valid => ("valid", None),
            HeldVotes::Invalid(err) => ("invalid", Some(logging::why(err))),
            HeldVotes::Local(err) => ("failed", Some(logging::why(err))),
        };
        logging::trial_end("held-block", name, verdict, logging::OrNone(cause));
        votes
    }

    /// The trial of [`Self::judge_held_votes`].
    fn try_held_votes(
        &mut self,
        block: &BlockView<'_>,
        idx: u32,
        derivation: &BlockDerivation,
    ) -> HeldVotes {
        let (liveness, hold_exit) = (derivation.liveness, derivation.hold_exit);
        match self.run_vote_step(block, idx, false, liveness, hold_exit) {
            VoteRun::Ran(Ok(())) => {}
            VoteRun::Ran(Err(e)) => {
                let err = ProcessingError::Vote(e);
                return if is_evidence(&err) {
                    HeldVotes::Invalid(err)
                } else {
                    HeldVotes::Local(err)
                };
            }
            VoteRun::Unread => return HeldVotes::Local(ProcessingError::StorageRead),
            VoteRun::Faulted => {
                self.ask_reentry(self.is_ready(), logging::cause("vote-fault"));
                return HeldVotes::Local(ProcessingError::VoteFault);
            }
        }
        match self.run_vote_step(block, idx, true, liveness, hold_exit) {
            VoteRun::Ran(Ok(())) => HeldVotes::Valid,
            failed => {
                self.ask_reentry(self.is_ready(), logging::cause("vote-fault"));
                HeldVotes::Local(match failed {
                    VoteRun::Ran(Err(e)) => ProcessingError::Vote(e),
                    VoteRun::Unread => ProcessingError::StorageRead,
                    _ => ProcessingError::VoteFault,
                })
            }
        }
    }

    /// AC4 — a Stored child of the active head held by its content, from RAM
    /// (payload type and length): a carry-forward-only child too, paced on
    /// purpose (DEC-521). Not inside a run open at the head (DEC-548, as
    /// [`Self::pace_wait`]): a child that arrived before its parent is the
    /// run's carry-forward replay, promoted by the continuation. A child that
    /// already has a
    /// stored child of its own is not held (code review RD1): the network has
    /// built on it, so the continuation promotes it, and a node catching up
    /// waits only at the last block it recovered. Any Tier-1-admissible
    /// child lifts the hold — Tier 1 does not check its creator rank, so one
    /// node can — and an honest next creator, releasing the block earlier by
    /// propagation skew, may too; the lift is a pacing shortcut, never a
    /// validity verdict — the continuation judges the block in full.
    pub(super) fn is_held_child(&self, idx: u32, pacing: Pacing) -> bool {
        let head = self.active_chain_head_idx;
        self.active_open_run == NO_OPEN_RUN
            && self.blocks.get(idx).is_some_and(|entry| {
                entry.parent_ref() == head
                    && entry.status() == BlockStatus::Stored
                    && entry.payload_type() == PAYLOAD_TYPE_TRANSACTION
                    && !reaches_threshold(
                        (entry.len() as usize).saturating_sub(HEADER_SIZE),
                        pacing.limit,
                        pacing.percent,
                    )
            })
            && !(0..MAX_BLOCKS as u32).any(|other| {
                self.blocks
                    .get(other)
                    .is_some_and(|e| e.parent_ref() == idx)
            })
    }

    /// The release term of the `NextCall` rule (AC1 (iii), AC4): in Ready,
    /// while the active head has a held child, its instant (a past one calls
    /// back at once). The local node's creator role does not matter.
    pub(super) fn release_call(&self, now: u64) -> Option<u64> {
        if !self.is_ready() {
            return None;
        }
        let pacing = self.pacing()?;
        (0..MAX_BLOCKS as u32)
            .any(|idx| self.is_held_child(idx, pacing))
            .then(|| self.release_instant(pacing, now))
    }

    /// The tick's FR9 release (AC4, D3, DEC-456): at or after the instant, the
    /// best-ranked held child (FR21 rank among them) is judged again — its
    /// signatures were accepted at intake, so no signature work repeats — and
    /// promoted; then, as `receive_block` does after a promotion, the
    /// continuation over its own stored children (its held children are held
    /// again, from this call's `now`), the side-branch driver (its held
    /// siblings become side blocks) and the FR22 comparison. An invalid
    /// candidate goes with its descendants. The caller runs the re-entry and
    /// FR15 at the root.
    pub(super) fn release_tick(&mut self, now: u64) -> Release {
        let Some(pacing) = self.pacing().filter(|_| self.is_ready()) else {
            return Release::None;
        };
        if self.release_instant(pacing, now) > now {
            return Release::None;
        }
        let child = match self.best_stored_child(true) {
            Ok(Some(child)) => child,
            Ok(None) => return Release::None,
            // Held children that cannot be ranked: a child without a verdict.
            Err(unread) => {
                self.record_stalled(unread, &ProcessingError::StorageRead);
                return Release::Refused;
            }
        };
        let Some(hash) = self.blocks.get(child).map(|entry| *entry.hash()) else {
            return Release::None;
        };
        let name = logging::name(self.blocks.get(child));
        match self.apply_stored_child(child, self.snake_chain_tail_idx) {
            ChildStep::Applied {
                advance,
                value,
                creator,
                facts,
            } => self.promote_head_extension(child, value, creator, advance, facts),
            ChildStep::Local(err) => {
                self.record_stalled(child, &err);
                return Release::Refused;
            }
            ChildStep::Invalid(err) => {
                record!(
                    debug,
                    "released block={} result=invalid cause={}",
                    name,
                    logging::why(&err)
                );
                self.delete_subtree(child, logging::because("invalid", &err));
                return Release::None;
            }
        }
        if !self.reentry_due {
            self.drive_forward_extension();
        }
        if !self.reentry_due {
            let driver_best = self.connect_side_branches();
            if !self.reentry_due {
                self.compare_and_switch([None, driver_best]);
            }
        }
        // DEC-447 / DEC-456: only a block that is the active head at the end
        // of the call is relayed — not one a re-entry the call ends in may
        // move away.
        let is_head = self.active_chain_head_idx == child
            && self
                .blocks
                .get(child)
                .is_some_and(|entry| *entry.hash() == hash);
        record!(
            debug,
            "released block={} result={} cause=none",
            name,
            if is_head && !self.reentry_due {
                "head"
            } else {
                "replaced"
            }
        );
        if is_head && !self.reentry_due {
            Release::Relayed(StoredBlock { idx: child, hash })
        } else {
            Release::None
        }
    }
}
