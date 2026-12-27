//! Proposer side of approval: the accumulator, the evidence block, the vote
//! projection and the approval step, with the grace seam, the circulating
//! currency below the live position (Story 7.6) and the re-entry after a
//! failed restore (Story 6.6).

use super::creation::{CreationError, CreationFault, NotCreated, replay_kind};
use super::twin::TwinScan;
use super::*;

/// Why the local node's deviation collects no support (record 20).
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum NotOpened {
    NotReady,
    /// The active set is not known (record 23).
    ActiveSetOff,
    NoConfiguration,
    /// A block the check needs is not in the table.
    MissingBlock,
    /// A block the check needs could not be read.
    Unreadable,
    ParentNotActive,
    /// `p + H` is not above the head any more.
    RunBound,
    /// At or below the support floor: the vote header was never verified.
    BelowFloor,
    /// Not the local node's block, or not in deviation form.
    NoDeviation,
    /// The active chain above the parent belongs to another case than
    /// DEC-200's sibling, or already holds an evidence.
    OtherBlockActive,
    /// No active node is left to ask, or more than an evidence can name.
    NoSubgroup,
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
    /// Story 6.6 AC4 (D2) — opens the FR27 accumulator for the local node's
    /// own deviation `d` at `d_idx`: computes its subgroup once, at the event,
    /// and replaces any previous accumulator. An error, with nothing changed,
    /// unless the node is Ready with a valid active set and a configuration,
    /// `d` is the local node's block in deviation form, its parent is the
    /// active block at `p − 1` inside the window, `p + H > S_head`, `p > F`
    /// (DEC-214's soundness bound: below it the `cv` / `cvf` the evidence
    /// projection rewinds were never verified), the active chain above `p − 1`
    /// is `d` and its creator's blocks or, DEC-200's sibling case, another
    /// proposer's approval-less deviation `y@p` claiming the same `u` and its
    /// creator's blocks, and `A'` is not empty.
    ///
    /// Story 8.5 calls it when the local node creates a deviation block
    /// (Story 8.3 creates normal-form blocks only), a twin fact block in
    /// deviation form included (DEC-501 (a)); nothing does before it.
    pub(crate) fn open_approval(&mut self, d_idx: u32) -> Result<(), NotOpened> {
        let mut members = [0u32; MAX_SUBGROUP];
        let (p, hash, m) = self.ranked_subgroup(d_idx, &mut members)?;
        if self.approval.open(p, &hash, &members[..m]) {
            Ok(())
        } else {
            Err(NotOpened::NoSubgroup)
        }
    }

    /// [`Self::open_approval`] for the deviation just made, with record 20.
    pub(super) fn open_own_approval(&mut self, d_idx: u32) {
        let replaced = Note::new(|| {
            let (p, hash) = self.approval.deviation()?;
            self.approval_live_ram().ok()?;
            Some((p, *hash, self.approval.counts()))
        });
        let opened = self.open_approval(d_idx);
        let block = logging::name(self.blocks.get(d_idx));
        match opened {
            Ok(()) => {
                if let Some(Some((p, hash, counts))) = replaced.get() {
                    self.record_given_up(p, &hash, counts, logging::cause("replaced"));
                }
                // Another block at the same position has its own end.
                self.approval_told.forget();
                let (members, needed, _) = self.approval.counts();
                record!(
                    info,
                    "approval state=opened block={block} members={members} needed={needed}"
                );
            }
            Err(why) => record!(
                warn,
                "approval state=not-opened block={block} cause={}",
                logging::why(&why)
            ),
        }
    }

    /// AC4: the subgroup of the local deviation at `d_idx` in rank order
    /// (ascending `node_value`) into `out`; `(p, hash(d), m)`. One pass over
    /// `A'` keeps the `m` smallest values by bounded insertion into a
    /// transient `[u64; MAX_SUBGROUP]`, beside the correction's `[bool;
    /// MAX_NODES]` (its own frame).
    #[inline(never)]
    fn ranked_subgroup(
        &self,
        d_idx: u32,
        out: &mut [u32; MAX_SUBGROUP],
    ) -> Result<(u32, [u8; HASH_SIZE], usize), NotOpened> {
        if !self.is_ready() {
            return Err(NotOpened::NotReady);
        }
        if !self.active_set.is_valid() {
            return Err(NotOpened::ActiveSetOff);
        }
        let configuration = self
            .chain_config
            .active_configuration()
            .ok_or(NotOpened::NoConfiguration)?;
        let (w, h) = (
            configuration.active_chain_length(),
            configuration.verification_horizon(),
        );
        let d = self.blocks.get(d_idx).ok_or(NotOpened::MissingBlock)?;
        let (p, hash, parent) = (d.sequence(), *d.hash(), d.parent_ref());
        if !self.approval_parent_holds(p, parent) {
            return Err(NotOpened::ParentNotActive);
        }
        let s_head = self
            .blocks
            .get(self.active_chain_head_idx)
            .ok_or(NotOpened::MissingBlock)?
            .sequence();
        if p.checked_add(h).is_none_or(|bound| bound <= s_head) {
            return Err(NotOpened::RunBound);
        }
        if p <= self.non_conflict.floor() {
            return Err(NotOpened::BelowFloor);
        }
        let (creator_d, u) = self.header_at(d_idx).ok_or(NotOpened::Unreadable)?;
        if creator_d != self.local_node_id || creator_d == u {
            return Err(NotOpened::NoDeviation);
        }
        // Who extends `p − 1` on the active chain: nobody (the head is `p −
        // 1`), `d`'s creator from `d` up, or the DEC-200 sibling's creator.
        let above = s_head + 1 - p;
        let creator_above = if above == 0 {
            creator_d
        } else {
            let a_idx = self
                .ancestor_at(self.active_chain_head_idx, p)
                .ok()
                .flatten()
                .ok_or(NotOpened::MissingBlock)?;
            let creator_above = if a_idx == d_idx {
                creator_d
            } else {
                let (c_y, u_y) = self.header_at(a_idx).ok_or(NotOpened::Unreadable)?;
                if c_y == creator_d || c_y == u_y || u_y != u {
                    return Err(NotOpened::OtherBlockActive);
                }
                c_y
            };
            if self.active_above(a_idx, above) != AboveP::Clean {
                return Err(NotOpened::OtherBlockActive);
            }
            creator_above
        };
        let mut returned = [false; MAX_NODES];
        let returning = self
            .parent_set_correction(
                self.active_chain_head_idx,
                p,
                self.physical_counter_tail(),
                w,
                creator_above,
                &mut returned,
            )
            .flatten()
            .ok_or(NotOpened::Unreadable)?;
        let a_prime = APrime {
            proposer: creator_d,
            u,
            creator_d: creator_above,
            above,
            returning_d: returning,
            returned: &returned,
        };
        let m = self
            .rank_subgroup(
                &a_prime,
                p,
                parent,
                creator_d,
                configuration.required_support(),
                (self.active_chain_head_idx, true),
                out,
            )
            .map_err(|()| NotOpened::Unreadable)?
            .ok_or(NotOpened::NoSubgroup)?;
        Ok((p, hash, m))
    }

    /// The ranked subgroup core (ADR-015), shared by the proposer's open (6.6)
    /// and the evidence check (6.7 AC8): over `A'` (`a_prime`, at `p − 1`),
    /// `m = subgroup_size(required_support, |A'|)` and the `m` smallest node
    /// values under the seed of `(p, the currency after parent, proposer)`, in
    /// rank order (ascending value) into `out`. `Ok(None)` when `A'` is empty;
    /// `Err` when the currency cannot be read (`live`: the live position and
    /// whether the total is maintained there, see
    /// [`Self::circulating_currency_at`]) — local, never evidence (DEC-386).
    /// One pass by bounded insertion into a transient `[u64; MAX_SUBGROUP]` in
    /// its own frame.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub(super) fn rank_subgroup(
        &self,
        a_prime: &APrime<'_, MAX_NODES>,
        p: u32,
        parent: u32,
        proposer: u32,
        required_support: u8,
        live: (u32, bool),
        out: &mut [u32; MAX_SUBGROUP],
    ) -> Result<Option<usize>, ()> {
        let currency = self
            .circulating_currency_at(live.0, parent, live.1)
            .ok_or(())?;
        let seed = subgroup_seed(p, currency, proposer);
        Ok(self.rank_members(
            |n| a_prime.contains(&self.active_set, n),
            &seed,
            required_support,
            out,
        ))
    }

    /// The ranked subgroup core under a given `seed` over the voting set
    /// `member` (ADR-015), the deviation's ([`Self::rank_subgroup`]). `m =
    /// subgroup_size(required_support, |set|)` and the `m` smallest node
    /// values in rank order into `out`; `None` for an empty set. The
    /// watermark where `node_info` stands (the head, or the evidence's tip)
    /// only bounds the range (DEC-514): `member` is `A'` at `p − 1`, which
    /// holds no node registered at or above `p` (it created no block below
    /// `p`, so it is in no active set there).
    fn rank_members(
        &self,
        member: impl Fn(u32) -> bool,
        seed: &[u8; HASH_SIZE],
        required_support: u8,
        out: &mut [u32; MAX_SUBGROUP],
    ) -> Option<usize> {
        let last_node = self.node_info.max_known_node_id().min(MAX_NODES as u32 - 1);
        let member = |n: &u32| member(*n);
        let eligible = (0..=last_node).filter(member).count() as u32;
        let m = subgroup_size(required_support, eligible)? as usize;
        if m > MAX_SUBGROUP {
            return None;
        }
        let seed = *seed;
        let mut values = [u64::MAX; MAX_SUBGROUP];
        let mut len = 0usize;
        for n in (0..=last_node).filter(member) {
            let value = node_value(&seed, n);
            if len == m && value >= values[m - 1] {
                continue;
            }
            let mut at = len.min(m - 1);
            while at > 0 && values[at - 1] > value {
                values[at] = values[at - 1];
                at -= 1;
            }
            values[at] = value;
            len = (len + 1).min(m);
        }
        for (slot, value) in out.iter_mut().zip(&values[..m]) {
            // The low word of a node value is its id (ADR-015).
            *slot = *value as u32;
        }
        Some(m)
    }

    /// The sequence of the physical window tail, the active-set counter's
    /// tail in Ready (0 before a window exists).
    pub(super) fn physical_counter_tail(&self) -> u32 {
        self.blocks
            .get(self.snake_chain_tail_idx)
            .map_or(0, |entry| entry.sequence())
    }

    /// Whether `parent` is the active block at `p − 1` inside the window: the
    /// flag and the sequence, with the window bound by sequence (the flag also
    /// covers the horizon).
    pub(super) fn approval_parent_holds(&self, p: u32, parent: u32) -> bool {
        self.blocks
            .get(parent)
            .is_some_and(|e| e.is_on_active_chain() && e.sequence().checked_add(1) == Some(p))
            && self
                .active_snake_chain_window()
                .is_ok_and(|(tail, head)| tail < p && p <= head + 1)
    }

    /// Story 6.6 AC7 (FR27, DEC-216, DEC-184, DEC-194, DEC-195) — builds the
    /// signed approval evidence block for the open accumulator on top of
    /// `tip_idx`, the current tip of the deviation-bearing branch (`d` or the
    /// proposer's last replay above it). An error unless the accumulator is live
    /// and holds `r_eff` supports, the tip is `d` or above it on `d`'s branch,
    /// and every block from `d` to the tip is the local node's.
    ///
    /// It emits, admits and releases nothing: the tick emits the block
    /// ([`Self::emit_evidence`]), which then goes through the shared
    /// acceptance path, and that admission releases the accumulator (AC6). Its only lasting effect is the vote projection's
    /// re-entry to collecting when a restore fails (D4).
    ///
    /// **Callable only from a root whose stack allows it**: `on_tick` (Epic 8's
    /// creation pull), never `receive_block`. Its `BlockBuilder`, the
    /// projection's read buffer and the aggregation (about 5 KB Schnorr, 12 KB
    /// `bls-min-sig`, 28 KB `bls-min-pk`) do not fit above `receive_block`
    /// within DEC-137's margin. Consumers: Story 8.4 and Epic 9 (Story 8.3's
    /// ordinary creation builds no evidence block).
    ///
    /// The aggregation's preconditions (crypto crate): every contribution was
    /// verified against its key (FR26 (ii) or the accumulator's deferred check,
    /// D3) and the signers are distinct (one support per rank, D2).
    ///
    /// Signs into `out`, the caller's one block slot (Story 8.4 AC6, the
    /// creation path's single block-sized value); an error leaves `out`
    /// unspecified.
    #[inline(never)]
    pub(super) fn build_evidence_into(
        &mut self,
        tip_idx: u32,
        out: &mut Block,
    ) -> Result<(), CreationError> {
        use CreationError::{Build, Header, Project};
        let not_due = Build(CreationFault::NotDue);
        let missing = || Build(CreationFault::MissingBlock);
        let no_configuration = || Build(CreationFault::NoConfiguration);
        let no_room = || Build(CreationFault::NoRoom);
        let Ok(d_idx) = self.approval_live_ram() else {
            return Err(not_due);
        };
        let (_, u, cv_d) = self
            .header_votes_at(d_idx)
            .ok_or(Build(CreationFault::Unreadable))?;
        if !self.approval.is_complete() || self.approval_live_reads_with(d_idx, Some(u)).is_err() {
            return Err(not_due);
        }
        let (p, direct) = {
            let d = self.blocks.get(d_idx).ok_or_else(missing)?;
            (d.sequence(), d.is_on_active_chain())
        };
        let tip = self.blocks.get(tip_idx).ok_or_else(missing)?;
        let (tip_seq, tip_hash) = (tip.sequence(), *tip.hash());
        if self.ancestor_at(tip_idx, p).ok().flatten() != Some(d_idx) {
            return Err(not_due);
        }
        // The engine stands at the active head: a direct-case tip is the head.
        if direct && tip_idx != self.active_chain_head_idx {
            return Err(not_due);
        }
        // Story 6.7 (AC11, D1): the evidence fits the run bound `p + H`. An
        // evidence already held above `d` released the accumulator above
        // (`holds_own_evidence`, AC10).
        let configuration = self
            .chain_config
            .active_configuration()
            .ok_or_else(no_configuration)?;
        if u64::from(tip_seq) + 1 > u64::from(p) + u64::from(configuration.verification_horizon()) {
            return Err(not_due);
        }
        let vote_scale = u64::from(configuration.vote_scale().get());
        let (m, r_eff, _) = self.approval.counts();
        let (m, r_eff) = (usize::from(m), usize::from(r_eff));

        let room = (self.block_size_limit() as usize)
            .checked_sub(HEADER_SIZE)
            .ok_or_else(no_room)?
            .min(MAX_PAYLOAD_SIZE);
        #[cfg(test)]
        let room = crate::approval::test_seams::payload_room(room);
        let fixed = moonblokz_chain_types::approval_fixed_size(m, r_eff);
        let late_room = late_room(room, m, r_eff).ok_or_else(no_room)?;
        let mut builder = BlockBuilder::new().header(
            self.post_deviation_header(tip_seq, tip_hash)
                .ok_or(Header(CreationFault::SequenceCeiling))?,
        );
        let payload = builder.approval_payload_mut(room).map_err(|_| no_room())?;

        // DEC-195, little-endian: `supporter_vote_sum u64 ‖ deviation_sequence
        // u32 ‖ m u8 ‖ bitmap ‖ aggregate ‖ late_count u16 ‖ late entries`.
        payload[APPROVAL_DEVIATION_SEQUENCE_OFFSET..APPROVAL_M_OFFSET]
            .copy_from_slice(&p.to_le_bytes());
        payload[APPROVAL_M_OFFSET] = m as u8;
        let bitmap_end = APPROVAL_PREFIX_SIZE + m.div_ceil(8);
        payload[APPROVAL_PREFIX_SIZE..bitmap_end].fill(0);
        for (rank, _) in self.approval.held_in_rank_order() {
            // D7: rank `j` is bit `j % 8` of byte `j / 8`, LSB-first.
            payload[APPROVAL_PREFIX_SIZE + usize::from(rank) / 8] |= 1 << (rank % 8);
        }
        let late_count_at = fixed - APPROVAL_LATE_COUNT_SIZE;
        let aggregate_len = self.aggregate_supports(p, &mut payload[bitmap_end..late_count_at]);
        if aggregate_len != Some(late_count_at - bitmap_end) {
            return Err(Build(CreationFault::Aggregate));
        }

        // The projection (D4): the creator order and votes at `p − 1`, then
        // the late values at the tip.
        let late_at = fixed;
        let mut late_count = 0usize;
        let local = self.local_node_id;
        // DEC-514: the range of DEC-216's sum and the late list is `p − 1`'s,
        // as the validator's; the active chain shares `d`'s ancestry below
        // `p` in the sibling case too. Outside the projection (DEC-136).
        let last_node = self
            .watermark_below(p)
            .ok_or(Project(CreationFault::Unreadable))?
            .min(MAX_NODES as u32 - 1);
        let mut fault = CreationFault::Rewind;
        let projected = self.vote_projection(d_idx, tip_idx, local, direct, |bc, at_tip| {
            let engine = &bc.vote_engine;
            let slot = |i: usize| late_at + APPROVAL_LATE_ENTRY_SIZE * i;
            let id_at = |payload: &[u8], i: usize| {
                let at = slot(i);
                u32::from_le_bytes([
                    payload[at],
                    payload[at + 1],
                    payload[at + 2],
                    payload[at + 3],
                ])
            };
            if at_tip {
                // DEC-184: each late vote after the evidence block's interest step.
                for i in 0..late_count {
                    match engine.grown(engine.accumulated_vote_of(id_at(payload, i))) {
                        Ok(vote) => {
                            payload[slot(i) + 4..slot(i) + 8].copy_from_slice(&vote.to_le_bytes());
                        }
                        Err(err) => {
                            fault = CreationFault::Vote(err);
                            return false;
                        }
                    }
                }
                return true;
            }
            // At `p − 1`: `u` heads the order; DEC-216's value (shared with
            // the evidence check, Story 6.7 AC8); the late nodes, every rank
            // above the proposer with `u` first (DEC-344), kept in creator
            // order by bounded insertion.
            if engine.top_creator() != Some(u) {
                fault = CreationFault::CreatorNotTop;
                return false;
            }
            let Ok(Some((supporter_vote_sum, _))) =
                deviation_sum(engine, last_node, local, vote_scale, r_eff as u64, cv_d)
            else {
                fault = CreationFault::VoteSum;
                return false;
            };
            for n in 0..=last_node {
                if !is_late(engine, n, local) {
                    continue;
                }
                if late_count == late_room
                    && (late_room == 0 || !engine.ranks_above(n, id_at(payload, late_room - 1)))
                {
                    continue;
                }
                let mut at = late_count.min(late_room - 1);
                while at > 0 && engine.ranks_above(n, id_at(payload, at - 1)) {
                    payload.copy_within(slot(at - 1)..slot(at - 1) + 4, slot(at));
                    at -= 1;
                }
                payload[slot(at)..slot(at) + 4].copy_from_slice(&n.to_le_bytes());
                late_count = (late_count + 1).min(late_room);
            }
            payload[APPROVAL_SUPPORTER_VOTE_SUM_OFFSET..APPROVAL_DEVIATION_SEQUENCE_OFFSET]
                .copy_from_slice(&supporter_vote_sum.to_le_bytes());
            true
        });
        match projected {
            Projected::Done => {}
            Projected::Refused => return Err(Project(fault)),
            Projected::RestoreFailed => {
                self.reenter_after_failed_restore();
                return Err(CreationError::Restore);
            }
        }
        payload[late_count_at..fixed].copy_from_slice(&(late_count as u16).to_le_bytes());
        builder
            .approval_payload_mut(fixed + APPROVAL_LATE_ENTRY_SIZE * late_count)
            .map_err(|_| no_room())?;
        builder
            .build_signed_into(&self.crypto, out)
            .map_err(|_| CreationError::Sign)
    }

    /// [`Self::build_evidence_into`] into an owned block: the 6.6 / 6.7
    /// fixtures' form.
    #[cfg(test)]
    pub(crate) fn build_evidence_block(&mut self, tip_idx: u32) -> Option<Block> {
        let mut block = super::creation::unbuilt_block();
        self.build_evidence_into(tip_idx, &mut block).ok()?;
        Some(block)
    }

    /// Story 8.4 AC6, Story 9.2 AC3 (FR27, FR29; D6, DEC-459) — the local
    /// run's next step, one evaluation for the registry's run term and the
    /// tick: in Ready, with the local node's accumulator live, signing with
    /// its registered key (DEC-446), no own evidence held above `d` yet, and
    /// the tip's next sequence below the FR53 ceiling (DEC-435), what
    /// [`Self::approval_step`] answers at the run's tip, paced from
    /// `last_emit_ms`: `Evidence` (never paced), or for an owed drop — a
    /// chain-config replay, a balance replay, a carry-forward (Story 9.5,
    /// DEC-548) — `Replay` / `WaitUntil` (FR29's ID 27 term). `None` for
    /// `Hold`.
    ///
    /// In the direct case (`d` on the active chain) an incomplete package
    /// with no replay recorded as due answers `None` from RAM, before the
    /// scans (`holds_own_evidence`, `holds_own_child`): with no obligation
    /// `approval_step` holds until the package completes (Story 9.2 code
    /// review P18, decided by the Project Lead). The sibling case has no
    /// such exit: its obligation is known only once its tip is found.
    pub(super) fn run_step(&self, now: u64) -> Option<(u32, ApprovalStep)> {
        if !self.is_ready() {
            return None;
        }
        let d_idx = self.approval_live_ram().ok()?;
        let d = self.blocks.get(d_idx)?;
        if d.is_on_active_chain()
            && !self.approval.is_complete()
            && !(self.replay_due() || self.carry_due())
        {
            return None;
        }
        let p = d.sequence();
        if !self.signs_with_registered_key() || self.holds_own_evidence(d_idx, p) {
            return None;
        }
        let (tip, obligation) = self.evidence_run_tip(d_idx, p)?;
        let tip_seq = self.blocks.get(tip)?.sequence();
        crate::snake_chain::next_sequence(tip_seq)?;
        // `Replay` / `WaitUntil` only for an owed drop (`approval_step`).
        match self.approval_step(tip_seq, obligation, self.last_emit_ms, now) {
            ApprovalStep::Hold => None,
            step => Some((tip, step)),
        }
    }

    /// The tip of the run on `d` at `d_idx` (sequence `p`) and the obligation
    /// of its next extension: the active head and the recorded obligation in
    /// the direct case; off the active chain (DEC-200's sibling, an own
    /// deviation beside a heavier block) the highest of the local node's own
    /// blocks on `d`'s branch (a RAM walk, one header read per block above
    /// `d`) and the obligation recorded at its emission (DEC-538, RAM).
    /// Only own blocks count (code review, 2026-12-12): the run rules admit
    /// above `d` only its creator's blocks, and a side block's Tier 2 judges
    /// them (Story 6.7 D4), but a walk fault at intake keeps another node's
    /// block Stored there unjudged (as in `holds_own_evidence`). Taken as the
    /// tip, the builder refuses it (its projection of `d ..= tip` admits only
    /// the local node's blocks), so the evidence term stays armed, every
    /// build is refused and the ordinary block is starved while that block
    /// stays Stored. The own blocks form one chain (DEC-275: no own twins), so
    /// the highest is unique. An unreadable header of any block above `d`
    /// gives `None` — building on a lower own block could twin the unread one.
    /// A Stored own tip above `d` gives `None` (RD-B, Story 9.2): it waits
    /// for that block's judgement, since building on a lower own block would
    /// twin it. The direct case likewise gives `None` while the head holds a
    /// stored child of the local node's (DEC-451; Story 9.2 code review
    /// RD2): an own replay a local fault left Stored under the head is
    /// retried by the next admission's `drive_forward_extension`, and its
    /// byte-equal rebuild would enter the table twice (`admit_created` does
    /// no FR11 lookup).
    pub(super) fn evidence_run_tip(
        &self,
        d_idx: u32,
        p: u32,
    ) -> Option<(u32, Result<TailObligation, TailUnreadable>)> {
        if self.blocks.get(d_idx)?.is_on_active_chain() {
            let head = self.active_chain_head_idx;
            if self.holds_own_child(head) {
                return None;
            }
            let obligation = self.next_obligation.ok_or(TailUnreadable);
            return Some((head, obligation));
        }
        let mut tip = (p, d_idx);
        for idx in 0..MAX_BLOCKS as u32 {
            if idx == d_idx || self.ancestor_at(idx, p).ok().flatten() != Some(d_idx) {
                continue;
            }
            let sequence = self.blocks.get(idx)?.sequence();
            if self.header_at(idx)?.0 == self.local_node_id && sequence > tip.0 {
                tip = (sequence, idx);
            }
        }
        let tip = tip.1;
        if tip != d_idx && self.blocks.get(tip)?.status() == BlockStatus::Stored {
            return None;
        }
        // DEC-538 (D2): the classification recorded at the emission of `tip`,
        // on its branch's own state (DEC-537), only while `tip` is the block
        // it classifies — a runtime guard (DEC-511): a top own block removed
        // under a surviving lower one, or a tip the node never emitted (no
        // run survives a restart), waits as RD-B does.
        if tip != self.run_obligation_tip {
            return None;
        }
        Some((tip, self.run_obligation.ok_or(TailUnreadable)))
    }

    /// The tick's created-block arm (precedence (2), DEC-458): the approval
    /// evidence or a run replay when [`Self::run_step`] says so; else DEC-200's sibling
    /// when due; else a due FR49 replay (Story 9.2), then a due twin fact
    /// block (DEC-477), each the next block instead of ordinary content;
    /// else the FR45 ordinary block
    /// ([`Self::create_block`]). The evidence and the sibling lie only inside
    /// a run, the fact block and the ordinary block only outside any run (the
    /// creation gate), so they never compete. A fact build that fails locally
    /// does not fall through to an ordinary block (DEC-452).
    /// `run_step` reads the accumulator's liveness in full
    /// (`approval_step` → `approval_live`, both halves), so an accumulator a
    /// peer's evidence or a `u` block at `p` killed arms no evidence call and
    /// never starves the ordinary block. `Ok` only for a block that became
    /// the active head.
    pub(super) fn create_own_block(
        &mut self,
        now: u64,
        scan: &mut Option<TwinScan>,
    ) -> Result<StoredBlock, Creation> {
        match self.run_step(now) {
            Some((tip, ApprovalStep::Evidence)) => {
                let made = self.emit_evidence(tip);
                return self.conclude_creation(logging::word("approval"), tip, false, made);
            }
            Some((tip, ApprovalStep::Replay)) => {
                let kind = replay_kind(if tip == self.active_chain_head_idx {
                    self.next_obligation
                } else {
                    self.run_obligation
                });
                let made = self.emit_run_replay(tip, now);
                return self.conclude_creation(kind, tip, true, made);
            }
            _ => {}
        }
        // A failed restore inside the due check ends the creation arm
        // (DEC-452); the tick re-enters after it (code review RP4).
        if let Some(created) = self.create_sibling(now) {
            return created;
        }
        if self.reentry_due {
            return Err(Creation::Refused);
        }
        // FR45: a due FR49 replay first, then a due fact block (DEC-501 (a):
        // an admitted lower rank makes either in deviation form).
        if let Some((head, s, rank)) = self.creation_gate(now) {
            if self.replay_due() {
                let kind = replay_kind(self.next_obligation);
                let made = self.emit_replay(head, s, rank, now);
                return self.conclude_creation(kind, head, true, made);
            }
            // A due carry-forward goes first; a due fact block follows at
            // `s + 1` (FR51, Story 9.5 C6): no scan here.
            if !self.carry_due() {
                if let Some(due) = self.due_twin_fact(head, s) {
                    let made = self.emit_twin_fact(head, s, due, rank, now);
                    return self.conclude_creation(logging::word("twin-fact"), head, true, made);
                }
                // DEC-532: no fact due on this head; the root's settle reuses it.
                *scan = Some(TwinScan::none_due(self.head_mark()));
            }
        }
        let head = self.active_chain_head_idx;
        let made = self.create_block(now);
        self.conclude_creation(logging::word("ordinary"), head, true, made)
    }

    /// Builds the approval evidence on `tip` into the one block slot and
    /// admits it through the own core (DEC-446) under `tip`, whose evidence
    /// check skips the aggregate (D7). In DEC-200's sibling case `tip` is
    /// off the active chain: the evidence is a side block (bit 6, so a switch
    /// replay skips its check) and the FR22 comparison runs here, so it is
    /// emitted only if it ends as the active head (DEC-447, code review RD2);
    /// a side block that stays lighter is kept, releases the accumulator
    /// (`holds_own_evidence`), and nothing is emitted.
    #[inline(never)]
    fn emit_evidence(&mut self, tip: u32) -> Result<StoredBlock, NotCreated> {
        let mut block = super::creation::unbuilt_block();
        self.build_evidence_into(tip, &mut block)?;
        let view = block.view();
        let hash = view.hash();
        let (idx, fault) = self
            .admit_created(&view, &hash, tip)
            .map_err(CreationError::Admit)?;
        if let Some((p, _)) = self.approval.deviation() {
            // Stored, it ends the approval: that end is no news, also when a
            // fault leaves it to a later call to become the head.
            self.approval_told.changes_to(p);
        }
        let side = self
            .blocks
            .get(idx)
            .is_some_and(|entry| entry.status() == BlockStatus::Connected);
        if !side && idx != self.active_chain_head_idx {
            return Err(CreationError::NotHead(fault).into());
        }
        self.record_created(logging::kind(view.payload_type()), &view, &hash, None);
        if side && !self.reentry_due {
            self.compare_and_switch([Some(idx), None]);
        }
        if !self.reentry_due && idx == self.active_chain_head_idx {
            Ok(StoredBlock { idx, hash })
        } else if side {
            Err(NotCreated::Left(Creation::Open))
        } else {
            Err(NotCreated::Left(Creation::Refused))
        }
    }

    /// AC7 (D1, D2, DEC-194) — aggregates the held supports, in ascending
    /// rank order with their registered keys, over the support content, and
    /// serializes the aggregate into `out`; its length. Its own frame: the
    /// parsed signatures and the crypto call never overlap a read buffer.
    #[inline(never)]
    fn aggregate_supports(&self, p: u32, out: &mut [u8]) -> Option<usize> {
        let (hash, members) = (self.approval.deviation()?.1, self.approval.members());
        let mut parsed: [Option<MultiSignature>; MAX_AGGREGATED_SIGNATURES] =
            core::array::from_fn(|_| None);
        let mut keys = [&self.node_zero_public_key; MAX_AGGREGATED_SIGNATURES];
        let mut n = 0;
        for (rank, signature) in self.approval.held_in_rank_order() {
            parsed[n] = Some(MultiSignature::new(signature).ok()?);
            keys[n] = self.registered_key(*members.get(usize::from(rank))?)?;
            n += 1;
        }
        let first = parsed[0].as_ref()?;
        let signatures: [&MultiSignature; MAX_AGGREGATED_SIGNATURES] =
            core::array::from_fn(|i| parsed[i].as_ref().unwrap_or(first));
        let message = support_message_bytes(self.local_node_id, p, hash);
        self.crypto
            .aggregate_signatures(&signatures[..n], &keys[..n], &message)
            .ok()?
            .serialize(out)
            .ok()
    }

    /// FR27 / I-11 — the header of the block the local node puts on top of its
    /// own deviation branch at `tip_seq` (`tip_hash`): the evidence block and
    /// the run's FR49 replays (Story 9.2). The FR27 overrides (`consumed_votes = 0`,
    /// `first_voted_node = creator = local`, `consumed_votes_from_first_voted_node
    /// = 0`); the rest per FR45. `mined_amount` is FR45's `mining_reward` (ID 5)
    /// at the block's pre-state — the active head's post-state, bound through
    /// [`Self::chain_info_at_head`] (DEC-197), so it is the value the validator
    /// resolves (Story 7.2). `payload_type` is the payload setter's. The
    /// sequence is FR53's next after `tip_seq` (DEC-433): `None` at a tip of
    /// `u32::MAX − 1`, where no block may be created.
    pub(super) fn post_deviation_header(
        &self,
        tip_seq: u32,
        tip_hash: [u8; HASH_SIZE],
    ) -> Option<BlockHeader> {
        let chain_info = self.chain_info_at_head();
        let mined_amount = self
            .chain_config
            .active_configuration()
            .map_or(0, |configuration| {
                configuration.with_chain_info(&chain_info).mining_reward()
            });
        Some(BlockHeader {
            version: SUPPORTED_VERSION,
            sequence: crate::snake_chain::next_sequence(tip_seq)?,
            creator: self.local_node_id,
            mined_amount,
            payload_type: 0,
            consumed_votes: 0,
            first_voted_node: self.local_node_id,
            consumed_votes_from_first_voted_node: 0,
            previous_hash: tip_hash,
            signature: [0u8; SIGNATURE_SIZE],
        })
    }

    /// Story 6.6 AC7 (D4, DEC-238), generalized by Story 6.7 (AC8, DEC-258) —
    /// the scoped in-place rewind of the live vote engine for the deviation `d`
    /// at `d_idx`, whose run is by `creator`, and its branch tip `tip_idx`:
    /// `step(self, false)` reads the engine at `p − 1`, then `step(self, true)`
    /// at the tip, and the engine is restored before this returns. No copy of
    /// the engine is made, and no caller can leave it rewound. The builder
    /// (6.6), the evidence check (6.7) and Story 8.5 share it.
    ///
    /// `direct`, stated by the caller: the engine stands at the tip and `d ..=
    /// tip` is applied (a Ready head, a chain switch's replayed head, the FR3
    /// pass's current block); otherwise the DEC-200 sibling case — the engine
    /// stands at the active head, and `d ..= tip` is off the active chain.
    ///
    /// 1. A RAM pre-check: every block from the rewind's top (the tip, or the
    ///    active head) down to `p − 1` is held and on the path, and, in the
    ///    sibling case, every block of `d ..= tip` is held and off the chain.
    /// 2. The rewind: `undo_block` from the top down to `p`, one read each; in
    ///    the direct case each must be by `creator`.
    /// 3. `step` at `p − 1`.
    /// 4. To the tip: the direct case re-applies the undone blocks and reads
    ///    the tip; the sibling case applies `d ..= tip` (`creator`'s), runs
    ///    `step`, undoes them again and re-applies the active blocks.
    ///
    /// Any failure before the restore (a read, a refused vote step, `step`
    /// answering `false`) restores what this call did: `Refused`, and the
    /// engine is byte-identical to its state before. A failure while
    /// restoring is 6.3's `RestoreFailed`, returned to the caller, which
    /// escalates it at its root (DEC-205; never from inside the per-block step
    /// or a switch). Expected only on a transient read fault, since the call
    /// writes no storage. Power loss is harmless: the engine is RAM-only.
    pub(super) fn vote_projection(
        &mut self,
        d_idx: u32,
        tip_idx: u32,
        creator: u32,
        direct: bool,
        step: impl FnMut(&Self, bool) -> bool,
    ) -> Projected {
        let of = logging::name(self.blocks.get(d_idx));
        logging::trial("votes-at-parent", of);
        let projected = self.project_votes(d_idx, tip_idx, creator, direct, step);
        logging::trial_end("votes-at-parent", of, projected.word(), "none");
        projected
    }

    /// The trial of [`Self::vote_projection`].
    fn project_votes(
        &mut self,
        d_idx: u32,
        tip_idx: u32,
        creator: u32,
        direct: bool,
        mut step: impl FnMut(&Self, bool) -> bool,
    ) -> Projected {
        let top = if direct {
            tip_idx
        } else {
            self.active_chain_head_idx
        };
        let (Some(d), Some(top_entry), Some(tip)) = (
            self.blocks.get(d_idx),
            self.blocks.get(top),
            self.blocks.get(tip_idx),
        ) else {
            return Projected::Refused;
        };
        let (p, parent) = (d.sequence(), d.parent_ref());
        let (s_top, tip_seq) = (top_entry.sequence(), tip.sequence());
        // 1. Pre-check, RAM only (`ancestor_at` walks held entries).
        let Some(parent_seq) = p.checked_sub(1) else {
            return Projected::Refused;
        };
        if self.ancestor_at(top, parent_seq).ok() != Some(Some(parent))
            || self.ancestor_at(tip_idx, p).ok() != Some(Some(d_idx))
            || (!direct
                && (p..=tip_seq).any(|s| {
                    self.ancestor_at(tip_idx, s)
                        .ok()
                        .flatten()
                        .is_none_or(|idx| {
                            self.blocks
                                .get(idx)
                                .is_none_or(BlockEntry::is_on_active_chain)
                        })
                }))
        {
            return Projected::Refused;
        }
        let above = s_top - parent_seq;
        let at = |bc: &Self, from: u32, s: u32| bc.ancestor_at(from, s).ok().flatten();
        // 2. Rewind.
        let mut undone = 0u32;
        while undone < above {
            let Some(idx) = at(self, top, s_top - undone) else {
                break;
            };
            if !self.vote_step(idx, true, direct.then_some(creator), false) {
                break;
            }
            undone += 1;
        }
        // 3. At `p − 1`.
        let mut ok = undone == above && step(self, false);
        // 4. To the tip, and the restore.
        if ok && !direct {
            let mut applied = 0u32;
            while p + applied <= tip_seq {
                let Some(idx) = at(self, tip_idx, p + applied) else {
                    break;
                };
                if !self.vote_step(idx, false, Some(creator), true) {
                    break;
                }
                applied += 1;
            }
            ok = p + applied > tip_seq && step(self, true);
            while applied > 0 {
                let restored = at(self, tip_idx, p + applied - 1)
                    .is_some_and(|idx| self.vote_step(idx, true, None, false));
                if !restored {
                    return Projected::RestoreFailed;
                }
                applied -= 1;
            }
        }
        while undone > 0 {
            let restored = at(self, top, s_top - undone + 1)
                .is_some_and(|idx| self.vote_step(idx, false, None, false));
            if !restored {
                return Projected::RestoreFailed;
            }
            undone -= 1;
        }
        if ok && (!direct || step(self, true)) {
            Projected::Done
        } else {
            Projected::Refused
        }
    }

    /// D4's failed restore, 6.3's `RestoreFailed`: re-enter collecting
    /// (DEC-205) and, when the re-entry reaches Ready again, run the restart's
    /// FR22 comparison, as [`Self::compare_and_switch`] does. If this
    /// re-entry asks for another one (its currency recount met a read fault
    /// too, DEC-390), the node goes back to Collecting and tries again at the
    /// next admission (DEC-579): no call ends Ready on a stale total.
    pub(super) fn reenter_after_failed_restore(&mut self) {
        if let Some(driver_best) = self.reenter_collecting() {
            self.compare_and_switch([None, driver_best]);
        }
        if self.reentry_due {
            self.leave_ready(self.head_name());
        }
    }

    /// The end of every root that can enter `Ready` (DEC-390): runs the
    /// re-entry the call asked for, if any.
    pub(super) fn reenter_if_due(&mut self) {
        if self.reentry_due {
            self.reenter_after_failed_restore();
        }
    }

    /// One vote step of the projection (D4) on the block at `idx`: `undo_block`
    /// or `apply_block`, after an optional creator check. `false` on a failed
    /// read, a foreign creator or a refused step (atomic: nothing changed).
    /// The step-4 liveness candidate is read first (DEC-339), so its read
    /// buffer and the step's are siblings, never nested (DEC-136).
    fn vote_step(&mut self, idx: u32, undo: bool, creator: Option<u32>, check: bool) -> bool {
        let Some(seq) = self.blocks.get(idx).map(BlockEntry::sequence) else {
            return false;
        };
        let Ok(liveness) = self.liveness_candidate(idx, seq, 0) else {
            return false;
        };
        let Ok(hold_exit) = self.hold_exit_slot(idx, seq, 0) else {
            return false;
        };
        self.vote_step_with(idx, undo, creator, check, liveness, hold_exit)
    }

    /// [`Self::vote_step`] with its liveness candidate and the late-node
    /// hold's exit slot (DEC-346). Its own read buffer; the engine frame
    /// reads the exit block into a second one.
    #[inline(never)]
    fn vote_step_with(
        &mut self,
        idx: u32,
        undo: bool,
        creator: Option<u32>,
        check: bool,
        liveness: Option<u32>,
        hold_exit: Option<u32>,
    ) -> bool {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let Some(view) = self.view_retained(idx, &mut buf) else {
            return false;
        };
        if creator.is_some_and(|c| c != view.creator()) {
            return false;
        }
        // A block the engine has never applied (the DEC-200 sibling branch):
        // its vote header must match the engine's state (I-09; a Ready
        // projection is complete), or `undo_block`, which restores the creator
        // from that header, would not be its exact inverse.
        if check
            && self
                .vote_engine
                .check_header(&view, true, |_| true, || true)
                != Ok(true)
        {
            return false;
        }
        // The FR72 credit drop (Story 6.13 AC6) and the late-node hold's exit
        // (DEC-346), as the live step runs them.
        match self.run_vote_step(&view, idx, undo, liveness, hold_exit) {
            VoteRun::Ran(stepped) => stepped.is_ok(),
            VoteRun::Unread => false,
            VoteRun::Faulted => {
                // The engine's result is not trusted: escalate (DEC-205).
                self.ask_reentry(self.is_ready(), logging::cause("vote-fault"));
                false
            }
        }
    }

    /// Story 6.6 AC8 (FR29, FR27, FR58; D6, D9) — what the proposer's
    /// deviation-bearing branch, whose tip is at `tip_seq`, does next.
    /// `obligation` is `tail_obligation` (DEC-330) of the block the branch's next
    /// extension would drop, computed by the caller; `last_emit_ms` is when the
    /// deviation block or the branch's last replay was emitted (the caller's
    /// state: the FR29 replay term's, Story 9.2, DEC-459). In order:
    ///
    /// 1. no live accumulator: `Hold`;
    /// 2. an unreadable tail: `Hold` (never taken as no obligation);
    /// 3. no obligation due: `Evidence` once `r_eff` supports are held, else
    ///    `Hold` — the evidence is never paced;
    /// 4. a replay due that would leave the evidence no position by `p + H`
    ///    (`p ≤ tip_seq + 1 − H`; the run bound, complete or not, Story 6.7 D1):
    ///    `Hold` (D6), so supports keep arriving and nothing drops;
    /// 5. otherwise the replay, once FR29's `deviation_replay_insertion_delay_ms`
    ///    (read at the active head's post-state, DEC-197) has passed since
    ///    `last_emit_ms`: `Replay`, or `WaitUntil` that instant.
    ///
    /// Precedence is not re-implemented here: an evidence block can only extend
    /// where the drop is clean (Story 9.1's binding), so rules 2 / 3 only read it.
    /// Consumers: Story 8.4 (the deadline and the emission), Stories 9.2–9.5
    /// (the replay content); the FR29 replay term (DEC-459) acts on `Replay` /
    /// `WaitUntil` in the registry's run term and the tick.
    pub(crate) fn approval_step(
        &self,
        tip_seq: u32,
        obligation: Result<TailObligation, TailUnreadable>,
        last_emit_ms: u64,
        now: u64,
    ) -> ApprovalStep {
        let Some((p, _)) = self.approval.deviation() else {
            return ApprovalStep::Hold;
        };
        if let Err(end) = self.approval_live() {
            self.record_approval_end(&end);
            return ApprovalStep::Hold;
        }
        let complete = self.approval.is_complete();
        match obligation {
            Err(TailUnreadable) => return ApprovalStep::Hold,
            Ok(TailObligation::None) if complete => return ApprovalStep::Evidence,
            Ok(TailObligation::None) => return ApprovalStep::Hold,
            Ok(_) => {}
        }
        let (Some(h), Some(configuration)) = (
            self.verification_horizon(),
            self.chain_config.active_configuration(),
        ) else {
            return ApprovalStep::Hold;
        };
        // Story 6.7 D1 (DEC-258): complete or not, a replay may not leave the
        // evidence no position by `p + H` (the run bound).
        if u64::from(p) + u64::from(h) <= u64::from(tip_seq) + 1 {
            return ApprovalStep::Hold;
        }
        // DEC-197: local pacing, read at the active head's post-state.
        let chain_info = self.chain_info_at_head();
        let due = last_emit_ms.saturating_add(u64::from(
            configuration
                .with_chain_info(&chain_info)
                .deviation_replay_insertion_delay_ms(),
        ));
        if now >= due {
            ApprovalStep::Replay
        } else {
            ApprovalStep::WaitUntil(due)
        }
    }

    /// Story 7.6 (DEC-192, DEC-386) — the circulating currency after the
    /// block at `idx`, the subgroup seeds' input, as `min(total, u64::MAX)`
    /// (DEC-387). `top` is where the live projections stand — the active head
    /// in Ready, the step's tip on the switch walk and in the FR3 pass — and
    /// `idx` lies on its ancestry, at most `H` below in every caller (FR58).
    /// The value is the total at `top` minus the DEC-384 delta of every block
    /// above `idx`, walked now: nothing is carried (DEC-386). The total at
    /// `top` is the maintained one where `maintained` (a complete projection),
    /// else a recount — an exact seed check of a window-anchored pass, the
    /// only incomplete caller (DEC-385); a window-trusted check returns before
    /// it asks (DEC-262), and a vote-trusted one asks at its own tip `≥ a + W`
    /// (DEC-396), so no position is ever signalled unservable. `None`
    /// on a failed read or a broken ancestry: local, never evidence.
    pub(super) fn circulating_currency_at(
        &self,
        top: u32,
        idx: u32,
        maintained: bool,
    ) -> Option<u64> {
        let mut total = if maintained {
            self.circulating_currency
        } else {
            self.recount_currency(top)?
        };
        let floor = self.blocks.get(idx)?.sequence();
        let mut cur = top;
        for _ in 0..MAX_BLOCKS {
            if cur == idx {
                return Some(exposed_currency(total));
            }
            let entry = self.blocks.get(cur)?;
            if entry.sequence() <= floor {
                return None;
            }
            // The drop's sum first, in its own frame, then the block in
            // another: never two block buffers at once (DEC-136).
            let dropped_unspent = self.dropped_unspent_of(cur, entry.sequence()).ok()?;
            let (added, removed) = self.block_currency_delta(cur, dropped_unspent)?;
            total = total.checked_sub(added)?.checked_add(removed)?;
            cur = entry.parent_ref();
        }
        None
    }

    /// One step of [`Self::circulating_currency_at`]: the DEC-384 delta of the
    /// block at `idx`, given the unspent amounts its drop removed (read by the
    /// caller first), from one read in this frame.
    #[inline(never)]
    fn block_currency_delta(&self, idx: u32, dropped_unspent: u128) -> Option<(u128, u128)> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self.view_retained(idx, &mut buf)?;
        let reward = replay_reward(&self.chain_config, &view);
        currency_delta(&view, reward, dropped_unspent)
    }
}
