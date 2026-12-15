//! FR70 / FR71 — the producer side of twin resolution (Story 8.6; DEC-276,
//! DEC-277, DEC-445, DEC-477..483).
//!
//! No conflict state (DEC-273, DEC-478): the creation term of the deadline
//! registry runs a build-time scan of the active window whenever the
//! creation gate holds ([`Blockchain::due_twin_fact`]); the tick runs it
//! again, verifies an unverified twin and builds the fact block — the next
//! block instead of ordinary content, made at once (DEC-477). A
//! round-opening own fact block opens the accumulator with its carried
//! members, and the opener, when it is a member, supports its own round
//! after the send (DEC-479).

use super::creation::{Creation, unbuilt_block};
use super::grace::{GraceCheck, GraceState};
use super::switch::Twin;
use super::*;
use crate::approval::RING_KIND_TWIN;
use crate::creator::rank_of;
use moonblokz_chain_types::{calculate_hash, twin_fact_size, write_twin_fact};

/// A twin conflict `(c, s, P)` the next block can record: the held sibling
/// `y` the proof names and the active block `x` at `s`.
#[derive(Clone, Copy)]
pub(super) struct DueFact {
    pub(super) y: u32,
    pub(super) x: u32,
    pub(super) c: u32,
    pub(super) s: u32,
}

/// DEC-490 — a due twin retry `f_k`: the round opener at `f` on the active
/// chain, its parent `f − 1`, and the values at `f − 1` (DEC-238's scoped
/// rewind): the local rank `k`, the local and the top's grown votes, the
/// equivocator's snapshot (I-43 rule 7).
#[derive(Clone, Copy)]
pub(super) struct DueRetry {
    opener: u32,
    anchor: u32,
    top: u32,
    c: u32,
    s: u32,
    round: u32,
    consumed_votes: u32,
    top_votes: u32,
    snapshot: u32,
}

/// The header fields a twin fact block's builder takes beyond the normal
/// form's: a retry's deviation form (I-09, the top and its snapshot at
/// `f − 1`), its round, the equivocator's snapshot and the opener's
/// `mined_amount` (fixed at the same parent).
#[derive(Clone, Copy)]
struct RetryForm {
    consumed_votes: u32,
    top: u32,
    top_votes: u32,
    snapshot: u32,
    round: u32,
    mined_amount: u32,
}

/// D5's order key (DEC-481): a round-capable conflict (`f ≤ s + H − 1`) by
/// its `s`, lowest first; the penalty-only one (`s = f − H`) after every
/// round.
fn fact_rank(s: u32, f: u32, h: u32) -> u32 {
    if u64::from(f) < u64::from(s) + u64::from(h) {
        s
    } else {
        u32::MAX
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
    /// DEC-478 — the twin conflict the next block `f` on `head` records, if
    /// any: an active block `x` at `s ∈ [max(1, f − H), f − 1]` with a held
    /// sibling `y` (same parent, same creator `c`, payload type 1..=5,
    /// DEC-483) and no fact block for `(c, s)` in the window (I-43 rule 4b).
    /// Below `f − H` the FR58 reclamation leaves no held sibling (a twin is a
    /// branch's first block). One pass over the block table keeping the best
    /// conflict by D5's order (DEC-481): the round-capable one with the
    /// lowest `s`, the penalty-only one only when none is; among the twins of
    /// one conflict (DEC-474), the first verified one in table order. RAM
    /// first; two header reads per candidate that can still win, and one
    /// read per fact block naming `c` in the window. No signature is verified
    /// and nothing is kept: the tick settles an unverified `y`.
    pub(super) fn due_twin_fact(&self, head: u32, f: u32) -> Option<DueFact> {
        let (h, w) = (self.verification_horizon()?, self.active_chain_length()?);
        let low = f.saturating_sub(h).max(1);
        let mut best: Option<(DueFact, bool)> = None;
        for y in 0..MAX_BLOCKS as u32 {
            let Some(entry) = self.blocks.get(y) else {
                continue;
            };
            let s = entry.sequence();
            if entry.is_on_active_chain()
                || s < low
                || s >= f
                || !(PAYLOAD_TYPE_TRANSACTION..=PAYLOAD_TYPE_TWIN_FACT)
                    .contains(&entry.payload_type())
                || !self.blocks.get(entry.parent_ref()).is_some_and(|parent| {
                    parent.is_on_active_chain() && parent.sequence().checked_add(1) == Some(s)
                })
            {
                continue;
            }
            let verified = entry.is_signature_verified();
            if let Some((held, held_verified)) = best {
                let (rank, held_rank) = (fact_rank(s, f, h), fact_rank(held.s, f, h));
                if rank > held_rank || (rank == held_rank && (held_verified || !verified)) {
                    continue;
                }
            }
            let Ok(Some(x)) = self.ancestor_at(head, s) else {
                continue;
            };
            let (Some((c, _)), Some((creator_x, _))) = (self.header_at(y), self.header_at(x))
            else {
                continue;
            };
            if c != creator_x || self.fact_unique(head, w, c, s) != Ok(true) {
                continue;
            }
            best = Some((DueFact { y, x, c, s }, verified));
        }
        best.map(|(due, _)| due)
    }

    /// DEC-500 — the fact block the local node of FR38 rank `rank` makes at
    /// `f` on `head`: the conflict [`Self::due_twin_fact`] names, for the top
    /// (rank 0) of either kind, for an admitted lower rank only a round (it
    /// opens it in deviation form, round = its rank, DEC-283); a
    /// penalty-only conflict stays the top's (its deviation form, an
    /// ordinary deviation by Story 6.13 P1, is not built: DEC-500's open
    /// item).
    pub(super) fn due_twin_fact_for(&self, head: u32, f: u32, rank: u32) -> Option<DueFact> {
        match rank {
            0 => self.due_twin_fact(head, f),
            _ => self.due_twin_round(head, f),
        }
    }

    /// DEC-500 — the conflict [`Self::due_twin_fact`] names when it is a
    /// round (`f ≤ s + H − 1`): DEC-481 puts every round before the
    /// penalty-only conflict, so a penalty-only answer means no round is due.
    pub(super) fn due_twin_round(&self, head: u32, f: u32) -> Option<DueFact> {
        let due = self.due_twin_fact(head, f)?;
        (fact_rank(due.s, f, self.verification_horizon()?) != u32::MAX).then_some(due)
    }

    /// FR71 in the tick's created-block arm (DEC-477): at a round-capable
    /// `f`, first the round's members — none at `P` means no fact block is
    /// valid here, [`Creation::FactSkipped`] (DEC-487), before any read of the
    /// twin; then settles the conflict's twin — `Yes` marks bit 5 when verified now; `Forged` deletes it with
    /// its descendants as exact evidence (as the hold does) and builds nothing,
    /// so the next root's scan no longer sees it; `Unknown` (a read, an
    /// underivable key) is a local refusal (DEC-452) — then builds the fact
    /// block on `head` at `f` and admits it through the own core (DEC-446).
    /// A round-opening one that became the active head opens the accumulator
    /// with its carried members (DEC-479). `Ok` only for a block that became
    /// the active head (DEC-447).
    #[inline(never)]
    pub(super) fn emit_twin_fact(
        &mut self,
        head: u32,
        f: u32,
        due: DueFact,
        rank: u32,
    ) -> Result<StoredBlock, Creation> {
        let h = self.verification_horizon().ok_or(Creation::Refused)?;
        let mut members = [0u32; MAX_SUBGROUP];
        let m = if fact_rank(due.s, f, h) == u32::MAX {
            0
        } else {
            let m = self
                .round_members(head, due, rank, &mut members)
                .ok_or(Creation::Refused)?;
            // I-43 rule 5: a round needs a member; with none at `P` no fact
            // block is valid at `f` (DEC-487: the ordinary block instead).
            if m == 0 {
                return Err(Creation::FactSkipped { fill_short: false });
            }
            m
        };
        match self.twin_of(due.y, due.x) {
            Twin::Yes { verified_now } => {
                if verified_now {
                    self.blocks.mark_signature_verified(due.y);
                }
            }
            Twin::Forged => {
                // FR64 (Epic 11 `LogSink`): the deletion event. Deferred.
                self.delete_offender(due.y, None);
                return Err(Creation::Open);
            }
            Twin::No | Twin::Unknown => return Err(Creation::Refused),
        }
        let (header, payload_hash) = self.twin_proof(due.y).ok_or(Creation::Refused)?;
        // DEC-500: a lower rank opens the round in deviation form (I-09: the
        // top at `f − 1`, the head, and its snapshot), as a retry (DEC-282).
        let form = match rank {
            0 => None,
            _ => Some(self.opener_form(due.c, rank).ok_or(Creation::Refused)?),
        };
        let mut block = unbuilt_block();
        self.build_twin_fact_into(
            head,
            f,
            due.c,
            (&header, &payload_hash),
            &members[..m],
            form,
            &mut block,
        )
        .ok_or(Creation::Refused)?;
        let view = block.view();
        let hash = view.hash();
        match self.admit_created(&view, &hash, head) {
            Ok(idx) if idx == self.active_chain_head_idx => {
                if m > 0 {
                    self.approval.open(f, &hash, &members[..m]);
                }
                Ok(StoredBlock { idx, hash })
            }
            Ok(_) => Err(Creation::Refused),
            Err(err) => {
                // The builder follows I-43: a refusal is a bug.
                debug_assert!(
                    !matches!(err, AdmitError::Rejected(_) | AdmitError::InvalidExtension),
                    "a created fact block was refused"
                );
                Err(Creation::Refused)
            }
        }
    }

    /// The proof of the twin at `y`: its header (signature included) and its
    /// payload hash, read once in its own frame (DEC-136) — only `HEADER_SIZE
    /// + 32` B leave it.
    #[inline(never)]
    fn twin_proof(&self, y: u32) -> Option<([u8; HEADER_SIZE], [u8; HASH_SIZE])> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self.view_retained(y, &mut buf)?;
        let mut header = [0u8; HEADER_SIZE];
        header.copy_from_slice(&view.serialized_bytes()[..HEADER_SIZE]);
        Some((header, calculate_hash(view.payload())))
    }

    /// Round `round`'s subgroup of the conflict at `head` (the opener's rank:
    /// 0 for the top, DEC-283; a lower admitted rank's, DEC-500): the one
    /// definition I-43 rule 6 compares with ([`Self::twin_subgroup`], Story
    /// 8.6 AC10), under the Ready step's projection.
    fn round_members(
        &mut self,
        head: u32,
        due: DueFact,
        round: u32,
        out: &mut [u32; MAX_SUBGROUP],
    ) -> Option<usize> {
        let (w, required_support) = {
            let configuration = self.chain_config.active_configuration()?;
            (
                configuration.active_chain_length(),
                configuration.required_support(),
            )
        };
        let projection = Projection {
            counter_tail: self.physical_counter_tail(),
            ..Projection::COMPLETE
        };
        self.twin_subgroup(
            head,
            (due.s, due.c, round),
            w,
            required_support,
            &projection,
            out,
        )
        .ok()
    }

    /// Builds and signs the fact block at `f` on `head` (its parent) into
    /// `out`: without `retry`, the normal-form header of the top (DEC-156;
    /// the chain's mining reward, as an ordinary block) with the snapshot
    /// `grown(av(c))` at the head (I-43 rule 7) and round 0; with it, DEC-490's
    /// retry in deviation form under the values `retry` carries from `f − 1`.
    /// The FR71 payload goes through the chain-types writer — the proof, the
    /// snapshot, and for a round its `k` and `members`. `None` when it does
    /// not fit the block-size limit (configuration check 20 makes room on
    /// every accepted chain, DEC-482) or the vote growth or the signing fails.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn build_twin_fact_into(
        &mut self,
        head: u32,
        f: u32,
        c: u32,
        (proof_header, proof_payload_hash): (&[u8; HEADER_SIZE], &[u8; HASH_SIZE]),
        members: &[u32],
        retry: Option<RetryForm>,
        out: &mut Block,
    ) -> Option<()> {
        let local = self.local_node_id;
        let len = twin_fact_size(members.len());
        if HEADER_SIZE + len > self.enforceable_block_size_limit() as usize {
            return None;
        }
        let head_hash = *self.blocks.get(head)?.hash();
        let form = match retry {
            Some(form) => form,
            None => {
                let (_, _, reward) = self.creation_parameters()?;
                let engine = &self.vote_engine;
                RetryForm {
                    consumed_votes: engine.grown(engine.accumulated_vote_of(local)).ok()?,
                    top: local,
                    top_votes: 0,
                    snapshot: engine.grown(engine.accumulated_vote_of(c)).ok()?,
                    round: 0,
                    mined_amount: reward,
                }
            }
        };
        let mut builder = BlockBuilder::new().header(BlockHeader {
            version: SUPPORTED_VERSION,
            sequence: f,
            creator: local,
            mined_amount: form.mined_amount,
            payload_type: 0,
            consumed_votes: form.consumed_votes,
            first_voted_node: form.top,
            consumed_votes_from_first_voted_node: form.top_votes,
            previous_hash: head_hash,
            signature: [0; SIGNATURE_SIZE],
        });
        let payload = builder.twin_fact_payload_mut(len).ok()?;
        write_twin_fact(
            payload,
            proof_header,
            proof_payload_hash,
            form.snapshot,
            form.round,
            members,
        )
        .ok()?;
        builder.build_signed_into(&self.crypto, out).ok()
    }

    /// DEC-500 — the deviation-form header fields of a round-opening fact
    /// block at `f` by the admitted rank `round` on the head `f − 1`: the
    /// live engine is the order at `f − 1`, so no rewind (a retry's
    /// [`Self::twin_retry_due`] needs one). FR45's reward at the head.
    fn opener_form(&self, c: u32, round: u32) -> Option<RetryForm> {
        let (_, _, mined_amount) = self.creation_parameters()?;
        let engine = &self.vote_engine;
        let grown = |node| engine.grown(engine.accumulated_vote_of(node)).ok();
        let top = engine.top_creator()?;
        Some(RetryForm {
            consumed_votes: grown(self.local_node_id)?,
            top,
            top_votes: grown(top)?,
            snapshot: grown(c)?,
            round,
            mined_amount,
        })
    }

    /// DEC-490 (AC7) — builds, admits and hands out the twin retry `f_k`
    /// when [`Self::twin_retry_due`] holds; `None` when it does not (the
    /// caller goes on), else the creation's result. A local failure is
    /// [`Creation::Refused`] (DEC-452).
    pub(super) fn create_twin_retry(&mut self, now: u64) -> Option<Result<StoredBlock, Creation>> {
        let due = self.twin_retry_due(now)?;
        Some(self.emit_twin_retry(due))
    }

    /// The retry's preconditions: Ready on the twin schedule; the run open
    /// at `f` by a round-opening fact block (the normal-form `f`, or an
    /// earlier retry); the local node signs with its registered key, holds
    /// no own child of `f − 1` (DEC-451) and, by the order at `f − 1`, ranks
    /// in `[1, k(now)]`. RAM first, then the opener's reads, then one rewind.
    fn twin_retry_due(&mut self, now: u64) -> Option<DueRetry> {
        let (p, head) = (self.active_open_run, self.active_chain_head_idx);
        if !self.is_ready() || p == NO_OPEN_RUN || self.grace_state != GraceState::Twin {
            return None;
        }
        let k = self.grace_rank(now);
        if k == 0 || !self.signs_with_registered_key() {
            return None;
        }
        let opener = self.ancestor_at(head, p).ok()??;
        let anchor = self.blocks.get(opener)?.parent_ref();
        if !self.is_twin_round(opener) || self.holds_own_child(anchor) {
            return None;
        }
        let (c, s, _) = self.twin_round_key(opener)?;
        let (opener_creator, top) = self.header_at(opener)?;
        let local = self.local_node_id;
        let mut at_parent = None;
        match self.vote_projection(opener, head, opener_creator, true, |bc, at_tip| {
            if !at_tip {
                let engine = &bc.vote_engine;
                let grown = |node| engine.grown(engine.accumulated_vote_of(node)).ok();
                at_parent = Some((rank_of(engine, local), grown(local), grown(top), grown(c)));
            }
            true
        }) {
            Projected::Done => {}
            Projected::Refused => return None,
            Projected::RestoreFailed => {
                // The tick re-enters after the creation arm (code review RP4).
                self.reentry_due = true;
                return None;
            }
        }
        let (round, consumed_votes, top_votes, snapshot) = at_parent?;
        (round > 0 && round <= k).then_some(DueRetry {
            opener,
            anchor,
            top,
            c,
            s,
            round,
            consumed_votes: consumed_votes?,
            top_votes: top_votes?,
            snapshot: snapshot?,
        })
    }

    /// DEC-490 — the retry `f_k` on `f − 1`: round `k`'s members from
    /// [`Self::twin_subgroup`] (the definition I-43 rule 6 compares with),
    /// the opener's proof and `mined_amount` (one read, its own frame),
    /// admitted under `f − 1` — a side block, never heavier than the
    /// normal-form `f` (FR12) — through the FR22 comparison, the accumulator
    /// opened with the carried members, handed out (DEC-494).
    #[inline(never)]
    fn emit_twin_retry(&mut self, due: DueRetry) -> Result<StoredBlock, Creation> {
        let (w, required_support) = {
            let configuration = self
                .chain_config
                .active_configuration()
                .ok_or(Creation::Refused)?;
            (
                configuration.active_chain_length(),
                configuration.required_support(),
            )
        };
        let projection = Projection {
            counter_tail: self.physical_counter_tail(),
            ..Projection::COMPLETE
        };
        let mut members = [0u32; MAX_SUBGROUP];
        let m = self
            .twin_subgroup(
                self.active_chain_head_idx,
                (due.s, due.c, due.round),
                w,
                required_support,
                &projection,
                &mut members,
            )
            .map_err(|()| Creation::Refused)?;
        if m == 0 {
            return Err(Creation::Refused);
        }
        let (header, payload_hash, mined_amount) =
            self.opener_proof(due.opener).ok_or(Creation::Refused)?;
        let f = self
            .blocks
            .get(due.opener)
            .ok_or(Creation::Refused)?
            .sequence();
        let mut block = unbuilt_block();
        let form = RetryForm {
            consumed_votes: due.consumed_votes,
            top: due.top,
            top_votes: due.top_votes,
            snapshot: due.snapshot,
            round: due.round,
            mined_amount,
        };
        self.build_twin_fact_into(
            due.anchor,
            f,
            due.c,
            (&header, &payload_hash),
            &members[..m],
            Some(form),
            &mut block,
        )
        .ok_or(Creation::Refused)?;
        let view = block.view();
        let hash = view.hash();
        let idx = self
            .admit_created(&view, &hash, due.anchor)
            .map_err(|_| Creation::Refused)?;
        if !self.reentry_due && idx != self.active_chain_head_idx {
            self.compare_and_switch([Some(idx), None]);
        }
        if self.reentry_due {
            return Err(Creation::Refused);
        }
        self.approval.open(f, &hash, &members[..m]);
        Ok(StoredBlock { idx, hash })
    }

    /// The proof the opener at `idx` carries (its header and payload hash)
    /// and its `mined_amount`, read once in its own frame.
    #[inline(never)]
    fn opener_proof(&self, idx: u32) -> Option<([u8; HEADER_SIZE], [u8; HASH_SIZE], u32)> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self.view_retained(idx, &mut buf)?;
        let proof = TwinFactView::from_payload(view.payload())?;
        Some((
            proof.proof_header().try_into().ok()?,
            proof.proof_payload_hash().try_into().ok()?,
            view.mined_amount(),
        ))
    }

    /// The live own twin round's fact block: the accumulator's `d` when it is
    /// a twin fact block (the accumulator opens on a fact block only for the
    /// node's own round-opening one). RAM.
    pub(super) fn own_twin_round(&self) -> Option<u32> {
        let d_idx = self.approval_live_ram()?;
        (self.blocks.get(d_idx)?.payload_type() == PAYLOAD_TYPE_TWIN_FACT).then_some(d_idx)
    }

    /// DEC-479 (timing (ii)) — the self-support term: the own round is live
    /// and incomplete, the local node is a member whose rank is not held, and
    /// the ring does not hold the round's `(c, s, k)` (the node supported the
    /// other side before it switched: no self-support). RAM, then the
    /// accumulator's liveness in full (both halves, as `evidence_tip` reads
    /// it: a sibling's validated evidence at `f` ends the round, code review
    /// P2), then one read of the fact block for the ring key; a failed read
    /// arms nothing.
    pub(super) fn self_support_due(&self) -> bool {
        let Some(j) = self.approval.rank_of(self.local_node_id) else {
            return false;
        };
        if self.approval.holds_rank(j) || self.approval.is_complete() || !self.is_ready() {
            return false;
        }
        let Some(fact) = self.own_twin_round() else {
            return false;
        };
        if !self.approval_live() {
            return false;
        }
        self.twin_round_key(fact).is_some_and(|(c, s, k)| {
            s > self.non_conflict.floor() && !self.non_conflict.holds(RING_KIND_TWIN, c, s, k)
        })
    }

    /// DEC-479 — the opener's own support, made exactly as for a received
    /// opener ([`Self::evaluate_twin_support`]: the ring entry, the dedupe
    /// entry, the signature) and stored at its rank; nothing is emitted.
    /// `Open` when stored, so the registry arms the evidence once the package
    /// is complete; `Refused` when the evaluation declines (a read failure):
    /// no creation call until the next state-changing call (DEC-452).
    /// Its own frame (the evaluation's signing and reads stay out of the
    /// tick's root frame: Story 8.6 footprint, bls-min-sig node peak).
    #[inline(never)]
    pub(super) fn make_self_support(&mut self) -> Creation {
        let local = self.local_node_id;
        let (Some(fact), Some(j)) = (self.own_twin_round(), self.approval.rank_of(local)) else {
            return Creation::Refused;
        };
        // AC7: a retry is a deviation, its `first_voted_node` the top at
        // `f − 1`. The own opener was made only when admitted (the creation
        // gate, the retry's rank check) and its round lives only while the
        // anchor does, so no grace check: on the twin schedule its own
        // re-base set, a lower rank's first opener would wait `k · ID 31`
        // (DEC-500).
        let Some((_, first_voted)) = self.header_at(fact) else {
            return Creation::Refused;
        };
        match self.evaluate_twin_support(fact, local, first_voted, GraceCheck::Admitted) {
            Some(support) => {
                self.approval.store(j, &support.support_signature);
                Creation::Open
            }
            None => Creation::Refused,
        }
    }
}
