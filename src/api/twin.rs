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
use super::grace::GraceCheck;
use super::switch::Twin;
use super::*;
use crate::approval::RING_KIND_TWIN;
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
    ) -> Result<StoredBlock, Creation> {
        let h = self.verification_horizon().ok_or(Creation::Refused)?;
        let mut members = [0u32; MAX_SUBGROUP];
        let m = if fact_rank(due.s, f, h) == u32::MAX {
            0
        } else {
            let m = self
                .round_members(head, due, &mut members)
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
        let mut block = unbuilt_block();
        self.build_twin_fact_into(
            head,
            f,
            due.c,
            (&header, &payload_hash),
            &members[..m],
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

    /// Round 0's subgroup of the conflict at `head` (the normal-form opener
    /// is the top, DEC-283): the one definition I-43 rule 6 compares with
    /// ([`Self::twin_subgroup`], Story 8.6 AC10), under the Ready step's
    /// projection.
    fn round_members(
        &mut self,
        head: u32,
        due: DueFact,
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
            (due.s, due.c, 0),
            w,
            required_support,
            &projection,
            out,
        )
        .ok()
    }

    /// Builds and signs the fact block at `f` on `head` into `out`: the
    /// normal-form header of the top (DEC-156; the chain's mining reward, as
    /// an ordinary block), and the FR71 payload through the chain-types
    /// writer — the proof, the snapshot `grown(av(c))` at the head (I-43 rule
    /// 7), and for a round `k = 0` and `members`. `None` when it does not fit
    /// the block-size limit (configuration check 20 makes room on every
    /// accepted chain, DEC-482) or the vote growth or the signing fails.
    #[inline(never)]
    fn build_twin_fact_into(
        &mut self,
        head: u32,
        f: u32,
        c: u32,
        (proof_header, proof_payload_hash): (&[u8; HEADER_SIZE], &[u8; HASH_SIZE]),
        members: &[u32],
        out: &mut Block,
    ) -> Option<()> {
        let local = self.local_node_id;
        let len = twin_fact_size(members.len());
        if HEADER_SIZE + len > self.enforceable_block_size_limit() as usize {
            return None;
        }
        let head_hash = *self.blocks.get(head)?.hash();
        let (_, _, reward) = self.creation_parameters()?;
        let engine = &self.vote_engine;
        let consumed_votes = engine.grown(engine.accumulated_vote_of(local)).ok()?;
        let snapshot = engine.grown(engine.accumulated_vote_of(c)).ok()?;
        let mut builder = BlockBuilder::new().header(BlockHeader {
            version: SUPPORTED_VERSION,
            sequence: f,
            creator: local,
            mined_amount: reward,
            payload_type: 0,
            consumed_votes,
            first_voted_node: local,
            consumed_votes_from_first_voted_node: 0,
            previous_hash: head_hash,
            signature: [0; SIGNATURE_SIZE],
        });
        let payload = builder.twin_fact_payload_mut(len).ok()?;
        write_twin_fact(
            payload,
            proof_header,
            proof_payload_hash,
            snapshot,
            0,
            members,
        )
        .ok()?;
        builder.build_signed_into(&self.crypto, out).ok()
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
        match self.evaluate_twin_support(fact, local, local, GraceCheck::Admitted) {
            Some(support) => {
                self.approval.store(j, &support.support_signature);
                Creation::Open
            }
            None => Creation::Refused,
        }
    }
}
