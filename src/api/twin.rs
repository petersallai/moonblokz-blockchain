//! FR71 / FR72 — the producer side of the twin fact block (Stories 8.6,
//! 8.7; DEC-477, DEC-478, DEC-481, DEC-501, DEC-503..505).
//!
//! No conflict state (DEC-273, DEC-478): the creation term of the deadline
//! registry runs a build-time scan of the active window whenever the
//! creation gate holds ([`Blockchain::due_twin_fact`]); the tick runs it
//! again, verifies an unverified twin and builds the fact block — the next
//! block instead of ordinary content, made at once (DEC-477). The block is
//! the evidence for the FR72 penalty only (DEC-503): no round, no run of its
//! own. An admitted lower rank makes it in deviation form, an ordinary
//! deviation whose accumulator it opens (DEC-501 (a), DEC-505).

use super::creation::{Creation, CreationError, CreationFault, NotCreated, unbuilt_block};
use super::switch::Twin;
use super::*;
use moonblokz_chain_types::{TWIN_FACT_SIZE, calculate_hash, write_twin_fact};

/// A twin conflict `(c, s, P)` the next block can record: the held sibling
/// `y` the proof names and the active block `x` at `s`.
#[derive(Clone, Copy)]
pub(super) struct DueFact {
    pub(super) y: u32,
    pub(super) x: u32,
    pub(super) c: u32,
    pub(super) s: u32,
}

/// The header fields of a fact block beyond its sequence, creator and
/// parent: the vote fields of its form (I-09: the creator's own in normal
/// form; the top at `f − 1` and its snapshot in deviation form), the
/// equivocator's snapshot (I-43 rule 7) and the `mined_amount`.
#[derive(Clone, Copy)]
struct FactForm {
    consumed_votes: u32,
    top: u32,
    top_votes: u32,
    snapshot: u32,
    mined_amount: u32,
}

/// DEC-532 — one root's twin scan: whether a fact block was due at
/// `S_head + 1` on the head `head` ([`Blockchain::fact_due_at_head`]).
#[derive(Clone, Copy)]
pub(super) struct TwinScan {
    head: super::schedule::HeadMark,
    due: bool,
}

impl TwinScan {
    /// A scan on `head` that found no fact block due.
    pub(super) fn none_due(head: super::schedule::HeadMark) -> Self {
        TwinScan { head, due: false }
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
    /// DEC-532 — whether a fact block is due at `S_head + 1` on the active
    /// head, scanned at most once per root: `scan` is the root's memo (a
    /// local of its frame, nothing kept across roots), valid while the head
    /// it was taken on is the head. The tick's own scan seeds it when the
    /// tick created nothing; `settle_grace` and `creation_instant` share it.
    /// A fact attempt (a due fact block the tick tried to build) leaves no
    /// memo: its outcome may have changed what is due (a `Forged` twin is
    /// deleted), so the settle scans the root's state once more.
    pub(super) fn fact_due_at_head(&self, scan: &mut Option<TwinScan>) -> bool {
        let head = self.head_mark();
        if let Some(memo) = *scan
            && memo.head == head
        {
            return memo.due;
        }
        let idx = self.active_chain_head_idx;
        let due = self
            .blocks
            .get(idx)
            .and_then(|entry| crate::snake_chain::next_sequence(entry.sequence()))
            .is_some_and(|f| self.due_twin_fact(idx, f).is_some());
        *scan = Some(TwinScan { head, due });
        due
    }

    /// The active sequences a branch switch can still replace below the head
    /// at `head`: less than `H` deep, #0 never.
    pub(super) fn switchable(head: u32, h: u32) -> core::ops::RangeInclusive<u32> {
        head.saturating_add(1).saturating_sub(h).max(1)..=head
    }

    /// DEC-608 — verifies one sibling of an active block by the same creator
    /// that is held unverified: intake could not judge it, because its parent
    /// came later, a switch made its sibling active, or the node was not
    /// Ready. A twin is marked, a forgery deleted with its descendants (exact
    /// evidence); one that cannot be read stays. Outside Ready the active
    /// chain is block #0 at most, so nothing is due. RAM first, two block
    /// reads per unverified sibling. Returns whether another candidate waits:
    /// one signature a call, so forgeries cannot hold the node in one call.
    #[inline(never)]
    pub(super) fn settle_twin(&mut self) -> bool {
        let head = self.active_chain_head_idx;
        let (true, Some(h), Some(at_head)) = (
            !self.reentry_due,
            self.verification_horizon(),
            self.blocks.get(head).map(|entry| entry.sequence()),
        ) else {
            return false;
        };
        let range = Self::switchable(at_head, h);
        let waits = |bc: &Self, y| {
            bc.twin_candidate(y, &range)
                .filter(|entry| !entry.is_signature_verified())
                .map(|entry| entry.sequence())
        };
        for y in 0..MAX_BLOCKS as u32 {
            let Some(s) = waits(self, y) else {
                continue;
            };
            let Ok(Some(x)) = self.ancestor_at(head, s) else {
                continue;
            };
            match self.twin_of(y, x) {
                Twin::Yes { .. } => {
                    self.blocks.mark_signature_verified(y);
                }
                Twin::Forged => self.delete_offender(y, None, logging::cause("forged")),
                Twin::No | Twin::Unknown => continue,
            }
            return (y + 1..MAX_BLOCKS as u32).any(|y| waits(self, y).is_some());
        }
        false
    }

    /// The entry at `y` when RAM alone allows it to be the twin of an active
    /// block at a sequence in `range`: off the active chain, on an active
    /// parent, a payload type 1..=5 (DEC-483). The creators decide it.
    pub(super) fn twin_candidate(
        &self,
        y: u32,
        range: &core::ops::RangeInclusive<u32>,
    ) -> Option<&BlockEntry<AVAILABLE_UTXO_BYTES>> {
        self.blocks.get(y).filter(|entry| {
            !entry.is_on_active_chain()
                && range.contains(&entry.sequence())
                && (PAYLOAD_TYPE_TRANSACTION..=PAYLOAD_TYPE_TWIN_FACT)
                    .contains(&entry.payload_type())
                && self.blocks.get(entry.parent_ref()).is_some_and(|parent| {
                    parent.is_on_active_chain()
                        && parent.sequence().checked_add(1) == Some(entry.sequence())
                })
        })
    }

    /// DEC-478 — the twin conflict the next block `f` on `head` records, if
    /// any: an active block `x` at `s ∈ [max(1, f − H), f − 1]` with a held
    /// sibling `y` (same parent, same creator `c`, payload type 1..=5,
    /// DEC-483) and no fact block for `(c, s)` in the window (I-43 rule 4b).
    /// Below `f − H` the FR58 reclamation leaves no held sibling (a twin is a
    /// branch's first block). One pass over the block table keeping the
    /// conflict with the lowest `s`, the nearest its horizon (DEC-481,
    /// DEC-503); among the twins of one conflict, the first verified one in
    /// table order. RAM first; two header reads per candidate that can still
    /// win, and one read per fact block naming `c` in the window. No
    /// signature is verified and nothing is kept: the tick settles an
    /// unverified `y`.
    pub(super) fn due_twin_fact(&self, head: u32, f: u32) -> Option<DueFact> {
        #[cfg(test)]
        crate::approval::test_seams::count(&crate::approval::test_seams::TWIN_SCANS);
        let (h, w) = (self.verification_horizon()?, self.active_chain_length()?);
        let range = Self::switchable(f.saturating_sub(1), h);
        let mut best: Option<(DueFact, bool)> = None;
        for y in 0..MAX_BLOCKS as u32 {
            let Some(entry) = self.twin_candidate(y, &range) else {
                continue;
            };
            let s = entry.sequence();
            let verified = entry.is_signature_verified();
            if let Some((held, held_verified)) = best
                && (s > held.s || (s == held.s && (held_verified || !verified)))
            {
                continue;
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
        if let Some((due, true)) = best {
            let block = self.blocks.get(due.y).map(|y| (y.sequence(), *y.hash()));
            self.record_twin(true, due.c, block, due.x);
        }
        best.map(|(due, _)| due)
    }

    /// FR71 in the tick's created-block arm (DEC-477): settles the conflict's
    /// twin — `Yes` marks bit 5 when verified now; `Forged` deletes it with
    /// its descendants as exact evidence and builds nothing, so the next
    /// root's scan no longer sees it; `Unknown` (a read, an underivable key)
    /// is a local refusal (DEC-452) — then builds the fact block on `head` at
    /// `f` and admits it through the own core (DEC-446). The top (`rank` 0)
    /// makes it in normal form; an admitted lower rank in deviation form, an
    /// ordinary deviation whose accumulator it opens once it is the active
    /// head (DEC-501 (a), DEC-505). `Ok` only for a block that became the
    /// active head (DEC-447).
    #[inline(never)]
    pub(super) fn emit_twin_fact(
        &mut self,
        head: u32,
        f: u32,
        due: DueFact,
        rank: u32,
        now: u64,
    ) -> Result<StoredBlock, NotCreated> {
        match self.twin_of(due.y, due.x) {
            Twin::Yes { verified_now } => {
                if verified_now {
                    self.blocks.mark_signature_verified(due.y);
                }
            }
            Twin::Forged => {
                self.delete_offender(due.y, None, logging::cause("forged"));
                return Err(NotCreated::Left(Creation::Open));
            }
            Twin::No => return Err(CreationError::Build(CreationFault::NotDue).into()),
            Twin::Unknown => {
                return Err(CreationError::Build(CreationFault::TwinUnjudged).into());
            }
        }
        let (header, payload_hash) = self
            .twin_proof(due.y)
            .ok_or(CreationError::Build(CreationFault::Unreadable))?;
        let form = match rank {
            0 => None,
            _ => Some(self.deviation_form(due.c).map_err(CreationError::Header)?),
        };
        let mut block = unbuilt_block();
        self.build_twin_fact_into(head, f, due.c, (&header, &payload_hash), form, &mut block)?;
        // DEC-501 (a): a lower rank's fact block is an ordinary deviation
        // (Story 6.13 P1), its accumulator the deviation's.
        self.admit_own_head(&block, head, rank, now)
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

    /// Builds and signs the fact block at `f` on `head` (its parent) into
    /// `out`: without `form`, the normal-form header of the top (DEC-156;
    /// the chain's mining reward, as an ordinary block) with the snapshot
    /// `grown(av(c))` at the head (I-43 rule 7); with it, the deviation form
    /// `form` carries. The FR71 payload goes through the chain-types writer —
    /// the proof and the snapshot (DEC-504). An error when it does not fit the
    /// block-size limit (configuration check 20 makes room on every accepted
    /// chain, DEC-507) or the vote growth or the signing fails.
    #[inline(never)]
    fn build_twin_fact_into(
        &mut self,
        head: u32,
        f: u32,
        c: u32,
        (proof_header, proof_payload_hash): (&[u8; HEADER_SIZE], &[u8; HASH_SIZE]),
        form: Option<FactForm>,
        out: &mut Block,
    ) -> Result<(), CreationError> {
        let local = self.local_node_id;
        if HEADER_SIZE + TWIN_FACT_SIZE > self.enforceable_block_size_limit() as usize {
            return Err(CreationError::Build(CreationFault::NoRoom));
        }
        let head_hash = *self
            .blocks
            .get(head)
            .ok_or(CreationError::Header(CreationFault::MissingBlock))?
            .hash();
        let form = match form {
            Some(form) => form,
            None => self.normal_form(c).map_err(CreationError::Header)?,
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
        let content = CreationError::Build(CreationFault::Content);
        let Ok(payload) = builder.twin_fact_payload_mut(TWIN_FACT_SIZE) else {
            return Err(content);
        };
        if write_twin_fact(payload, proof_header, proof_payload_hash, form.snapshot).is_err() {
            return Err(content);
        }
        builder
            .build_signed_into(&self.crypto, out)
            .map_err(|_| CreationError::Sign)
    }

    /// The normal-form header fields of the top's fact block on the head.
    fn normal_form(&self, c: u32) -> Result<FactForm, CreationFault> {
        let (_, _, mined_amount) = self
            .creation_parameters()
            .ok_or(CreationFault::NoConfiguration)?;
        let engine = &self.vote_engine;
        let grown = |node| {
            engine
                .grown(engine.accumulated_vote_of(node))
                .map_err(CreationFault::Vote)
        };
        Ok(FactForm {
            consumed_votes: grown(self.local_node_id)?,
            top: self.local_node_id,
            top_votes: 0,
            snapshot: grown(c)?,
            mined_amount,
        })
    }

    /// DEC-501 (a) — the deviation-form header fields of a fact block at `f`
    /// by an admitted lower rank on the head `f − 1`: the live engine is the
    /// order at `f − 1`, so no rewind. FR45's reward at the head.
    fn deviation_form(&self, c: u32) -> Result<FactForm, CreationFault> {
        let engine = &self.vote_engine;
        let top = engine.top_creator().ok_or(CreationFault::NoTop)?;
        let top_votes = engine
            .grown(engine.accumulated_vote_of(top))
            .map_err(CreationFault::Vote)?;
        Ok(FactForm {
            top,
            top_votes,
            ..self.normal_form(c)?
        })
    }
}
