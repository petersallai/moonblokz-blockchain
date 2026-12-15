//! The twin fact block (FR70–FR72, Story 6.13): the FR72 credit drop the vote
//! step reads, and the block's Tier-3 check (I-43).

use super::grace::GraceCheck;
use super::*;
use crate::approval::{RING_KIND_TWIN, twin_seed};
use moonblokz_chain_types::calculate_hash;

/// A twin round as its round-opening fact block names it (Story 6.13 AC5).
struct TwinRound {
    c: u32,
    s: u32,
    /// The round's index `k`, carried by its opener (DEC-283): the
    /// ring key, the same on both sides of a split in one round and distinct
    /// across rounds.
    k: u32,
    parent_hash: [u8; HASH_SIZE],
    local_member: bool,
}

/// What a check that may reach below a window-anchored pass's segment found.
enum Reach {
    Holds,
    Fails,
    /// The block it needs lies below the held chain (the pass's anchor).
    Below,
    /// A read failed: the node's own fault.
    Local,
}

/// Whether node ids can exceed the 16 bits the equivocator filter holds
/// (DEC-280): then a filter match is confirmed by reading the fact block. Node
/// ids are contiguous below `MAX_NODES`.
const fn ids_exceed_filter(max_nodes: usize) -> bool {
    max_nodes > 1 << 16
}

/// FR72 (Story 6.13 AC6; DEC-279, DEC-280): the credit-drop predicate of one
/// applied block `b` — whether a twin fact block in `[b − H, b − 1]` names a
/// node, so that it gets no step-2 credit. A RAM walk over the cached payload
/// type and equivocator filter; where node ids can exceed 16 bits a filter
/// match is confirmed by one read of the fact block (compiled out otherwise).
/// No state.
///
/// A confirm read that fails sets [`Self::faulted`] and answers "not
/// excluded". The vote engine's apply is atomic only if its predicate is
/// stable, so a caller first runs [`Self::reads_hold`], which performs every
/// read the block's credits need: a failure there is a clean local fault,
/// with nothing mutated. A read that fails only inside the engine (a storage
/// fault between two reads of one block) leaves the engine's result
/// untrustworthy; the caller escalates it like a failed restore (DEC-205).
pub(super) struct CreditDrop<'a, S, const MAX_BLOCKS: usize, const MAX_NODES: usize, const B: usize>
{
    blocks: &'a BlockTable<MAX_BLOCKS, B>,
    storage: &'a S,
    parent: u32,
    /// `H`, or 0 when no fact block lies in the range (the fast path: one
    /// walk at construction, then every answer is "no").
    h: u32,
    fault: core::cell::Cell<bool>,
}

/// The [`CreditDrop`] of the held block at `idx` (its parent's range), the
/// one constructor the commit, the switch undo and the rewind use.
pub(super) fn credit_drop<
    'a,
    S: StorageTrait,
    const MAX_BLOCKS: usize,
    const MAX_NODES: usize,
    const B: usize,
>(
    blocks: &'a BlockTable<MAX_BLOCKS, B>,
    storage: &'a S,
    h: Option<u32>,
    idx: u32,
) -> CreditDrop<'a, S, MAX_BLOCKS, MAX_NODES, B> {
    let parent = blocks.get(idx).map_or(NONE_REF, |entry| entry.parent_ref());
    CreditDrop::new(blocks, storage, parent, h)
}

impl<'a, S: StorageTrait, const MAX_BLOCKS: usize, const MAX_NODES: usize, const B: usize>
    CreditDrop<'a, S, MAX_BLOCKS, MAX_NODES, B>
{
    /// The predicate for the block whose parent is `parent`, under the
    /// chain's verification horizon `h` (none before a configuration: then no
    /// fact block can exist).
    pub(super) fn new(
        blocks: &'a BlockTable<MAX_BLOCKS, B>,
        storage: &'a S,
        parent: u32,
        h: Option<u32>,
    ) -> Self {
        let h = h.unwrap_or(0);
        let mut any = false;
        let mut cur = parent;
        for _ in 0..h {
            let Some(entry) = blocks.get(cur) else {
                break;
            };
            any |= entry.equivocator_filter().is_some();
            cur = entry.parent_ref();
        }
        Self {
            blocks,
            storage,
            parent,
            h: if any { h } else { 0 },
            fault: core::cell::Cell::new(false),
        }
    }

    /// Whether a fact block in `[b − H, b − 1]` names `node`.
    pub(super) fn excluded(&self, node: u32) -> bool {
        let mut cur = self.parent;
        for _ in 0..self.h {
            let Some(entry) = self.blocks.get(cur) else {
                return false;
            };
            if entry.equivocator_filter() == Some(node as u16) {
                if !ids_exceed_filter(MAX_NODES) {
                    return true;
                }
                match fact_creator(self.blocks, self.storage, cur) {
                    Some(c) if c == node => return true,
                    Some(_) => {}
                    None => {
                        self.fault.set(true);
                        return false;
                    }
                }
            }
            cur = entry.parent_ref();
        }
        false
    }

    /// Performs every confirm read `view`'s credits need — its vote targets
    /// and the step-4 liveness candidate (DEC-178) — before the engine runs;
    /// `false` when one fails (a local fault, nothing mutated). Always `true`
    /// where node ids fit the filter.
    pub(super) fn reads_hold(&self, view: &BlockView<'_>, liveness: Option<u32>) -> bool {
        if !ids_exceed_filter(MAX_NODES) {
            return true;
        }
        if let Some(txs) = view.transactions() {
            for tx in txs.iter() {
                self.excluded(tx.vote());
            }
        }
        if let Some(node) = liveness {
            self.excluded(node);
        }
        !self.fault.get()
    }

    /// Whether a confirm read failed.
    pub(super) fn faulted(&self) -> bool {
        self.fault.get()
    }
}

/// The equivocator the held twin fact block at `idx` names, read from its
/// proof; `None` on a failed read. Its own frame, reached only where node ids
/// can exceed the filter.
#[inline(never)]
fn fact_creator<S: StorageTrait, const MAX_BLOCKS: usize, const B: usize>(
    blocks: &BlockTable<MAX_BLOCKS, B>,
    storage: &S,
    idx: u32,
) -> Option<u32> {
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    storage.read_block_into(idx, &mut buf).ok()?;
    let n = match blocks.get(idx).map(|entry| entry.len() as usize) {
        Some(len) if len > 0 && len <= MAX_BLOCK_SIZE => len,
        _ => MAX_BLOCK_SIZE,
    };
    let view = BlockView::from_bytes(&buf[..n]).ok()?;
    TwinFactView::from_payload(view.payload()).map(|proof| proof.creator())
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
    /// Story 6.13 AC3 (FR71 I-43; DEC-277, DEC-278, DEC-279) — the Tier-3 check
    /// of the twin fact block `view` at `idx`, whose parent (the tip) is the
    /// block the vote engine stands at. With `s` and `c` the proof header's
    /// sequence and creator, `P` the twins' parent and `f` the block's own
    /// sequence:
    ///
    /// 1. the branch's own twin at `s` has creator `c` and parent `P`;
    /// 2. the proof differs from that twin (header bytes or payload hash);
    /// 3. the proof's FR70 signature verifies under `c`'s key;
    /// 4. `s ≥ S_tail` at the block, and no other fact block for `(c, s)` lies
    ///    in the parent's window;
    /// 5. the block opens a round (`m ≥ 1`) exactly when `f ≤ s + H − 1`;
    /// 6. a round's carried subgroup is the twin round's: `A` at `P` without
    ///    `c`, the seed of `(s, currency(P), c, k)` with `k` the creator's rank
    ///    at `f − 1` (DEC-278: computed here, where `A` at `P` is retained);
    /// 7. the snapshot is `c`'s vote after the block's interest step.
    ///
    /// In a window-anchored FR3 pass with earliest block `a` a rule is checked
    /// only where its inputs lie in the segment (rule 1 at `s ≥ a`, 3 with `c`
    /// seeded, 6 at `P − W + 1 ≥ a` with the roster known, 7 with `c`'s vote
    /// seeded); elsewhere it is trusted, as DEC-262 trusts an approval evidence block.
    /// Rule 6's rank `k` needs every vote at `f − 1`; until then the subgroup
    /// is judged for the carried `k`, which the opener's form still binds (a
    /// normal-form opener carries 0, a retry at least 1) and the watermark
    /// bounds (DEC-396, DEC-398). Rule 4a and 5 are arithmetic, always exact; rule 4b
    /// walks the held part of the window, so its part below `a` is trusted. A
    /// local fault is never evidence.
    ///
    /// `required_support` and `c`'s key are read at the tip, not at `P`: the
    /// first is a literal-only chain parameter, the second never changes once
    /// registered, so both are `P`'s values (code review P10).
    #[inline(never)]
    pub(super) fn judge_twin_fact(
        &mut self,
        view: &BlockView<'_>,
        idx: u32,
        projection: &Projection,
    ) -> Result<(), ProcessingError> {
        let invalid = |reason| ProcessingError::Invalid {
            block_idx: idx,
            reason,
        };
        let Some(proof) = TwinFactView::from_payload(view.payload()) else {
            return Err(invalid(ValidationReason::MalformedPayload));
        };
        let Some(configuration) = self.chain_config.active_configuration() else {
            return Err(ProcessingError::StorageRead);
        };
        let (w, h, required_support) = (
            configuration.active_chain_length(),
            configuration.verification_horizon(),
            configuration.required_support(),
        );
        let (f, s, c) = (view.sequence(), proof.sequence(), proof.creator());
        let trusted_zone = projection.counter_tail == u32::MAX && !projection.complete;
        let tip = self
            .blocks
            .get(idx)
            .map_or(NONE_REF, |entry| entry.parent_ref());

        // 4a, 5. Pure arithmetic first.
        if u64::from(s) + u64::from(w) <= u64::from(f) {
            return Err(invalid(ValidationReason::TwinFactWindow));
        }
        let opens_round = u64::from(f) < u64::from(s) + u64::from(h);
        if opens_round != (proof.m() > 0) {
            return Err(invalid(ValidationReason::TwinFactKind));
        }
        // 1–2. The branch's own twin.
        match self.fact_own_twin(tip, &proof) {
            Reach::Holds => {}
            Reach::Fails => return Err(invalid(ValidationReason::TwinFactProof)),
            Reach::Below if trusted_zone => {}
            Reach::Below | Reach::Local => return Err(ProcessingError::StorageRead),
        }
        // 3. The proof's signature.
        let key = if c == 0 {
            Some(self.node_zero_public_key)
        } else {
            self.node_info.public_key_of(c).copied()
        };
        // DEC-480: skipped when the node holds the proof's twin verified
        // (bit 5) byte for byte — the same signature under the same key.
        match key {
            Some(key)
                if !self.proof_is_verified_twin(tip, &proof)
                    && !self.verify_fact_proof(&proof, &key) =>
            {
                return Err(invalid(ValidationReason::TwinFactProof));
            }
            Some(_) => {}
            None if trusted_zone => {}
            None => return Err(ProcessingError::StorageRead),
        }
        // 4b. One fact block per `(c, s)` in the parent's window.
        match self.fact_unique(tip, w, c, s) {
            Ok(true) => {}
            Ok(false) => return Err(invalid(ValidationReason::TwinFactWindow)),
            Err(()) => return Err(ProcessingError::StorageRead),
        }
        // 6. The round's subgroup.
        if opens_round {
            let last_node = self.node_info.max_known_node_id().min(MAX_NODES as u32 - 1);
            // DEC-396: the window condition gates the subgroup, the vote
            // condition only the opener's rank.
            let window = !trusted_zone
                || (s
                    .checked_sub(w)
                    .is_some_and(|bottom| bottom >= projection.anchor)
                    && projection.roster_bounded);
            if window {
                let votes_known = self.every_vote_known(f, projection);
                let k = if votes_known {
                    let k = (0..=last_node)
                        .filter(|&n| self.vote_engine.ranks_above(n, view.creator()))
                        .count() as u32;
                    // A normal-form opener is the entitled creator (round 0); a
                    // retry is a deviation, whose header I-09 binds to the top
                    // (I-09). The carried `k` is the opener's rank (DEC-283).
                    if view.creator() == view.first_voted_node() && k != 0 {
                        return Err(invalid(ValidationReason::TwinFactKind));
                    }
                    if proof.round() != Some(k) {
                        return Err(invalid(ValidationReason::TwinFactSubgroup));
                    }
                    k
                } else {
                    // The rank needs every vote: the subgroup is checked for
                    // the carried round (rule 5 made `m ≥ 1`, so it is carried),
                    // which the opener's form and the watermark still bind
                    // (DEC-398): no grinding over 2^32 round seeds.
                    let k = proof
                        .round()
                        .ok_or(invalid(ValidationReason::TwinFactSubgroup))?;
                    // The exact branch refuses either mismatch as a wrong
                    // round, so the same block gets the same verdict here.
                    if (view.creator() == view.first_voted_node()) != (k == 0) {
                        return Err(invalid(ValidationReason::TwinFactSubgroup));
                    }
                    if k > last_node {
                        return Err(invalid(ValidationReason::TwinFactSubgroup));
                    }
                    k
                };
                match self.fact_subgroup_holds(tip, &proof, k, w, required_support, projection) {
                    Ok(true) => {}
                    Ok(false) => return Err(invalid(ValidationReason::TwinFactSubgroup)),
                    Err(()) => return Err(ProcessingError::StorageRead),
                }
            }
        }
        // 7. The snapshot, as I-09 checks `consumed_votes`.
        if projection.complete || self.vote_seeded(c, projection) {
            let grown = self
                .vote_engine
                .grown(self.vote_engine.accumulated_vote_of(c))
                .map_err(ProcessingError::Vote)?;
            if grown != proof.snapshot() {
                return Err(invalid(ValidationReason::TwinFactSnapshot));
            }
        }
        Ok(())
    }

    /// I-43 rules 1–2: the branch's block at the proof's sequence, read once
    /// in its own frame, is by the proof's creator on the proof's parent, and
    /// the proof is not that block (equal header bytes and payload hash are
    /// the same block; a block hash cannot be computed from a proof).
    #[inline(never)]
    fn fact_own_twin(&self, tip: u32, proof: &TwinFactView<'_>) -> Reach {
        let x = match self.ancestor_at(tip, proof.sequence()) {
            Ok(Some(x)) => x,
            Ok(None) => return Reach::Below,
            Err(_) => return Reach::Local,
        };
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let Some(own) = self.view_retained(x, &mut buf) else {
            return Reach::Local;
        };
        if own.creator() != proof.creator() || own.previous_hash() != proof.parent_hash() {
            return Reach::Fails;
        }
        let same = own.serialized_bytes()[..HEADER_SIZE] == *proof.proof_header()
            && calculate_hash(own.payload()) == *proof.proof_payload_hash();
        if same { Reach::Fails } else { Reach::Holds }
    }

    /// DEC-480 (Story 8.6 AC4): whether the node holds a block whose
    /// creator signature it verified (bit 5) with the proof's header bytes
    /// and payload hash — then I-43 rule 3 would verify that same signature
    /// over the same preimage under the same registered key (DEC-157:
    /// verified once). The proof's parent by hash (RAM), its children at the
    /// proof's sequence with bit 5 (RAM), one read and one payload hash per
    /// such child in this frame, sequential with the verification's. The
    /// fact block's own branch block at `s` (below `tip`, a RAM walk) is
    /// skipped: rules 1–2 made it differ from the proof. Every slot read
    /// checks the slot's own hash (DEC-320), so the bytes compared are the
    /// bytes verified. A failed read is no match: rule 3 runs.
    #[inline(never)]
    fn proof_is_verified_twin(&self, tip: u32, proof: &TwinFactView<'_>) -> bool {
        let s = proof.sequence();
        let own = self.ancestor_at(tip, s).ok().flatten();
        let Some(parent) = s
            .checked_sub(1)
            .and_then(|p| self.blocks.find(p, proof.parent_hash().try_into().ok()?))
        else {
            return false;
        };
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        (0..MAX_BLOCKS as u32).any(|idx| {
            self.blocks.get(idx).is_some_and(|entry| {
                entry.parent_ref() == parent
                    && entry.sequence() == s
                    && entry.is_signature_verified()
            }) && Some(idx) != own
                && {
                    #[cfg(test)]
                    crate::approval::test_seams::count(
                        &crate::approval::test_seams::TWIN_MATCH_READS,
                    );
                    self.view_retained(idx, &mut buf).is_some_and(|view| {
                        view.serialized_bytes()[..HEADER_SIZE] == *proof.proof_header()
                            && calculate_hash(view.payload()) == *proof.proof_payload_hash()
                    })
                }
        })
    }

    /// I-43 rule 3: the proof's FR70 signature under `key`, in its own frame.
    #[inline(never)]
    fn verify_fact_proof(&self, proof: &TwinFactView<'_>, key: &[u8; PUBLIC_KEY_SIZE]) -> bool {
        #[cfg(test)]
        crate::approval::test_seams::count(&crate::approval::test_seams::FACT_PROOF_VERIFICATIONS);
        verify_signature_bytes(
            &self.crypto,
            &proof.proof_signing_preimage(),
            proof.proof_signature(),
            key,
        )
    }

    /// I-43 rule 4b: no fact block for `(c, s)` in the window ending at `tip`
    /// (`W` entries). A RAM walk over the cached equivocator; one read per
    /// fact block naming `c`, for its proof's sequence. `Err` on a failed read.
    #[inline(never)]
    pub(super) fn fact_unique(&self, tip: u32, w: u32, c: u32, s: u32) -> Result<bool, ()> {
        let mut cur = tip;
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        for _ in 0..w {
            let Some(entry) = self.blocks.get(cur) else {
                return Ok(true);
            };
            if entry.equivocator_filter() == Some(c as u16) {
                let view = self.view_retained(cur, &mut buf).ok_or(())?;
                if TwinFactView::from_payload(view.payload())
                    .is_some_and(|p| p.creator() == c && p.sequence() == s)
                {
                    return Ok(false);
                }
            }
            cur = entry.parent_ref();
        }
        Ok(true)
    }

    /// I-43 rule 6 (DEC-277, DEC-278): whether the proof's carried subgroup is
    /// round `k`'s ([`Self::twin_subgroup`]); the comparison only, so the
    /// builder and the check cannot drift (Story 8.6 AC10). Its own frame:
    /// the computed list.
    #[inline(never)]
    fn fact_subgroup_holds(
        &mut self,
        tip: u32,
        proof: &TwinFactView<'_>,
        k: u32,
        w: u32,
        required_support: u8,
        projection: &Projection,
    ) -> Result<bool, ()> {
        let mut members = [0u32; MAX_SUBGROUP];
        let m = self.twin_subgroup(
            tip,
            (proof.sequence(), proof.creator(), k),
            w,
            required_support,
            projection,
            &mut members,
        )?;
        Ok(usize::from(proof.m()) == m
            && members[..m]
                .iter()
                .enumerate()
                .all(|(i, &n)| proof.member(i) == Some(n)))
    }

    /// The twin round `k`'s ranked subgroup for the conflict `(c, s)` on the
    /// branch ending at `tip` (DEC-277 (c), DEC-278): `A` at `P` without `c`,
    /// ranked under the twin seed `(s, currency(P), c, k)`, into `out`; its
    /// `m`. The one definition the I-43 check compares with and the fact-block
    /// builder writes (Story 8.6 AC10). In Ready and on the walk `A` at `P` is
    /// the counter corrected exactly, per node: `rest(n) = count(n)`, minus
    /// each active block of `n` in `[s, tip]` (they leave), plus each block of
    /// `n` in `[s − W, tail − 1]` (they left the counter since `P` and return);
    /// `n` is in `A` at `P` iff `rest(n) > 0`. At most `2(H − 1)` header reads,
    /// all retained (`tip < s + H − 1`). The FR3 pass has no counter, so it
    /// builds one over the window at `P` and leaves it invalid again. Its own
    /// frame: the per-node `rest`.
    ///
    /// This is the general form of the correction; the deviation's
    /// (`parent_set_correction`, Story 6.7) is its special case, where every
    /// leaving block is one creator's, so it needs no per-node array (kept
    /// separate, since the array on the deviation paths would pass
    /// `bls-min-sig`'s Core 1 reservation).
    #[inline(never)]
    pub(super) fn twin_subgroup(
        &mut self,
        tip: u32,
        (s, c, k): (u32, u32, u32),
        w: u32,
        required_support: u8,
        projection: &Projection,
        out: &mut [u32; MAX_SUBGROUP],
    ) -> Result<usize, ()> {
        let parent = s.checked_sub(1).ok_or(())?;
        let p_idx = self.ancestor_at(tip, parent).ok().flatten().ok_or(())?;
        // Story 7.6 (DEC-386): the round seed's currency after `P`, walked
        // down from the step's tip before the pass's set is built.
        let currency = self
            .circulating_currency_at(tip, p_idx, projection.complete)
            .ok_or(())?;
        let in_pass = projection.counter_tail == u32::MAX;
        if in_pass {
            self.build_active_set_over(p_idx, s.saturating_sub(w), false);
        }
        if !self.active_set.is_valid() {
            return Err(());
        }
        let mut rest = [0u16; MAX_NODES];
        for (n, slot) in rest.iter_mut().enumerate() {
            *slot = self.active_set.count_of(n as u32);
        }
        if !in_pass {
            let tip_seq = self.blocks.get(tip).ok_or(())?.sequence();
            for sequence in s..=tip_seq {
                let creator = self.creator_at(tip, sequence)? as usize;
                let slot = rest.get_mut(creator).ok_or(())?;
                *slot = slot.checked_sub(1).ok_or(())?;
            }
            if let Some(last) = projection.counter_tail.checked_sub(1) {
                for sequence in s.saturating_sub(w)..=last {
                    let creator = self.creator_at(tip, sequence)? as usize;
                    let slot = rest.get_mut(creator).ok_or(())?;
                    *slot = slot.checked_add(1).ok_or(())?;
                }
            }
        }
        let member = |n: u32| n != c && rest.get(n as usize).is_some_and(|&r| r > 0);
        let seed = twin_seed(s, currency, c, k);
        let m = self.rank_members(member, &seed, required_support, out);
        if in_pass {
            self.active_set.invalidate();
        }
        Ok(m.unwrap_or(0))
    }

    /// The creator of the active-walk ancestor of `tip` at `sequence`, by one
    /// header read; `Err` when it is not held or not readable.
    fn creator_at(&self, tip: u32, sequence: u32) -> Result<u32, ()> {
        let idx = self.ancestor_at(tip, sequence).ok().flatten().ok_or(())?;
        self.header_at(idx).map(|(creator, _)| creator).ok_or(())
    }

    /// Story 6.13 AC5 (FR12, DEC-277) — the twin round's support for the
    /// admitted round-opening twin fact block at `fact_idx`: its parent on the
    /// local active chain (so a late twin's side, which no majority stands on,
    /// gathers nothing), its creator signature verified, above the support
    /// floor, its carried subgroup holding the local node. A retry (a
    /// deviation-form fact block, a sibling of the first opener) needs grace
    /// admission, as any deviation. One support per round:
    /// the ring entry `(c, s, k)` (DEC-283). No support once an active approval
    /// closes a round of the same `(c, s, P)`. The signed content is the
    /// deviation's, with the fact block's creator as proposer.
    pub(super) fn evaluate_twin_support(
        &mut self,
        fact_idx: u32,
        fact_creator: u32,
        fact_first_voted: u32,
        grace: GraceCheck,
    ) -> Option<SupportMessage> {
        let fact = self.blocks.get(fact_idx)?;
        if !fact.is_signature_verified() {
            return None;
        }
        let (f, fact_hash, fact_parent) = (fact.sequence(), *fact.hash(), fact.parent_ref());
        let parent = self.blocks.get(fact_parent)?;
        if !parent.is_on_active_chain() || parent.sequence().checked_add(1) != Some(f) {
            return None;
        }
        if fact_creator != fact_first_voted && !self.grace_admitted(fact_creator, grace) {
            return None;
        }
        let round = self.twin_round_of(fact_idx)?;
        if round.s <= self.non_conflict.floor()
            || !round.local_member
            || self
                .non_conflict
                .holds(RING_KIND_TWIN, round.c, round.s, round.k)
            || self.holds_twin_approval(round.c, round.s, &round.parent_hash) != Some(false)
            || !self
                .non_conflict
                .insert(RING_KIND_TWIN, round.c, round.s, round.k)
        {
            return None;
        }
        let bytes = support_message_bytes(fact_creator, f, &fact_hash);
        let support_signature = self.sign_support(&bytes);
        let local = self.local_node_id;
        let dedupe_key = self.support_dedupe.key(&support_body_tail(
            local,
            fact_creator,
            &fact_hash,
            &support_signature,
        ));
        if !self.support_dedupe.contains(f, dedupe_key, local) {
            self.support_dedupe.insert(f, dedupe_key, local);
        }
        Some(SupportMessage {
            supporter_node_id: local,
            proposer_node_id: fact_creator,
            deviation_sequence: f,
            deviation_block_hash: fact_hash,
            support_signature,
        })
    }

    /// The ring key `(c, s, k)` of the round the round-opening twin fact
    /// block at `idx` opens; `None` for a penalty-only block or a failed read.
    pub(super) fn twin_round_key(&self, idx: u32) -> Option<(u32, u32, u32)> {
        self.twin_round_of(idx)
            .map(|round| (round.c, round.s, round.k))
    }

    /// The round a round-opening twin fact block at `idx` opens: its `c`, `s`,
    /// `k` and parent hash, and whether the local node is a member. `None` for
    /// a penalty-only block or a failed read. Its own frame.
    #[inline(never)]
    fn twin_round_of(&self, idx: u32) -> Option<TwinRound> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self.view_retained(idx, &mut buf)?;
        let proof = TwinFactView::from_payload(view.payload())?;
        let k = proof.round()?;
        let local = self.local_node_id;
        let mut parent_hash = [0u8; HASH_SIZE];
        parent_hash.copy_from_slice(proof.parent_hash());
        Some(TwinRound {
            c: proof.creator(),
            s: proof.sequence(),
            k,
            parent_hash,
            local_member: (0..usize::from(proof.m())).any(|i| proof.member(i) == Some(local)),
        })
    }

    /// FR26 on the active chain for a twin round's support (Story 6.13 AC5):
    /// `p` is the round-opening block `e_idx`; the signed proposer is its
    /// creator, no approval evidence lies above it, and the supporter is in
    /// its carried subgroup. A failed read defers the membership check, as
    /// (iv-b) is deferred.
    pub(super) fn on_chain_twin_support_holds(
        &self,
        e_idx: u32,
        p: u32,
        supporter: u32,
        proposer: u32,
    ) -> bool {
        let Some(s_head) = self
            .blocks
            .get(self.active_chain_head_idx)
            .map(BlockEntry::sequence)
        else {
            return true;
        };
        if self.active_above(e_idx, s_head - p + 1) == AboveP::Evidence {
            return false;
        }
        self.twin_member(e_idx, supporter, proposer).unwrap_or(true)
    }

    /// Whether `node` is in the carried subgroup of the round-opening fact
    /// block at `idx` and `proposer` is its creator; `None` on a failed read.
    /// Its own frame.
    #[inline(never)]
    pub(super) fn twin_member(&self, idx: u32, node: u32, proposer: u32) -> Option<bool> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self.view_retained(idx, &mut buf)?;
        let proof = TwinFactView::from_payload(view.payload())?;
        Some(
            view.creator() == proposer
                && (0..usize::from(proof.m())).any(|i| proof.member(i) == Some(node)),
        )
    }

    /// The twin round's stop (Story 6.13 AC5): whether an active approval
    /// evidence closes a run opened by a fact block for `(c, s, P)`. Only an
    /// active approval counts — it passed Tier 3 — as for the deviation's stop
    /// (DEC-260); an unvalidated side approval must not silence a round (code
    /// review P4). A RAM scan for active type-4 entries, then reads for each;
    /// `None` on a failed read (the conservative side: no support).
    pub(super) fn holds_twin_approval(
        &self,
        c: u32,
        s: u32,
        parent_hash: &[u8; HASH_SIZE],
    ) -> Option<bool> {
        let mut failed = false;
        for idx in 0..MAX_BLOCKS as u32 {
            let Some(entry) = self.blocks.get(idx) else {
                continue;
            };
            if entry.payload_type() != PAYLOAD_TYPE_APPROVAL
                || entry.sequence() <= s
                || !entry.is_on_active_chain()
            {
                continue;
            }
            let opener = match self.evidence_deviation(idx) {
                Some(Some(f)) => self.ancestor_at(idx, f).ok().flatten(),
                Some(None) => None,
                None => {
                    failed = true;
                    None
                }
            };
            let Some(opener) = opener else {
                continue;
            };
            if self
                .blocks
                .get(opener)
                .and_then(BlockEntry::equivocator_filter)
                != Some(c as u16)
            {
                continue;
            }
            match self.fact_sequence(opener) {
                Some((creator, seq, parent, _))
                    if creator == c && seq == s && parent == *parent_hash =>
                {
                    return Some(true);
                }
                Some(_) => {}
                None => failed = true,
            }
        }
        (!failed).then_some(false)
    }

    /// The proof's creator, sequence and parent hash of the twin fact block
    /// at `idx`, and whether it opens a round (`m ≥ 1`); `None` on a failed
    /// read or a payload that does not frame. Its own frame.
    #[inline(never)]
    fn fact_sequence(&self, idx: u32) -> Option<(u32, u32, [u8; HASH_SIZE], bool)> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self.view_retained(idx, &mut buf)?;
        let proof = TwinFactView::from_payload(view.payload())?;
        let mut parent = [0u8; HASH_SIZE];
        parent.copy_from_slice(proof.parent_hash());
        Some((proof.creator(), proof.sequence(), parent, proof.m() > 0))
    }

    /// Story 6.13 AC7, DEC-474: whether the candidate segment above
    /// `twin_sequence`, from `head` down, carries an approval evidence that
    /// closes a round opened by a twin fact block for the conflict of the
    /// active twin `y` — the proof's creator `c` (the twins' shared one), its
    /// sequence `twin_sequence` and its parent hash (the common ancestor's),
    /// whichever twin of `(c, s, P)` the proof is (with three or more twins
    /// the approved side proves one of them). A RAM walk over the cached
    /// payload type; reads only for approval entries and their openers, and
    /// `y`'s creator once, when an opener is found. A failed read is no
    /// approval, so the hold stays. No approval state is kept: the
    /// candidate's own blocks say it.
    pub(super) fn approved_against(&self, head: u32, twin_sequence: u32, y: u32) -> bool {
        let Some(parent_hash) = self
            .blocks
            .get(y)
            .and_then(|entry| self.blocks.get(entry.parent_ref()))
            .map(|parent| *parent.hash())
        else {
            return false;
        };
        let mut creator = None;
        let mut cur = head;
        while let Some(entry) = self.blocks.get(cur) {
            if entry.sequence() <= twin_sequence {
                break;
            }
            if entry.payload_type() == PAYLOAD_TYPE_APPROVAL
                && let Some(Some(f)) = self.evidence_deviation(cur)
                && f > twin_sequence
                && let Ok(Some(opener)) = self.ancestor_at(cur, f)
                && self
                    .blocks
                    .get(opener)
                    .is_some_and(|e| e.payload_type() == PAYLOAD_TYPE_TWIN_FACT)
            {
                // `y`'s creator is read once; a failed read is no approval
                // for any opener (code review P10).
                let c = *creator.get_or_insert_with(|| self.header_at(y).map(|(c, _)| c));
                if let Some(c) = c
                    && self.fact_sequence(opener) == Some((c, twin_sequence, parent_hash, true))
                {
                    return true;
                }
            }
            cur = entry.parent_ref();
        }
        false
    }

    /// The ranked subgroup the round-opening twin fact block at `idx` carries,
    /// into `out` (Story 6.13 AC4, D11); its `m`, 0 for a penalty-only block;
    /// `None` on a failed read. Its own frame.
    #[inline(never)]
    pub(super) fn fact_members(&self, idx: u32, out: &mut [u32; MAX_SUBGROUP]) -> Option<usize> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self.view_retained(idx, &mut buf)?;
        let proof = TwinFactView::from_payload(view.payload())?;
        let m = usize::from(proof.m());
        for (i, slot) in out.iter_mut().enumerate().take(m) {
            *slot = proof.member(i)?;
        }
        Some(m)
    }

    /// Whether the held block at `idx` is a twin fact block opening a round,
    /// for the support intake: `true` also on a failed read (the round's arm
    /// then defers its membership read, as (iv-b) is deferred).
    pub(super) fn is_twin_round(&self, idx: u32) -> bool {
        self.blocks
            .get(idx)
            .is_some_and(|entry| entry.payload_type() == PAYLOAD_TYPE_TWIN_FACT)
            && self.opens_round_at(idx) != Ok(false)
    }

    /// Whether the held twin fact block at `idx` opens a round (`m ≥ 1`, Story
    /// 6.13 T2); `Err` on a failed read. Its own read buffer.
    #[inline(never)]
    pub(super) fn opens_round_at(&self, idx: u32) -> Result<bool, ()> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self.view_retained(idx, &mut buf).ok_or(())?;
        Ok(TwinFactView::from_payload(view.payload()).is_some_and(|proof| proof.m() > 0))
    }
}
