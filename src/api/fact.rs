//! The twin fact block (FR70–FR72, Story 6.13): the FR72 credit drop the vote
//! step reads, and the block's Tier-3 check (I-43).

use super::*;
use core::cell::Cell;
use moonblokz_chain_types::calculate_hash;

/// An operation of the storage, for its record.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Op {
    Read,
    Save,
    Mark,
    ReadMark,
    ControlRead,
    ControlWrite,
}

impl Op {
    fn word(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Save => "save",
            Self::Mark => "mark",
            Self::ReadMark => "read-mark",
            Self::ControlRead => "control-read",
            Self::ControlWrite => "control-write",
        }
    }

    fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// What the slots of the storage did wrong.
#[cfg_attr(test, derive(PartialEq))]
pub(super) struct SlotFaults {
    /// The first corrupt or empty slot a read met, until the end of the call
    /// releases it (DEC-584, DEC-616), else [`NONE_REF`].
    pub(super) corrupt: Cell<u32>,
    /// The slot of the last storage error written, and the operations that
    /// fail there, a bit for each (DEC-645).
    told: Note<Cell<(u32, u8)>>,
}

impl SlotFaults {
    pub(super) fn new() -> Self {
        Self {
            corrupt: Cell::new(NONE_REF),
            told: Note::new(|| Cell::new((NONE_REF, 0))),
        }
    }

    /// Record 31, once until the operation works again or another one fails.
    /// `slot` is [`NONE_REF`] for the control plane.
    #[inline(always)]
    pub(super) fn tell<T>(&self, slot: u32, op: Op, done: &Result<T, StorageError>) {
        if !logging::ON {
            return;
        }
        match done {
            Ok(_) => {
                if let Some(told) = self.told.value()
                    && told.get().0 == slot
                {
                    told.set((slot, told.get().1 & !op.bit()));
                }
            }
            Err(err) => self.tell_error(slot, op, err),
        }
    }

    /// Apart, because it stands under every read.
    #[cold]
    #[inline(never)]
    fn tell_error(&self, slot: u32, op: Op, err: &StorageError) {
        let Some(told) = self.told.value() else {
            return;
        };
        let (last, failing) = told.get();
        let failing = if last == slot { failing } else { 0 };
        told.set((slot, failing | op.bit()));
        if failing & op.bit() == 0 {
            record!(
                error,
                "storage-error slot={} op={} kind={}",
                logging::OrNone((slot != NONE_REF).then_some(slot)),
                op.word(),
                logging::why(err)
            );
        }
    }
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
pub(super) const fn ids_exceed_filter(max_nodes: usize) -> bool {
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
    faults: &'a SlotFaults,
    parent: u32,
    /// `H`, or 0 when no fact block lies in the range (the fast path: one
    /// walk at construction, then every answer is "no").
    h: u32,
    fault: Cell<bool>,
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
    faults: &'a SlotFaults,
    h: Option<u32>,
    idx: u32,
) -> CreditDrop<'a, S, MAX_BLOCKS, MAX_NODES, B> {
    let parent = blocks.get(idx).map_or(NONE_REF, |entry| entry.parent_ref());
    CreditDrop::new(blocks, storage, faults, parent, h)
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
        faults: &'a SlotFaults,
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
            faults,
            parent,
            h: if any { h } else { 0 },
            fault: Cell::new(false),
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
                match fact_creator(self.blocks, self.storage, self.faults, cur) {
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

/// Whether the read says that the slot's content is lost.
pub(super) fn is_lost(err: &StorageError) -> bool {
    matches!(
        err,
        StorageError::IntegrityFailure | StorageError::BlockAbsent
    )
}

/// One read of slot `idx` that notes it in `corrupt` when its content is lost
/// and none is noted yet (`Blockchain::read_slot`, for a reader that borrows
/// the block table beside the vote engine). Lost is a failed integrity check,
/// or a slot that reads as empty: a flash page whose erase took and whose
/// program did not, which the driver does not report (DEC-616). An I/O error
/// can pass and notes nothing.
pub(super) fn read_noting<S: StorageTrait>(
    storage: &S,
    faults: &SlotFaults,
    idx: u32,
    buf: &mut [u8; MAX_BLOCK_SIZE],
) -> Result<bool, StorageError> {
    let read = storage.read_block_into(idx, buf);
    if read.as_ref().is_err_and(is_lost) {
        if faults.corrupt.get() == NONE_REF {
            faults.corrupt.set(idx);
        }
    } else {
        faults.tell(idx, Op::Read, &read);
    }
    read
}

/// The equivocator the held twin fact block at `idx` names, read from its
/// proof; `None` on a failed read. Its own frame, reached only where node ids
/// can exceed the filter.
#[inline(never)]
fn fact_creator<S: StorageTrait, const MAX_BLOCKS: usize, const B: usize>(
    blocks: &BlockTable<MAX_BLOCKS, B>,
    storage: &S,
    faults: &SlotFaults,
    idx: u32,
) -> Option<u32> {
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    read_noting(storage, faults, idx, &mut buf).ok()?;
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
    /// Story 6.13 AC3 (FR71 I-43; DEC-278, DEC-279, DEC-503, DEC-504) — the
    /// Tier-3 check of the twin fact block `view` at `idx`, whose parent (the
    /// tip) is the block the vote engine stands at. With `s` and `c` the proof
    /// header's sequence and creator, `P` the twins' parent and `f` the
    /// block's own sequence:
    ///
    /// 1. the branch's own twin at `s` has creator `c` and parent `P`;
    /// 2. the proof differs from that twin (header bytes or payload hash);
    /// 3. the proof's FR70 signature verifies under `c`'s key;
    /// 4. `s ≥ S_tail` at the block, and no other fact block for `(c, s)` lies
    ///    in the parent's window;
    /// 7. the snapshot is `c`'s vote after the block's interest step.
    ///
    /// The block is evidence for the FR72 penalty only (DEC-503): it carries
    /// no round, so 8.6's rules 5 and 6 are gone (the numbers kept). In a
    /// window-anchored FR3 pass with earliest block `a` a rule is checked
    /// only where its inputs lie in the segment (rule 1 at `s ≥ a`, 3 with
    /// `c` seeded, 7 with `c`'s vote seeded); elsewhere it is trusted, as
    /// DEC-262 trusts an approval evidence block. Rule 4a is arithmetic,
    /// always exact; rule 4b walks the held part of the window, so its part
    /// below `a` is trusted. A local fault is never evidence.
    ///
    /// `c`'s key is read at the tip, not at `P`: it never changes once
    /// registered, so it is `P`'s (code review P10).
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
        let w = configuration.active_chain_length();
        let (f, s, c) = (view.sequence(), proof.sequence(), proof.creator());
        let trusted_zone = projection.counter_tail == u32::MAX && !projection.complete;
        let tip = self
            .blocks
            .get(idx)
            .map_or(NONE_REF, |entry| entry.parent_ref());

        // 4a. Pure arithmetic first.
        if u64::from(s) + u64::from(w) <= u64::from(f) {
            return Err(invalid(ValidationReason::TwinFactWindow));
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
}
