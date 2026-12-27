//! FR9 Tier 1 admission and `receive_block`, the block-intake entry point
//! (Stories 4.2, 4.4).

use super::eviction::Eviction;
use super::grace::GraceCheck;
use super::pacing::HeldVotes;
use super::*;
use crate::logging::{OrNone, Why};

/// Where a block entering [`Blockchain::admit_resolved`] comes from (Story
/// 8.4).
#[derive(Clone, Copy)]
enum Source {
    /// Received: `pace_now` is the root's clock when FR9 pacing applies
    /// (`None` for the fixtures' clockless admission).
    Inbound { pace_now: Option<u64> },
    /// Built by the local node: never paced; its own approval evidence skips
    /// the aggregate verification (D7, DEC-460), and as a side block carries
    /// bit 6 for the switch replay (code review RD2).
    Own,
}

/// A block [`Blockchain::admit_resolved`] stored.
pub(crate) struct Admitted {
    pub(crate) idx: u32,
    /// The FR9 wait of a held block.
    pub(crate) wait: Option<u64>,
    /// The fault of this node that kept the block from being judged.
    pub(crate) fault: Note<Option<Why>>,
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
    /// FR9 Tier 1 admission (Story 4.2). Runs the full Tier 1 gating check set
    /// over `block`; on pass, persists the block through the storage seam and
    /// inserts it into the block-tree at [`BlockStatus::Stored`], returning its
    /// storage/tree index. On any exact-evidence failure the block is neither
    /// persisted nor inserted, and the failing [`Tier1Failure`] is returned.
    ///
    /// This is the internal entry point Story 4.3's `receive_block` intake
    /// surface calls; it deliberately stops at "Tier 1 verdict + Stored
    /// admission." The single-outcome `ReceiveBlockOutcome` mapping, the
    /// collecting-vs-ready FR60 window logic, the FR11 duplicate-classification
    /// *outcome*, and the FR17 chain-config silent-discard are Story 4.3.
    ///
    /// **The caller owns FR11 de-duplication.** `classify_block` runs the
    /// authoritative `(sequence, hash)` check and classifies a known block as
    /// `DuplicateKnown` *before* calling `admit_inbound`, so admission never sees
    /// a duplicate and never re-hashes or re-scans the tree for one — the
    /// dominant mesh-rebroadcast re-arrival is filtered off the crypto path by
    /// the dispatcher, not by a second guard here (no redundant self-defense;
    /// no signature-verification cache needed). `hash` is the already-computed
    /// `block.hash()`, threaded in so it is computed exactly once per receive.
    ///
    /// **Collecting-state invariant (AC4):** every admitted block is `Stored`
    /// — no Connected/Active is assigned, because no active chain exists and no
    /// promotion driver runs in Epic 4.
    ///
    /// **Storage-first ordering:** the block is saved to durable storage at the
    /// slot [`BlockTable::next_free_index`] returns *before* the tree is
    /// mutated, so a storage failure leaves the tree untouched (there is no
    /// deletion path to roll back a tree insert until Story 4.4). The entry is
    /// then written at that same slot via [`BlockTable::insert_at`] — no
    /// second free-slot scan.
    ///
    /// **Parent linkage + FR19 chain_heads (Story 4.4):** the block's parent is
    /// resolved via `blocks.find_parent(previous_hash, sequence)` (the parent's
    /// sequence is `sequence − 1`, so no find-by-hash-alone is needed) and the
    /// entry is inserted with that `parent_ref` (or `NONE_REF` when unresolved).
    /// After insertion the chain_heads mutation events (i) new-block admission
    /// and (ii) tail-pointing parent admission run, tracking the tip and
    /// scheduling parent-recovery for a missing ancestor (a new Stored head's
    /// `last_request_timestamp` is `0`, so the next tick requests at once).
    ///
    /// **FR9 pacing (Story 8.4, DEC-443, DEC-455):** `now` is the root's clock;
    /// a Ready direct extension that meets the pacing conditions is held
    /// ([`Self::pace_wait`]) and the remaining wait is returned with the slot.
    pub(crate) fn admit_inbound(
        &mut self,
        block: &BlockView,
        hash: &[u8; 32],
        now: u64,
    ) -> Result<Admitted, AdmitError> {
        self.tier1_admit_at(block, hash, Some(now))
    }

    /// [`Self::admit_inbound`] without a clock: never paces. The test
    /// fixtures' admission (they build chains block by block).
    #[cfg(test)]
    pub(crate) fn tier1_admit(
        &mut self,
        block: &BlockView,
        hash: &[u8; 32],
    ) -> Result<u32, AdmitError> {
        self.tier1_admit_at(block, hash, None)
            .map(|admitted| admitted.idx)
    }

    fn tier1_admit_at(
        &mut self,
        block: &BlockView,
        hash: &[u8; 32],
        pace_now: Option<u64>,
    ) -> Result<Admitted, AdmitError> {
        // Single-genesis guard (Story 5.1, deferred from the Story-4.4 review).
        // There is structurally exactly one genesis anchor. A distinct `sequence
        // == 0` block (FR11 dedup already filtered an identical one upstream) that
        // arrives once the active chain is anchored is rejected as exact evidence
        // (FR16) — BEFORE any storage write — rather than admitted. Admitting it
        // would either reseat the anchor (the Story-4.4 defect this guard closes)
        // or, as a `parent.is_none()` orphan, create a `sequence == 0` Stored head
        // that emits a perpetual bogus parent-recovery request for a nonexistent
        // seq-0 parent (violating the `chain_heads` "tail-point never has sequence
        // 0" invariant). It needs no Tier 1 verdict, so it runs first: a block #0
        // arriving once an anchor is held costs no verification at all (DEC-270),
        // not even the proof of possession its registration carries.
        let is_block_zero = block.sequence() == 0;
        if is_block_zero && self.active_chain_head_idx != NONE_REF {
            return Err(AdmitError::Rejected(Tier1Failure::DuplicateGenesis));
        }

        self.tier1_gate_enforceable(block)?;

        // DEC-270 (Story 6.10): the first block #0 — `tier1_gate` has pinned its
        // FR54 shape, so its creator is node #0 — must carry the trust anchor's
        // signature before it takes the single anchor slot, in every phase; a
        // forged one would otherwise lock the real genesis out with
        // `DuplicateGenesis` until the FR3 pass condemned it. A pass is marked
        // below, so the per-block step does not verify it again (DEC-157).
        if is_block_zero && self.verify_block_creator_signature(block) != Some(true) {
            return Err(AdmitError::Rejected(Tier1Failure::CreatorSignatureInvalid));
        }

        // FR19 parent resolution (Story 4.4), a pure RAM lookup. Resolved here,
        // ahead of the signature check that needs it (Story 6.4 D3).
        // `previous_hash()` is a 32-byte slice; convert to the array key.
        // Genesis (`sequence == 0`) has no parent.
        let prev_hash: [u8; 32] = block.previous_hash().try_into().unwrap_or([0; 32]);
        let parent = self.blocks.find_parent(&prev_hash, block.sequence());

        // FR9 Tier 1 case (2) (Story 6.2 D6, DEC-157): in Ready, the creator
        // signature is exact evidence, before anything is written, whenever the
        // creator's key is the same on every branch that can connect. A pass
        // marks the entry, so the per-block step never verifies it again.
        //
        // Story 6.4 D3: a block whose parent is a flagged active-chain block has
        // the active chain up to its parent as its own ancestry, so a key seeded
        // at or below the parent is this block's own branch key. The bound is
        // then the parent's sequence instead of the tail's — never below it
        // (`p − 1 ≥ S_head − H ≥ S_tail` for anything intake admits), so it
        // only ever verifies more. FR12 needs it: a deviating sibling must be
        // signature-verified to be endorsed, and a bad signature is exact
        // evidence here, before the write.
        //
        // DEC-598: a twin of an active block is verified too, wherever its
        // creator's seed source lies. The creator was seeded on the shared
        // prefix, or it could not have made the active block. The active block
        // is read for it: a corrupt slot is noted and released at the end of
        // the call (DEC-584). What intake cannot judge, DEC-608 settles later.
        let mut twin_of = None;
        let signature_verified = is_block_zero
            || (self.lifecycle_phase == LifecyclePhase::Ready
                && self
                    .blocks
                    .get(self.snake_chain_tail_idx)
                    .is_some_and(|tail| {
                        let parent_on_chain = parent
                            .and_then(|p| self.blocks.get(p))
                            .filter(|entry| entry.is_on_active_chain())
                            .map(|entry| entry.sequence());
                        let bound =
                            parent_on_chain.map_or(tail.sequence(), |seq| seq.max(tail.sequence()));
                        self.key_is_branch_independent(block.creator(), bound)
                            || parent_on_chain.is_some_and(|seq| {
                                let is_twin =
                                    self.active_creator_above(seq) == Some(block.creator());
                                twin_of = is_twin.then_some(seq + 1);
                                is_twin
                            })
                    })
                && match self.verify_block_creator_signature(block) {
                    Some(false) => {
                        self.record_twin_at_intake(false, block, twin_of);
                        return Err(AdmitError::Rejected(Tier1Failure::CreatorSignatureInvalid));
                    }
                    Some(true) => {
                        self.record_twin_at_intake(true, block, twin_of);
                        true
                    }
                    // No key verdict: nothing is judged or marked here.
                    None => false,
                });

        // Story 6.7 AC4 (D4): a block whose parent is held is judged against
        // the FR27 run rules now, before the write — they read only the block
        // and its ancestry. In Ready the direct extension's step and a side
        // block's Tier 2 check (a Connected or Active parent) judge them later
        // in this call; every other held parent (a Stored one in Ready, any
        // outside Ready) is judged here by the header walk. Rules 4 and 5 read
        // the configuration, so they wait for the lock (a tentative one may not
        // be the chain's; the FR3 pass judges them).
        let judged_later = self.lifecycle_phase == LifecyclePhase::Ready
            && parent.is_some_and(|q| {
                q == self.active_chain_head_idx
                    || self
                        .blocks
                        .get(q)
                        .is_some_and(|entry| entry.status() != BlockStatus::Stored)
            });
        if !judged_later && let Some(q) = parent {
            let h = if self.chain_config.is_durable_locked() {
                self.verification_horizon()
            } else {
                None
            };
            // An unreadable ancestry leaves rules 1–4 to a later judgement;
            // the slot rule reads the block alone.
            let verdict = match self.deviation_run_at(q) {
                Ok(run) => run_rules(block, run, h),
                Err(_) => slot_rule(block, h),
            };
            if let Err(reason) = verdict {
                return Err(AdmitError::Rejected(Tier1Failure::DeviationRun(reason)));
            }
        }

        self.admit_resolved(
            block,
            hash,
            parent,
            prev_hash,
            signature_verified,
            Source::Inbound { pace_now },
        )
    }

    /// The creator of the active block one above sequence `seq`; `None` above
    /// the head or on a failed read.
    fn active_creator_above(&self, seq: u32) -> Option<u32> {
        let head = self.active_chain_head_idx;
        let above = self.ancestor_at(head, seq.checked_add(1)?).ok()??;
        self.header_at(above).map(|(creator, _)| creator)
    }

    /// Record 24 for a received block that claims the creator of the active
    /// block at `active`, when intake read that creator.
    fn record_twin_at_intake(&self, valid: bool, block: &BlockView, active: Option<u32>) {
        let head = self.active_chain_head_idx;
        if logging::ON
            && let Some(Ok(Some(active))) = active.map(|seq| self.ancestor_at(head, seq))
        {
            let name = Some((block.sequence(), block.hash()));
            self.record_twin(valid, block.creator(), name, active);
        }
    }

    /// The Tier 1 gate under the enforceable limits (FR9: a tentative
    /// configuration must not reject).
    fn tier1_gate_enforceable(&self, block: &BlockView) -> Result<(), AdmitError> {
        tier1_gate(
            block,
            &self.node_zero_public_key,
            self.enforceable_block_size_limit(),
            self.enforceable_max_utxo_outputs(),
            self.enforceable_active_chain_length(),
            &self.crypto,
        )
        .map_err(AdmitError::Rejected)
    }

    /// Story 8.3 D4 (DEC-446): admits the block this node has just built on
    /// `parent` through the core every inbound block takes — Tier 1, then
    /// [`Self::admit_resolved`] (the slot, the entry, the head-extension step
    /// or a side block's Tier 2, the write, the commit, promotion,
    /// `chain_heads`). Only in Ready; `parent` is the active head, or for the
    /// approval evidence in DEC-200's sibling case the tip of the local
    /// node's own run (code review RD2), which makes it a side block. It skips what an inbound
    /// block needs and an own block does not: FR11's duplicate lookup (the
    /// block is new), the creator-signature verification (the creation root
    /// requires the local node's registered key to be its signing key, so
    /// the signature it just made is the one peers verify), the run rules (a
    /// head extension's step judges them) — and, at the root, support and
    /// FR13. `Ok(idx)` with the block promoted when `idx` is the active head
    /// afterwards; otherwise it stays Stored (`Extension::Local`), and the
    /// second value is that fault.
    pub(super) fn admit_created(
        &mut self,
        block: &BlockView,
        hash: &[u8; 32],
        parent: u32,
    ) -> Result<(u32, Note<Option<Why>>), AdmitError> {
        self.tier1_gate_enforceable(block)?;
        let prev_hash: [u8; 32] = block.previous_hash().try_into().unwrap_or([0; 32]);
        self.admit_resolved(block, hash, Some(parent), prev_hash, true, Source::Own)
            .map(|admitted| (admitted.idx, admitted.fault))
    }

    /// Record 6 for a block that was stored: where it stands now.
    pub(crate) fn record_stored(&self, block: &BlockView, hash: &[u8; 32], admitted: &Admitted) {
        if !logging::ON {
            return;
        }
        let fault = admitted.fault.get().flatten();
        let result = if admitted.wait.is_some() {
            "held"
        } else if fault.is_some() {
            "stored"
        } else if self.is_ready() && admitted.idx == self.active_chain_head_idx {
            "head"
        } else if block.sequence() == 0
            || self
                .blocks
                .get(admitted.idx)
                .is_some_and(|entry| entry.parent_ref() != NONE_REF)
        {
            "side"
        } else {
            "orphan"
        };
        self.record_block(block, Some(hash), result, OrNone(fault));
    }

    /// Record 6: what became of a received block. `hash` is computed here for a
    /// block that was not looked at.
    pub(crate) fn record_block(
        &self,
        block: &BlockView,
        hash: Option<&[u8; 32]>,
        result: &'static str,
        cause: impl core::fmt::Display,
    ) {
        record!(
            debug,
            "block block={} creator={} kind={} result={} cause={}",
            logging::name_of(
                block.sequence(),
                &hash.copied().unwrap_or_else(|| block.hash())
            ),
            block.creator(),
            block.payload_type(),
            result,
            cause
        );
    }

    /// The shared admission core (NFR5, DEC-019, DEC-446) of a block that
    /// passed its pre-checks, with its parent resolved: the slot, the FR8
    /// tentative load, the entry, the Ready head-extension step or a side
    /// block's Tier 2, the durable write, the commit, `chain_heads` and
    /// promotion. `signature_verified` marks the entry, so the per-block step
    /// does not verify the creator signature again. `source` says whether
    /// FR9 pacing may hold it and whether it is the node's own block (Story
    /// 8.4); the second value is the FR9 wait of a held block.
    fn admit_resolved(
        &mut self,
        block: &BlockView,
        hash: &[u8; 32],
        parent: Option<u32>,
        prev_hash: [u8; 32],
        signature_verified: bool,
        source: Source,
    ) -> Result<Admitted, AdmitError> {
        let (pace_now, own) = match source {
            Source::Inbound { pace_now } => (pace_now, false),
            Source::Own => (None, true),
        };
        // Room first (FR57, Story 9.6). A refused block changes nothing. An
        // eviction for a slot runs now, before the slot is taken and before the
        // tentative configuration is looked at, which it can discard; one only
        // for a `chain_heads` entry waits until the block is judged and saved.
        let eviction = self.plan_eviction(hash, block.sequence(), parent)?;
        if let Eviction::BeforeSlot(victim) = eviction {
            self.evict(victim, logging::name_of(block.sequence(), hash));
        }
        // Peek the slot; the entry and the durable write both land there
        // (`persist` reconstructs the owned `Block` the storage seam takes).
        let idx = self.blocks.next_free_index().ok_or(AdmitError::TableFull)?;

        // FR8 tentative load (Story 5.9, AC2). The **first** chain-config block
        // whose FR7 content-signature verified — `tier1_gate` above owns that,
        // so passing it is a precondition here — and whose content the
        // configuration module accepts is loaded tentatively, and is then
        // retained like any other admitted block.
        //
        // **Only the first, and only when nothing is held.** `active_configuration()`
        // answers `Some` for a tentative *and* for a durable configuration, which
        // is exactly the guard FR8 asks for in both directions: a later config
        // block arriving while Collecting "shall be stored in the block-tree
        // subject to FR16 and shall not override the tentative configuration",
        // and a config block arriving after the lock is either a faithful replay
        // (admitted, nothing to load) or a mismatch the FR17 gate already
        // discarded before this function ran.
        //
        // **Placement — after every other fallible pre-storage step, before the
        // durable write.** FR8 requires that a refused content leaves the block
        // out of durable storage *and* no configuration loaded. `load_tentative`
        // gives the second half for free: the module runs its whole acceptance
        // pass before it retains anything, so a refusal leaves its state exactly
        // as it was (Story 5.7). The first half is this ordering — nothing is
        // written yet, so the `?` below is a complete rollback. Sitting *after*
        // the slot peek and the `Block` reconstruction means the only fallible
        // step left is the durable write itself, which is the single place that
        // has to undo the load.
        //
        // Ordering is load-then-check (FR56): only the configuration module
        // parses content, so the three structural bounds cannot be evaluated
        // before the load. This surfaces the module's refusal as exact evidence
        // of invalidity (FR16) — never as a silent discard, which would make a
        // node with a smaller build look like a node seeing a bad chain.
        let is_chain_config = block.payload_type() == PAYLOAD_TYPE_CHAIN_CONFIG;
        let loads_tentative = is_chain_config && self.chain_config.active_configuration().is_none();
        if loads_tentative {
            self.chain_config
                .load_tentative(block.payload())
                .map_err(|err| {
                    AdmitError::Rejected(Tier1Failure::ChainConfigContentRejected(err))
                })?;
        } else if is_chain_config {
            // PRD FR8 states of each structural bound that a violating chain-config
            // "is exact evidence of invalidity per FR16 and **shall not enter
            // durable storage**" — unconditionally, not only for the block that
            // happens to load. Evaluating only the loading block would let a
            // structurally illegal configuration occupy a slot in a bounded table,
            // and would make whether a block is stored depend on arrival order
            // (AC9).
            //
            // `accept_content` is the configuration module's own acceptance pass,
            // exported as a pure function, so FR56 still holds: the blockchain does
            // not parse configuration content, it asks the module. Nothing is
            // loaded here — a configuration is already held and FR8 forbids
            // overriding it; this only decides whether the block is worth keeping.
            moonblokz_configuration::accept_content(block.payload(), Self::BUILD_LIMITS).map_err(
                |err| AdmitError::Rejected(Tier1Failure::ChainConfigContentRejected(err)),
            )?;
        }

        // FR19 bootstrap (AC7): a genesis block (sequence 0, no parent) anchors
        // the active chain — mark it on-chain and record it as the active head so
        // event (i) classifies its head Connected. The single-genesis guard above
        // already rejected any seq-0 block once an anchor exists, so this only ever
        // fires for the *first* genesis (`active_chain_head_idx == NONE_REF`).
        let is_genesis = block.sequence() == 0 && parent.is_none();

        let mut entry = BlockEntry::new(*hash, parent.unwrap_or(NONE_REF), block.sequence());
        entry.set_status(BlockStatus::Stored);
        entry.set_len(block.len() as u32); // exact length for the FR6 byte-exact checks (Story 5.4)
        entry.set_payload(block); // the type for the FR3 floor scan (Story 5.4 review); the equivocator (Story 6.13)
        if signature_verified {
            entry.set_signature_verified();
        }
        if is_genesis {
            entry.set_on_active_chain(true);
        }
        // The entry takes its slot before the durable write and leaves it again
        // on any refusal below, so a refused block leaves the tree as it was.
        // The per-block step needs it there: the UTXO resolver walks from it
        // and the commit tail sets its bits.
        self.blocks.insert_at(idx, entry);
        // DEC-538's recorded run tip names a slot; a refilled slot holds
        // another block, so the classification no longer names it (Story 9.3
        // review P1). The one production insertion point, so the clear lives
        // here rather than at every path that frees a slot; an own emission
        // records its block again after this admission.
        if idx == self.run_obligation_tip {
            self.run_obligation = None;
            self.run_obligation_tip = NONE_REF;
        }
        // The same for the slot noted as corrupt (DEC-584): this call can have
        // read, evicted and refilled it, and its new block is good.
        if idx == self.slot_faults.corrupt.get() {
            self.slot_faults.corrupt.set(NONE_REF);
        }

        // Story 6.0 AC3 (D2): in Ready, a direct extension of the active head
        // is judged now, against the head's derived state — its verdict is
        // final, so a failing one is never stored.
        //
        // Story 8.4 D2 (DEC-455): FR9 pacing comes after the step. A block
        // that meets the pacing conditions and is valid has its effects
        // inverted and is held Stored with its signatures accepted (bit 6 and
        // the DEC-420 flag), so the release repeats only the non-signature
        // work; one whose step failed locally is held too (no early relay),
        // without the mark, and is judged in full at the release.
        let mut extension = None;
        let mut held = None;
        let mut held_valid = false;
        let mut fault = Note::new(|| None);
        if self.lifecycle_phase == LifecyclePhase::Ready
            && self.active_chain_head_idx != NONE_REF
            && parent == Some(self.active_chain_head_idx)
        {
            let wait = pace_now.and_then(|now| self.pace_wait(block, now));
            match self.judge_head_extension(block, idx, self.snake_chain_tail_idx, own) {
                Extension::Valid { derivation, .. } if wait.is_some() => {
                    let votes = self.judge_held_votes(block, idx, &derivation);
                    self.invert_transactions(block, idx, usize::MAX);
                    match votes {
                        HeldVotes::Valid => held_valid = true,
                        HeldVotes::Local(err) => fault = fault_of(&err),
                        HeldVotes::Invalid(err) => {
                            self.blocks.delete(idx);
                            return Err(AdmitError::InvalidExtension(err));
                        }
                    }
                    held = wait;
                }
                Extension::Valid {
                    advance,
                    derivation,
                } => extension = Some((advance, derivation)),
                Extension::Invalid(err) => {
                    self.blocks.delete(idx);
                    return Err(AdmitError::InvalidExtension(err));
                }
                // No evidence (FR16): the block is admitted as Stored and the
                // continuation retries it at a later admission — or, held,
                // the release.
                Extension::Local(err) => {
                    fault = fault_of(&err);
                    held = wait;
                }
            }
        }

        // Story 6.1 D4: in Ready, a block whose parent is Connected or Active
        // but not the head already reaches the active chain, so its Tier 2
        // verdict is final now — check first, then write (DEC-019). Only Tier
        // 2: its Tier 3 is the chain switch's (6.3).
        let mut side_judged = false;
        if let Some(p) = parent
            && self.lifecycle_phase == LifecyclePhase::Ready
            && p != self.active_chain_head_idx
            && self
                .blocks
                .get(p)
                .is_some_and(|entry| entry.status() != BlockStatus::Stored)
        {
            match self.tier2_check(block, idx, p) {
                Ok(()) => side_judged = true,
                Err(err) if is_evidence(&err) => {
                    self.blocks.delete(idx);
                    return Err(AdmitError::InvalidExtension(err));
                }
                // No evidence (FR16): stored as Stored; the side-branch
                // driver judges it again.
                Err(err) => fault = fault_of(&err),
            }
        }

        // The signatures-accepted flag goes into the block's own write, and only
        // with a known verdict (DEC-420): set exactly for a Ready direct extension
        // judged `Extension::Valid`; a Collecting, orphan, `Local` or side block
        // is stored clear and is verified in full by the next FR3 pass. The one
        // side block set is the local node's own evidence, whose aggregate it
        // built from supports it verified (code review RD2, D7): a switch
        // replay skips its evidence check.
        let own_side = own && side_judged;
        if let Err(failure) =
            self.persist(idx, block, extension.is_some() || held_valid || own_side)
        {
            // The durable write is the one step after the load that can still
            // fail. Undo the load rather than keep a configuration whose block
            // was never persisted: on the next boot the block is not there, so a
            // node that kept it would be deriving from a configuration it can no
            // longer justify (and FR49 replay could not reproduce).
            if loads_tentative {
                self.chain_config.discard_tentative();
            }
            // A judged extension is not blamed: its effects are inverted (D1).
            if extension.is_some() {
                self.invert_transactions(block, idx, usize::MAX);
            }
            self.blocks.delete(idx);
            return Err(AdmitError::StorageSaveFailed(failure));
        }
        if held_valid || own_side {
            self.blocks.mark_signatures_accepted(idx);
        }

        // The vote apply and the commit tail of a judged extension, before
        // `chain_heads` learns of the block (DEC-138). The vote apply is the
        // step's last fallible operation; it refuses atomically and inverts
        // the step. Without parameters that is the node's own fault and the
        // block stays Stored. An arithmetic refusal is evidence: the block
        // leaves again before anything links to it — no child was resolved
        // onto it and no head evicted for it — so the tree is as it was; only
        // its bytes stay in the freed slot until reuse, as for every deletion.
        let mut promote = None;
        if let Some((advance, derivation)) = extension {
            match self.commit_block(block, idx, derivation) {
                Ok(()) => promote = Some(advance),
                Err(err) if is_evidence(&err) => {
                    self.blocks.delete(idx);
                    return Err(AdmitError::InvalidExtension(err));
                }
                Err(err) => fault = fault_of(&err),
            }
        }

        if is_genesis {
            self.active_chain_head_idx = idx;
            // A Collecting anchor, not a Ready head: no window yet (FR48).
            self.snake_chain_tail_idx = NONE_REF;
        }
        // FR8 provenance (AC8): record which retained block supplied the
        // tentative content, now that it has a slot. Written only on the path
        // that actually loaded, so it always names a live block.
        if loads_tentative {
            self.tentative_config_block_idx = idx;
            self.record_config("loaded", self.config_source(), "received");
        }

        if let Eviction::BeforeEntry(victim) = eviction {
            self.evict(victim, logging::name_of(block.sequence(), hash));
        }

        // A Connected parent that is a head is extended (FR21 (i)): its value
        // is read before event (i) moves its entry onto this block.
        let parent_value = match parent {
            Some(p)
                if side_judged
                    && self
                        .blocks
                        .get(p)
                        .is_some_and(|entry| entry.status() == BlockStatus::Connected) =>
            {
                self.chain_heads.branch_value_of(p)
            }
            _ => None,
        };

        // FR19 chain_heads mutation events (i) + (ii).
        self.chain_heads
            .on_block_admitted(&mut self.blocks, idx, parent, prev_hash);

        if let Some(advance) = promote {
            self.promote_head_extension(
                idx,
                block_value::<MAX_NODES>(block),
                block.creator(),
                advance,
                logging::head_facts(block),
            );
        }
        if side_judged && let Some(p) = parent {
            let value = block_value::<MAX_NODES>(block);
            if let Err(err) = self.connect_judged_side_block(idx, p, value, parent_value) {
                fault = fault_of(&err);
            }
        }
        Ok(Admitted {
            idx,
            wait: held,
            fault,
        })
    }

    /// Saves `block` at `idx` through the storage seam, which takes an owned
    /// [`Block`]. The copy lives only in this frame, never alongside the
    /// per-block step (stack budget, DEC-136). A view that does not convert
    /// cannot occur — it parsed at intake — and is reported as a failed save.
    /// `signatures_accepted` is the slot flag written with the block (DEC-420).
    #[inline(never)]
    pub(super) fn persist(
        &mut self,
        idx: u32,
        block: &BlockView,
        signatures_accepted: bool,
    ) -> Result<(), SaveFailure> {
        let Ok(owned) = Block::from_bytes(block.serialized_bytes()) else {
            record!(
                error,
                "impossible site=unparsable-view slot={} len={}",
                idx,
                block.len()
            );
            return Err(SaveFailure::Unparsable);
        };
        let saved = self.storage.save_block(idx, &owned, signatures_accepted);
        self.slot_faults.tell(idx, Op::Save, &saved);
        saved.map_err(SaveFailure::Storage)
    }

    /// FR10 block-intake surface (Story 4.3). Classifies a submitted block into
    /// exactly one [`ReceiveBlockOutcome`] (single-outcome scheduling-pull, AR4)
    /// and pairs it with a [`NextCall`]. Classification is deterministic in the
    /// block bytes + current authoritative state and independent of transport
    /// origin (there is no origin parameter). Delegates to the stateless
    /// [`crate::intake::classify_block`] dispatcher (FR11 dedup → FR60 window →
    /// FR17 chain-config → Story 4.2 Tier 1).
    ///
    /// After admission (Story 4.4), returns `NextCall::At(exact next-eligible
    /// instant)` when the tree holds ≥1 Stored head — so the bridge calls
    /// [`Self::on_tick`] exactly when the FR19 parent-recovery scheduler can emit
    /// — else `NextCall::Idle`. The request itself is emitted from the tick
    /// (never inline here), gated by the FR46 global cooldown; see [`TickOutcome`].
    ///
    /// **A block above this build's capacity never arrives here** (DEC-225). The
    /// caller frames it with `BlockView::from_bytes`, which refuses anything
    /// larger than `MAX_BLOCK_SIZE` (`InputTooLarge`): a local refusal, never
    /// evidence. And a build never locks a chain whose `block_size_limit`
    /// exceeds that capacity (configuration §6 check 5), so a locked node only
    /// ever judges sizes it can hold; `Tier1Failure::BlockTooLarge` measures the
    /// chain's limit, the same on every build.
    pub fn receive_block(
        &mut self,
        block: BlockView<'_>,
        now: u64,
    ) -> CallResult<ReceiveBlockOutcome> {
        // FR60 window if Ready+available (Epic 9); any `Err` → no window → FR60 skipped.
        // A refused restart leaves an empty tree over a populated durable store,
        // so `next_free_index()` would hand out slot 0 and `save_block` would
        // overwrite a durable block: the node would silently start destroying
        // the chain it failed to load. Refuse operationally. `Unstorable`
        // already means "the block may be perfectly valid but could not be
        // stored", which is exactly the situation.
        //
        // Deliberately **not** `NotReady`: that is the FR1 phase gate, which is
        // transient and self-healing, while this is terminal and needs an
        // operator. `ReceiveBlockOutcome` has no such arm in any case, because
        // FR1 keeps block intake active while Collecting.
        // Story 8.4 AC2: `Idle` — a refused restart is terminal, its tree
        // empty: nothing to schedule.
        if self.restart_refused {
            self.record_block(&block, None, "refused", logging::cause("restart-refused"));
            return (
                ReceiveBlockOutcome::Rejected(RejectReason::Unstorable),
                NextCall::Idle,
            );
        }

        let mut before = self.begin_call(now);
        let window = self.active_snake_chain_window().ok();
        // Read before the Collecting branch below, which can reach Ready
        // inside this same call (AC4).
        let was_ready = self.lifecycle_phase == LifecyclePhase::Ready;
        let (mut outcome, admitted) = classify_block(self, &block, window, now);
        // Story 6.4 AC3: the admitted block's key, so the support evaluation at
        // the end re-finds it — the drive or a switch may have deleted it.
        let admitted_key = admitted
            .and_then(|idx| self.blocks.get(idx))
            .map(|entry| (entry.sequence(), *entry.hash()));
        // FR2 dominant-chain acquisition (Story 5.2): a successful collecting-phase
        // admission may complete a candidate segment. Evaluate the stopping
        // condition and, on success, transition Collecting→Processing. Runs only
        // after a real admission (not on duplicate/reject) and only while
        // Collecting (Processing/Ready never re-trigger). `classify_block`
        // reports every admission as `AcceptedSilently`, and the gates below
        // test exactly that. An `AcceptedAndSend*` variant replaces it only in
        // the return value, after the last gate (Story 6.4: support is decided
        // once, at the end), so no admission misses a gate; a later variant
        // must keep that rule.
        //
        // The configuration is part of the gate (Story 5.8): the FR3 derivation
        // reads the FR37 vote parameters, so without a loaded configuration the
        // pass would run on `vote_parameters`' inert baseline and produce a
        // projection the node would then go `Ready` on. Specification §5.2: the
        // block is simply not advanced past the last stage that needs no
        // configuration-derived parameter — it stays admitted, the node stays
        // `Collecting`, and the next admission after a configuration loads
        // re-evaluates FR2 over the same tree. Gated here rather than inside
        // `run_processing_pass`, because a refusal there is a `ProcessingError`
        // and would trigger the FR5 recovery's block deletion — punishing a block
        // for the node's own missing configuration.
        if outcome == ReceiveBlockOutcome::AcceptedSilently
            && self.lifecycle_phase == LifecyclePhase::Collecting
            && self.chain_config.active_configuration().is_some()
        {
            if self.drive_dominant_chain_acquisition() {
                self.record_collecting();
            }
        } else if outcome == ReceiveBlockOutcome::AcceptedSilently
            && self.lifecycle_phase == LifecyclePhase::Collecting
        {
            self.record_collecting();
        }
        if outcome == ReceiveBlockOutcome::AcceptedSilently && was_ready && !self.reentry_due {
            self.drive_forward_extension();
        }
        // Story 6.1 AC6: after the continuation, whose promotion turns a
        // sibling into a side block, and at the end of a Ready entry, after
        // the FR8 lock-time cleanups (a cleanup retarget onto a Connected block
        // must not keep a value the driver computed before it).
        let mut driver_best = None;
        if outcome == ReceiveBlockOutcome::AcceptedSilently && self.is_ready() && !self.reentry_due
        {
            driver_best = self.connect_side_branches();
        }
        // Story 6.2 D1 (DEC-152): FR22 — one comparison at the end of the
        // admission, after the continuation and the driver, between the active
        // branch and the higher-ranked admissible of the block judged at intake
        // and the driver's best. Never inside the loops: a switch (6.3) rewrites
        // `chain_heads` and the active chain under them.
        if outcome == ReceiveBlockOutcome::AcceptedSilently && self.is_ready() && !self.reentry_due
        {
            self.compare_and_switch([admitted, driver_best]);
        }
        // Story 6.7 AC8: an evidence check whose vote projection could not
        // restore the engine (a transient read fault) left it unusable; the
        // re-entry runs here, at the root, after the step and any switch.
        self.reenter_if_due();
        // Story 7.5 D1 (DEC-371): FR15 once per call, at the root, when FR32
        // step (3) ran in it — after every extension, switch and restore, on
        // the state the node now holds.
        self.reevaluate_if_due();
        // Story 6.4 (FR12, D3): support is decided once, here, on the state
        // the node now holds, and replaces `AcceptedSilently` only in the
        // return value. Story 8.5: on the grace origin of the anchor the call
        // ends on — restarted first when this call moved it (DEC-489).
        if outcome == ReceiveBlockOutcome::AcceptedSilently
            && self.is_ready()
            && let Some((sequence, hash)) = admitted_key
            && let Some(x_idx) = self.blocks.find(sequence, &hash)
        {
            self.restart_grace_if_moved(&mut before, now);
            if let Some(message) = self.decide_support(
                x_idx,
                block.creator(),
                block.first_voted_node(),
                GraceCheck::At(now),
            ) {
                outcome = ReceiveBlockOutcome::AcceptedAndSendSupport(message);
            }
        }
        // Story 7.5 (FR13, DEC-376): after FR15, on the same post-state, and
        // only when support did not take the call's one component — then the
        // addendum is dropped, not deferred, and the stream is not drawn
        // (DEC-378).
        if outcome == ReceiveBlockOutcome::AcceptedSilently
            && self.is_ready()
            && let Some(hash) = self.choose_redissemination(&block)
        {
            outcome = ReceiveBlockOutcome::AcceptedAndSendReDisseminatedTx(hash);
        }
        let next = self.settle_call(before, now, Creation::Open, false, None);
        // The end of the call can leave Ready and empty the mempool.
        if let ReceiveBlockOutcome::AcceptedAndSendReDisseminatedTx(hash) = &outcome
            && self.is_ready()
        {
            record!(debug, "resent tx={}", logging::Hex(*hash));
        }
        (outcome, next)
    }
}

#[inline(always)]
fn fault_of(err: &ProcessingError) -> Note<Option<Why>> {
    let cause = logging::why(err);
    Note::new(|| cause.get())
}
