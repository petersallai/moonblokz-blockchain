//! `chain_heads.rs` — FR19 / FR20.
//!
//! Owns the `ChainHeadsTable { heads: [ChainHeadEntry; MAX_BRANCH_COUNT] }`
//! (~2.8 KB at the default `MAX_BRANCH_COUNT = 40`) — the tip set of the
//! bounded block-tree, with per-head parent-recovery scheduling. The table
//! holds the mechanics only: which branch goes when it or the block table is
//! full is `api/eviction.rs`'s decision (FR57, Story 9.6), because it reads
//! block headers.
//!
//! Mutation events: (i) new-block admission and (ii) tail-pointing parent
//! admission, both in [`ChainHeadsTable::on_block_admitted`]; event (iv), every
//! deletion, in [`ChainHeadsTable::on_blocks_deleted`]
//! (Story 5.5, the FR5 atomic recovery). Event (v), the snake-chain tail
//! advance (Story 9.1), deletes nothing: the FR58 reclamation (Story 6.14,
//! DEC-208) has already deleted, through event (iv), every branch forked below
//! `S_head − H`, and the horizon release frees only active-path blocks. Event (iii), the FR23 chain switch, is
//! driven by the Story 6.3 walk's commit through
//! [`ChainHeadsTable::recompute_all_caches`].
//! `branch_value` (FR21) is a side head's value, valid iff the head block is
//! Connected; the active branch's value lives on `Blockchain` (Story 6.1 D3).
//!
//! ## head_ref_count is a branch-count, not a path-count (KEY DECISION)
//!
//! FR19's safety-critical eviction rule — "walking back from the evicted head
//! …for each block visited, `head_ref_count` is decremented by 1; …if the
//! resulting count remains > 0 …the walk terminates" — is only correct if
//! `head_ref_count[b]` is the number of **distinct child-edges of `b` that lead
//! toward a head** — a tip counts its own edge — i.e. `b`'s out-degree toward
//! heads (PRD FR19's ratified wording), NOT the number of heads in `b`'s subtree
//! and NOT a path-count of the heads whose ancestry passes through `b`
//! (`g ← a ← {a2, a3}` leaves `g` at 1, not 2: only one child-edge of `g` leads
//! toward heads). Under the branch-count model the eviction walk stops at the
//! first block still shared by another branch — exactly FR19's "stop at
//! count > 0." The counts are a function of the tree alone, so they are never
//! maintained step by step: every admission, deletion and rebuild ends in
//! [`ChainHeadsTable::recompute_head_ref_counts`].
//!
//! This reconciliation of FR19's per-event wording to its own eviction rule was
//! **ratified 2026-07-12**: PRD FR19 + the `moonblokz-info` KB (prd / algorithm)
//! were corrected to define `head_ref_count` as this branch-count and to
//! increment the fork-point on a fork (the original "fork-point … retain"
//! wording was eviction-unsafe). This module is the reference implementation.

use crate::api::ParentRecoveryRequest;
use crate::blocks::{BlockTable, NONE_REF};
use crate::staged_validation::BlockStatus;

/// `flags` bit 0: the FR19 `connected` cache — the head's ancestry resolves to
/// the current active chain. `0` = Stored (parent-recovery scheduled), `1` =
/// Connected. Active membership is derived globally (`head_idx ==
/// active_chain_head_idx`), so there is no per-head Active flag (FR19).
const FLAG_CONNECTED: u8 = 0b0000_0001;

/// One tracked block-tree tip (architecture §6.3 + the Story 4.4 addition
/// `missing_parent_hash`, a Stored-only cache of the tail-point's
/// `previous_hash`, so the scheduler and event (ii) need no durable-storage
/// read). No arrival time: FR18 keeps only the active head's local acceptance
/// time, a `Blockchain` field (Story 8.3, DEC-444).
///
/// Empty-slot sentinel: `head_idx == u32::MAX` ([`NONE_REF`]).
#[cfg_attr(test, derive(Clone, PartialEq, Eq))]
pub(crate) struct ChainHeadEntry {
    /// Index into `blocks` of the head (tip) block. `head_sequence` /
    /// `head_block_id` (the FR63 tie-break keys) are read from `blocks[head_idx]`
    /// — no cached copies (architecture §6.3).
    head_idx: u32,
    /// Stored → tail-point index (lowest-sequence block on the branch whose
    /// parent is unresolved); Connected → connection-point index (highest-sequence
    /// block on the branch that lies on the active chain). Overlaid per §6.3.
    tail_or_connection_idx: u32,
    /// Stored-only cache: the tail-point block's `previous_hash` — the missing
    /// parent the FR19 request targets. Recomputable from the block-tree; cached
    /// here so neither the scheduler nor event (ii) reads durable storage.
    missing_parent_hash: [u8; 32],
    /// FR19 parent-recovery scheduling: local wall-clock time of this head's last
    /// emitted request (`0` = never → immediately eligible). Stored-only.
    last_request_timestamp: u64,
    /// FR21 relative branch value of a side head, meaningful iff the head
    /// block's status is `Connected` (Story 6.1 D3). A Stored head has none,
    /// and the active branch's value is `Blockchain::active_branch_value`,
    /// never this field: the active head is not always a tip.
    branch_value: u64,
    /// State flags (bit 0 = `connected`).
    flags: u8,
}

impl ChainHeadEntry {
    const fn new_empty() -> Self {
        Self {
            head_idx: NONE_REF,
            tail_or_connection_idx: NONE_REF,
            missing_parent_hash: [0; 32],
            last_request_timestamp: 0,
            branch_value: 0,
            flags: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.head_idx == NONE_REF
    }

    fn is_connected(&self) -> bool {
        self.flags & FLAG_CONNECTED != 0
    }

    #[cfg(test)]
    fn is_stored(&self) -> bool {
        !self.is_empty() && !self.is_connected()
    }
}

/// FR19 bounded tip table over a fixed-capacity `MAX_BRANCH_COUNT` array
/// (architecture §6.3). `chain_heads_max_capacity == MAX_BRANCH_COUNT`.
#[allow(dead_code)] // methods are consumed by the `api` wiring; tests exercise each directly.
#[cfg_attr(test, derive(Clone, PartialEq, Eq))]
pub(crate) struct ChainHeadsTable<const MAX_BRANCH_COUNT: usize> {
    heads: [ChainHeadEntry; MAX_BRANCH_COUNT],
}

/// Where a downward parent-walk from a block bottoms out (head classification).
enum Anchor {
    /// The branch reaches the active chain at this block index — Connected head;
    /// this index is the connection-point.
    Connection(u32),
    /// The branch bottoms out at this block whose parent is unresolved — Stored
    /// head; this index is the tail-point.
    Tail(u32),
}

impl<const MAX_BRANCH_COUNT: usize> ChainHeadsTable<MAX_BRANCH_COUNT> {
    /// Constructs the empty tip table in place, inside caller-provided
    /// storage (mirrors [`BlockTable::init`]), and hands back a `&mut` to it:
    /// each `ChainHeadEntry` is written directly to its final address, so no
    /// whole-array temporary is materialized. This type's only constructor;
    /// an earlier by-value `new()` (backed by a compile-time `const EMPTY`,
    /// same rationale as `BlockTable::EMPTY` used to have) was removed once
    /// every caller was confirmed able to use this constructor instead — see
    /// `Blockchain::init`'s doc comment for why.
    ///
    /// Safe to call: the `&mut MaybeUninit<Self>` guarantees a valid,
    /// exclusive destination, and the `&mut Self` is only handed out once
    /// every entry has been written.
    pub(crate) fn init(slot: &mut core::mem::MaybeUninit<Self>) -> &mut Self {
        // The FR19 branch-count is a `u8`, and it cannot overflow while the tip
        // table is smaller than that: each of a block's child edges heads a
        // disjoint subtree containing at least one tip, and FR19 indexes every
        // tip, so a block's out-degree is bounded by the number of `chain_heads`
        // entries. Raising `chain_heads_max_capacity` past `u8::MAX` is therefore
        // the only way to break it — and the failure would be silent, since
        // `adjust_head_ref_count` saturates in release and an inflated-then-capped
        // count stops the FR19 eviction walk early, leaking blocks that were
        // exclusive to the evicted branch. Compile-time so that raise has to be a
        // conscious decision, matching chain-types' `MAX_BLOCK_SIZE <= u32::MAX`
        // assertion and `api/genesis.rs`'s `limits_are_expressible` check on
        // `BUILD_LIMITS` (Story 5.8 deleted the third one with the old
        // crate-level `chain_config.rs`). Inline `const` rather
        // than a module-level
        // `const _`, because `MAX_BRANCH_COUNT` is a const-generic parameter.
        const { assert!(MAX_BRANCH_COUNT <= u8::MAX as usize) };
        // SAFETY: `slot.as_mut_ptr()` is derived from a live `&mut
        // MaybeUninit<Self>`; taking the raw address of a field through it
        // neither reads nor creates a reference to uninitialized memory.
        let heads_ptr = unsafe { &raw mut (*slot.as_mut_ptr()).heads }.cast::<ChainHeadEntry>();
        for i in 0..MAX_BRANCH_COUNT {
            // SAFETY: `heads_ptr` is derived from a live `&mut
            // MaybeUninit<Self>` and `i < MAX_BRANCH_COUNT`, so every write
            // lands inside the `heads` array; nothing is read or dropped.
            unsafe {
                heads_ptr.add(i).write(ChainHeadEntry::new_empty());
            }
        }
        // SAFETY: all `MAX_BRANCH_COUNT` entries — the table's only field —
        // were written above.
        unsafe { slot.assume_init_mut() }
    }

    /// The by-value constructor, kept as the **executable specification** of
    /// [`Self::init`]: a struct literal the language forces to be exhaustive.
    /// Test-only — never a production code path.
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self {
            heads: [const { ChainHeadEntry::new_empty() }; MAX_BRANCH_COUNT],
        }
    }

    /// Number of occupied tip entries.
    pub(crate) fn count(&self) -> usize {
        self.heads.iter().filter(|h| !h.is_empty()).count()
    }

    /// `true` iff at least one Stored head exists. The scheduler's `NextCall`
    /// derivation uses [`Self::earliest_recovery_deadline`] (which returns `None`
    /// on the same condition) instead; this predicate is kept for the Epic 5
    /// collecting-state lifecycle gating (a node stays a pure receiver while any
    /// Stored head still awaits its parent) and is exercised by the tests.
    #[allow(dead_code)] // consumed by the Epic 5 lifecycle gating; tests use it now.
    pub(crate) fn has_stored_head(&self) -> bool {
        self.heads
            .iter()
            .any(|h| !h.is_empty() && !h.is_connected())
    }

    /// `(missing_parent_hash, last_request_timestamp)` of the entry of
    /// `head_idx`.
    #[cfg(test)]
    pub(crate) fn recovery_of(&self, head_idx: u32) -> Option<([u8; 32], u64)> {
        let head = &self.heads[self.slot_of_head(head_idx)?];
        Some((head.missing_parent_hash, head.last_request_timestamp))
    }

    /// `(head_idx, tail_or_connection_idx)` of every entry.
    #[cfg(test)]
    pub(crate) fn occupied_heads(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.heads
            .iter()
            .filter(|h| !h.is_empty())
            .map(|h| (h.head_idx, h.tail_or_connection_idx))
    }

    /// Slot of the entry whose head block is `head_idx`, if any.
    fn slot_of_head(&self, head_idx: u32) -> Option<usize> {
        self.heads
            .iter()
            .position(|h| !h.is_empty() && h.head_idx == head_idx)
    }

    fn first_empty(&self) -> Option<usize> {
        self.heads.iter().position(|h| h.is_empty())
    }

    /// Walk down `parent_ref` from `start_idx` to the branch anchor: the first
    /// active-chain block (Connection) or the deepest unresolved-parent block
    /// (Tail). Bounded by `MAX_BLOCKS` (same rationale as
    /// `BlockTable::walks_to_active_chain`).
    fn locate_anchor<const MAX_BLOCKS: usize, const B: usize>(
        blocks: &BlockTable<MAX_BLOCKS, B>,
        start_idx: u32,
    ) -> Anchor {
        let mut current = start_idx;
        let mut last_valid = start_idx;
        for _ in 0..MAX_BLOCKS {
            let Some(entry) = blocks.get(current) else {
                return Anchor::Tail(last_valid);
            };
            if entry.is_on_active_chain() {
                return Anchor::Connection(current);
            }
            if entry.parent_ref() == NONE_REF {
                return Anchor::Tail(current);
            }
            last_valid = current;
            current = entry.parent_ref();
        }
        Anchor::Tail(last_valid)
    }

    /// The cached missing-parent hash for a Stored head whose tail-point is
    /// `tail_idx` (copied when a new head shares an existing branch's tail).
    fn cached_missing_hash_for_tail(&self, tail_idx: u32) -> Option<[u8; 32]> {
        self.heads
            .iter()
            .find(|h| !h.is_empty() && !h.is_connected() && h.tail_or_connection_idx == tail_idx)
            .map(|h| h.missing_parent_hash)
    }

    /// Populate a head entry's cache fields (`connected` flag, tail/connection
    /// index, `missing_parent_hash`) from the current block-tree structure — the
    /// FR19 "caches are recomputable / invalidated-and-recomputed" rule.
    /// `new_block_prev_hash` is a just-processed block's `previous_hash`, used
    /// when this head's tail-point *is* that block (so the hash is in hand
    /// without a storage read).
    ///
    /// **Direction of travel.** Every caller of this function either grows a
    /// head's ancestry (event (i) extend, event (ii) tail resolution), builds a
    /// fresh entry (`insert_head`), or recomputes after a child-closed deletion
    /// (event (iv)), so the only status transition it performs is
    /// Stored→Connected; on an FR23 chain switch (event (iii)) it also moves a
    /// Connected head's connection point, down to the common ancestor or up the
    /// new active branch, without demoting it. The
    /// `Anchor::Tail` arm serves new Stored heads, extended Stored branches and
    /// deepened tail-points; it cannot re-derive a missing-parent hash for an
    /// entry that *was* Connected — and no path demotes one: the horizon
    /// release, the one deletion that could strand a Connected branch, frees
    /// only active-path blocks, because the FR58 reclamation deleted every
    /// branch forked below `S_head − H` first (Story 6.14, DEC-208). Read the `last_request_timestamp = 0` below as the *promotion*
    /// rule (a connected branch has nothing left to request).
    fn recompute_caches<const MAX_BLOCKS: usize, const B: usize>(
        &mut self,
        slot: usize,
        blocks: &BlockTable<MAX_BLOCKS, B>,
        anchor_block_idx: u32,
        anchor_block_prev_hash: &[u8; 32],
    ) {
        let head_idx = self.heads[slot].head_idx;
        match Self::locate_anchor(blocks, head_idx) {
            Anchor::Connection(conn_idx) => {
                self.heads[slot].flags |= FLAG_CONNECTED;
                self.heads[slot].tail_or_connection_idx = conn_idx;
                self.heads[slot].last_request_timestamp = 0; // scheduling removed
                self.heads[slot].missing_parent_hash = [0; 32];
            }
            Anchor::Tail(tail_idx) => {
                // Before this entry names the tail: it would find itself.
                let hash = if tail_idx == anchor_block_idx {
                    *anchor_block_prev_hash
                } else {
                    self.cached_missing_hash_for_tail(tail_idx)
                        .unwrap_or(self.heads[slot].missing_parent_hash)
                };
                self.heads[slot].flags &= !FLAG_CONNECTED;
                self.heads[slot].tail_or_connection_idx = tail_idx;
                self.heads[slot].missing_parent_hash = hash;
            }
        }
    }

    /// Recomputes the caches of the entry whose head is `head_idx`, if any —
    /// for the Ready forward extension (Story 6.0 AC7). Event (i) EXTEND ran
    /// while the new head was still off the active chain, so its
    /// `tail_or_connection_idx` still names the old head; once the new head is
    /// marked it anchors on itself. Entries of side heads are untouched.
    pub(crate) fn refresh_head<const MAX_BLOCKS: usize, const B: usize>(
        &mut self,
        blocks: &BlockTable<MAX_BLOCKS, B>,
        head_idx: u32,
    ) {
        if let Some(slot) = self.slot_of_head(head_idx) {
            self.recompute_caches(slot, blocks, NONE_REF, &[0u8; 32]);
        }
    }

    /// The `branch_value` of the entry whose head is `head_idx`, if one names
    /// it. Meaningful only while that head block is Connected (Story 6.1 D3).
    pub(crate) fn branch_value_of(&self, head_idx: u32) -> Option<u64> {
        self.slot_of_head(head_idx)
            .map(|slot| self.heads[slot].branch_value)
    }

    /// Sets the `branch_value` of the entry whose head is `head_idx`, if one
    /// names it.
    pub(crate) fn set_branch_value(&mut self, head_idx: u32, value: u64) {
        if let Some(slot) = self.slot_of_head(head_idx) {
            self.heads[slot].branch_value = value;
        }
    }

    /// FR21 event (iii): subtracts the value of the block that became the new
    /// `S_tail` from every entry whose head is Connected — the block left every
    /// sum. Exact by construction: every such sum contains it.
    pub(crate) fn subtract_branch_value<const MAX_BLOCKS: usize, const B: usize>(
        &mut self,
        blocks: &BlockTable<MAX_BLOCKS, B>,
        value: u64,
    ) {
        for head in self.heads.iter_mut() {
            if blocks
                .get(head.head_idx)
                .is_some_and(|entry| entry.status() == BlockStatus::Connected)
            {
                head.branch_value = head.branch_value.saturating_sub(value);
            }
        }
    }

    /// The head block of the entry in `slot`, if that entry exists and its
    /// `connected` cache says the head's ancestry reaches the active chain —
    /// the candidates of the Story 6.1 side-branch driver.
    pub(crate) fn connected_head_at(&self, slot: usize) -> Option<u32> {
        self.heads
            .get(slot)
            .filter(|head| !head.is_empty() && head.is_connected())
            .map(|head| head.head_idx)
    }

    // -- FR19 mutation events (i) + (ii): block admission ---------------------

    /// `true` iff an entry names `head_idx` as its head.
    pub(crate) fn is_head(&self, head_idx: u32) -> bool {
        self.slot_of_head(head_idx).is_some()
    }

    /// `true` iff the entry of `head_idx` waits for the block `hash` at
    /// `sequence`: its ancestry ends at a block one sequence higher whose
    /// missing parent is that block (DEC-555). Forks above that tail wait too.
    pub(crate) fn waits_for<const MAX_BLOCKS: usize, const B: usize>(
        &self,
        blocks: &BlockTable<MAX_BLOCKS, B>,
        head_idx: u32,
        hash: &[u8; 32],
        sequence: u32,
    ) -> bool {
        self.slot_of_head(head_idx).is_some_and(|slot| {
            let head = &self.heads[slot];
            // A connected entry names no hash: all zeros.
            head.missing_parent_hash == *hash
                && blocks
                    .get(head.tail_or_connection_idx)
                    .is_some_and(|tail| tail.sequence() == sequence + 1)
        })
    }

    /// Whether a block with this parent, `hash` and `sequence` needs an entry
    /// the full table cannot give: its parent is no head whose entry it would
    /// take over, and no branch waits for it (a reverse arrival adds no tip,
    /// DEC-565).
    pub(crate) fn needs_entry<const MAX_BLOCKS: usize, const B: usize>(
        &self,
        blocks: &BlockTable<MAX_BLOCKS, B>,
        parent: Option<u32>,
        hash: &[u8; 32],
        sequence: u32,
    ) -> bool {
        self.count() >= MAX_BRANCH_COUNT
            && !parent.is_some_and(|p| self.is_head(p))
            && !self
                .heads
                .iter()
                .any(|h| !h.is_empty() && self.waits_for(blocks, h.head_idx, hash, sequence))
    }

    /// Update the tip table for a just-admitted block (already inserted at
    /// `Stored` in `blocks`): events (i) and (ii) in one.
    ///
    /// `new_idx` is the block's index in `blocks`; `parent` is `Some(idx)` if its
    /// `previous_hash` resolved in the tree, else `None`; `prev_hash` is its
    /// `previous_hash` (in hand — no storage read).
    ///
    /// The branches that waited for the block are linked onto it first (event
    /// (ii)), so a reverse arrival is never a tip and asks for no entry of its
    /// own (DEC-565). Otherwise the block is a tip: it takes over its parent's
    /// entry (extend) or gets a new one (fork, new Stored head). The caller has
    /// made room for that entry (`Blockchain::plan_eviction`).
    pub(crate) fn on_block_admitted<const MAX_BLOCKS: usize, const B: usize>(
        &mut self,
        blocks: &mut BlockTable<MAX_BLOCKS, B>,
        new_idx: u32,
        parent: Option<u32>,
        prev_hash: [u8; 32],
    ) {
        let Some((hash, sequence)) = blocks.get(new_idx).map(|e| (*e.hash(), e.sequence())) else {
            return;
        };
        let parent_slot = parent.and_then(|p| self.slot_of_head(p));

        // Event (ii). Every entry that waited for the block is recomputed, also
        // one that shares an already linked tail: none stays behind asking for
        // a block now in the tree. The parent's own entry is still there, so
        // the hash it waits for is copied when the tail moves below it.
        let mut waited = false;
        for slot in 0..MAX_BRANCH_COUNT {
            if !self.waits_for(blocks, self.heads[slot].head_idx, &hash, sequence) {
                continue;
            }
            waited = true;
            let tail = self.heads[slot].tail_or_connection_idx;
            if blocks.get(tail).is_some_and(|t| t.parent_ref() == NONE_REF) {
                blocks.resolve_parent_ref(tail, new_idx);
            }
            self.recompute_caches(slot, blocks, new_idx, &prev_hash);
        }

        // Event (i).
        match (parent_slot, waited) {
            // The parent is a tip no longer, and neither is the block.
            (Some(slot), true) => self.heads[slot] = ChainHeadEntry::new_empty(),
            (Some(slot), false) => {
                self.heads[slot].head_idx = new_idx;
                self.recompute_caches(slot, blocks, new_idx, &prev_hash);
            }
            (None, true) => {}
            (None, false) => self.insert_head(blocks, new_idx, new_idx, &prev_hash),
        }
        Self::recompute_head_ref_counts(blocks);
    }

    /// FR59 — builds the whole table from an already-populated block-tree, as
    /// the restart rebuild needs it.
    ///
    /// The incremental [`Self::on_block_admitted`] path cannot serve here: it
    /// assumes live arrival (its merge/fork accounting is written around one
    /// block appearing at a time), so replaying it over durable slots would
    /// make the result depend on slot order. This builds from the finished graph
    /// instead: every block that is no retained block's parent is a tip (FR19's
    /// defining invariant).
    ///
    /// **One quantity cannot be recovered and is not faked:**
    /// `last_request_timestamp` is `0`, which
    /// [`Self::select_parent_recovery`] already reads as "never requested, so
    /// immediately eligible". A restarted node's FR19 recovery schedule
    /// therefore **restarts**; it does not resume.
    ///
    /// The caller has bounded the tips and computed the counts
    /// (`Blockchain::rebuild_chain_heads`); `tips` flags the slots that hold
    /// one.
    pub(crate) fn rebuild_from_blocks<const MAX_BLOCKS: usize, const B: usize>(
        &mut self,
        blocks: &BlockTable<MAX_BLOCKS, B>,
        tips: &[bool; MAX_BLOCKS],
    ) {
        for head in self.heads.iter_mut() {
            *head = ChainHeadEntry::new_empty();
        }
        for (idx, _) in tips.iter().enumerate().filter(|(_, tip)| **tip) {
            // No just-admitted block anchors this entry, so its missing parent
            // comes from storage afterwards (`seed_missing_parent_hashes`).
            self.insert_head(blocks, idx as u32, NONE_REF, &[0u8; 32]);
        }
    }

    /// FR59 — the tail point of the Stored head in `slot`, or `None` when that
    /// slot is empty or its head is Connected.
    ///
    /// Exists because the missing-parent hash is the one cache field a rebuild
    /// cannot derive from the block-tree: `BlockEntry` stores a block's own hash
    /// and its parent *index*, never its `previous_hash`, so recovering it needs
    /// a durable read — and durable storage is the `Blockchain`'s, not this
    /// table's. The caller resolves it and hands it back through
    /// [`Self::set_missing_parent_hash`]. The snake-chain tail release (Story
    /// 9.1) reads it too, to find Stored fragments that can no longer connect.
    pub(crate) fn stored_head_tail(&self, slot: usize) -> Option<u32> {
        let head = self.heads.get(slot)?;
        if head.is_empty() || head.is_connected() {
            return None;
        }
        Some(head.tail_or_connection_idx)
    }

    /// FR59 — counterpart to [`Self::stored_head_tail`]; see its rationale.
    pub(crate) fn set_missing_parent_hash(&mut self, slot: usize, hash: &[u8; 32]) {
        if let Some(head) = self.heads.get_mut(slot)
            && !head.is_empty()
        {
            head.missing_parent_hash = *hash;
        }
    }

    /// Adds an entry for the tip `head_idx`; `anchor_idx` and `anchor_prev_hash`
    /// as in [`Self::recompute_caches`].
    fn insert_head<const MAX_BLOCKS: usize, const B: usize>(
        &mut self,
        blocks: &BlockTable<MAX_BLOCKS, B>,
        head_idx: u32,
        anchor_idx: u32,
        anchor_prev_hash: &[u8; 32],
    ) {
        let Some(slot) = self.first_empty() else {
            // No caller reaches this: admission is refused or evicts first, and
            // a rebuild evicts until every tip has an entry. A tip without an
            // entry would be invisible to FR2, FR19 and FR22 (DEC-511: a runtime
            // guard).
            return;
        };
        self.heads[slot] = ChainHeadEntry {
            head_idx,
            tail_or_connection_idx: head_idx,
            ..ChainHeadEntry::new_empty()
        };
        self.recompute_caches(slot, blocks, anchor_idx, anchor_prev_hash);
    }

    // -- FR19 / FR46 parent-recovery scheduler --------------------------------

    /// Deterministic FR19/FR46 selection: among Stored heads whose per-head retry
    /// window has elapsed (`last_request_timestamp + per_head_retry ≤ now`), pick
    /// the smallest `last_request_timestamp`, ties broken by smallest
    /// `head_sequence`, then smallest `head_block_id` (big-endian). Pure `&self`
    /// — the caller applies the timestamp writes on the winner via
    /// [`Self::mark_requested`]. Returns the winning slot and the request
    /// (missing-parent hash + `tail.sequence − 1`).
    pub(crate) fn select_parent_recovery<const MAX_BLOCKS: usize, const B: usize>(
        &self,
        blocks: &BlockTable<MAX_BLOCKS, B>,
        now: u64,
        per_head_retry: u64,
    ) -> Option<(usize, ParentRecoveryRequest)> {
        let mut best: Option<(usize, u64, u32, [u8; 32])> = None;
        for (slot, head) in self.heads.iter().enumerate() {
            if head.is_empty() || head.is_connected() {
                continue;
            }
            if Self::head_eligible_at(head.last_request_timestamp, per_head_retry) > now {
                continue;
            }
            let Some(entry) = blocks.get(head.head_idx) else {
                continue;
            };
            let head_seq = entry.sequence();
            let head_hash = *entry.hash();
            let lrt = head.last_request_timestamp;
            let take = match &best {
                None => true,
                Some((_, b_lrt, b_seq, b_hash)) => {
                    lrt < *b_lrt
                        || (lrt == *b_lrt
                            && (head_seq < *b_seq || (head_seq == *b_seq && head_hash < *b_hash)))
                }
            };
            if take {
                best = Some((slot, lrt, head_seq, head_hash));
            }
        }
        let (slot, _, _, _) = best?;
        let tail_idx = self.heads[slot].tail_or_connection_idx;
        let tail_seq = blocks.get(tail_idx).map(|e| e.sequence())?;
        // `claimed_parent_sequence = tail.sequence − 1` (FR19). A Stored head's
        // tail-point never has sequence 0 (genesis has no missing parent), so the
        // saturating sub is defensive only.
        let claimed = tail_seq.saturating_sub(1);
        let req = ParentRecoveryRequest::new(self.heads[slot].missing_parent_hash, claimed);
        Some((slot, req))
    }

    /// The per-head eligibility instant: a never-requested head
    /// (`last_request_timestamp == 0`) is eligible from time 0 (FR46 "immediately
    /// eligible"); otherwise it is eligible at `last_request_timestamp +
    /// per_head_retry`. Used both by selection and by the exact-deadline
    /// computation so the two never disagree.
    fn head_eligible_at(last_request_timestamp: u64, per_head_retry: u64) -> u64 {
        if last_request_timestamp == 0 {
            0
        } else {
            last_request_timestamp.saturating_add(per_head_retry)
        }
    }

    /// The earliest instant at which *some* Stored head becomes per-head eligible
    /// for a parent-recovery request, or `None` when no Stored head exists. The
    /// caller combines this with the FR46 global emit cooldown to compute the
    /// exact next `NextCall::At` — so the bridge wakes precisely when a request
    /// can fire, never on a fixed periodic tick (there is no
    /// `parent_recovery_global_tick_interval` in the AR4 scheduling-pull model).
    pub(crate) fn earliest_recovery_deadline(&self, per_head_retry: u64) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        for head in self.heads.iter() {
            if head.is_empty() || head.is_connected() {
                continue;
            }
            let eligible_at = Self::head_eligible_at(head.last_request_timestamp, per_head_retry);
            earliest = Some(earliest.map_or(eligible_at, |e| e.min(eligible_at)));
        }
        earliest
    }

    /// Mark the winning head as requested at `now` (the only scheduler mutation).
    pub(crate) fn mark_requested(&mut self, slot: usize, now: u64) {
        if let Some(head) = self.heads.get_mut(slot) {
            head.last_request_timestamp = now;
        }
    }

    // -- Event (iii): FR23 chain switch (driven by Story 6.3) ------------------
    //
    // (iii) On an active-chain switch the walk's commit recomputes every
    //       Connected/Active head's `connected` flag and connection point
    //       (`recompute_all_caches`); `head_ref_count` is unaffected
    //       (structural). The switch walks back to the common ancestor, which
    //       stays on the active chain, so a switch alone demotes no head.
    //
    // (v) snake-chain tail advance (Story 9.1, 6.14): the dropped block enters
    //     the horizon and the block leaving it is freed. Every branch forked
    //     below `S_head − H` was already deleted as a child-closed subtree
    //     (event (iv), FR58 reclamation, DEC-208), so no surviving head's walk
    //     passes through the freed slot, no head demotes and no pass of its own
    //     is needed.

    /// Recomputes every entry's caches against the current active-chain
    /// marking. Called once at Ready entry (Story 9.1, O-024 ruling): the
    /// promotion flags the adopted chain without touching `chain_heads`, so the
    /// candidate's own heads would otherwise stay Stored and keep requesting
    /// the anchor's parent — a block below `S_tail` that FR60 refuses. A
    /// Stored head keeps its missing-parent hash (the `Anchor::Tail` arm reads
    /// its own cache). No storage reads, no `now`.
    pub(crate) fn recompute_all_caches<const MAX_BLOCKS: usize, const B: usize>(
        &mut self,
        blocks: &BlockTable<MAX_BLOCKS, B>,
    ) {
        for slot in 0..MAX_BRANCH_COUNT {
            if !self.heads[slot].is_empty() {
                self.recompute_caches(slot, blocks, NONE_REF, &[0u8; 32]);
            }
        }
    }

    // -- FR19 mutation event (iv): block deletion (Story 5.5) -----------------

    /// FR19 mutation event (iv) — the tip-table follow-up to an authorized
    /// deletion of `deleted` (a subtree, Story 5.5, or an evicted branch, of
    /// which naming its tip is enough, Story 9.6). Called
    /// **after** the blocks have been freed from `blocks`, so every walk here
    /// sees the post-deletion tree:
    ///
    /// - (a) an entry whose `head_idx` was deleted is **removed** (empty
    ///   sentinel) — the branch it tracked no longer exists — except that the
    ///   **first** such entry is instead *retargeted* to `reattach_idx` when
    ///   that block became a childless tip (see below);
    /// - (b) every surviving entry's caches are **recomputed** through
    ///   [`Self::recompute_caches`]. Its live purpose is the **retargeted**
    ///   entry, which names a different block afterwards and so genuinely needs
    ///   a fresh tail/connection point; for every other survivor it is a no-op
    ///   (see the note at the end);
    /// - (c) `head_ref_count` is **recomputed** for every surviving block
    ///   (see [`Self::recompute_head_ref_counts`]).
    ///
    /// No `now` and no PRNG — the whole event is a pure function of the
    /// post-deletion tree plus `deleted` (FR63/NFR5/NFR18 determinism), and it
    /// performs no durable-storage access (FR5 recovery does no I/O).
    ///
    /// `reattach_idx` is the deleted subtree root's **surviving parent** (the
    /// FR5 caller's `parent_ref(target)`, or [`NONE_REF`] when the root had
    /// none). Deleting a subtree makes that parent a childless tip — a tip with
    /// no `chain_heads` entry would be invisible to FR2 candidate selection, to
    /// FR19 parent recovery, and to FR19 eviction, i.e. the shortened branch
    /// could neither be retried (FR5's "re-evaluate against the now-smaller
    /// tree") nor ever reclaimed. So one of the removed entries is *retargeted*
    /// to it instead of being emptied, which is strictly better than inserting a
    /// fresh entry: the branch is the same branch, so its cached
    /// `missing_parent_hash` and its FR19 recovery schedule
    /// (`last_request_timestamp`) remain valid and are preserved — no durable
    /// read and no `now` needed.
    ///
    /// The retarget is skipped when the parent is gone, still has other
    /// children (it is not a tip, and its other branches carry their own
    /// entries), or already has an entry.
    ///
    /// **There is always an entry to retarget, so no fallback insert is needed**
    /// (ratified 2026-07-30 — do not add a "no removed entry available" branch).
    /// `deleted` is a whole subtree ([`BlockTable::mark_subtree`]), a subtree
    /// always has at least one leaf, a leaf is by definition a tip, and FR19
    /// indexes **every** tip — so at least one removed entry is available for the
    /// loop below to reuse. An eviction deletes one branch from its tip down
    /// (`Blockchain::evict`), so the tip's entry is the one retargeted.
    ///
    /// **This retarget is an addition to the Story-4.4 event-(iv) specification**
    /// (which lists only remove / recompute / demote); without it FR5's
    /// re-evaluation requirement is unreachable in the common
    /// delete-exactly-the-candidate-head case.
    ///
    /// **Why (b) is a no-op for untouched survivors, and why there is no
    /// Connected→Stored demotion here.** The Story-4.4 specification lists
    /// demotion as one of event (iv)'s duties, but on this path that
    /// transition is unreachable **by construction**: an FR5 delete-set is
    /// closed under the child relation ([`BlockTable::mark_subtree`]), so a
    /// survivor's ancestry can never contain a deleted block and no survivor's
    /// anchor can move; an evicted branch ends at a block no other branch
    /// needs, so the same holds. (FR23's chain switch cannot demote either: it walks back
    /// to a common ancestor that stays on the active chain, and
    /// [`Self::locate_anchor`] stops at the **first** flagged block. The
    /// horizon release cannot either: the FR58 reclamation deletes, through
    /// this function, every branch forked below `S_head − H` first.)
    ///
    /// The `flags &= !FLAG_CONNECTED` in `recompute_caches`' `Anchor::Tail` arm
    /// is therefore an idempotent write on this path, not a demotion. That arm
    /// itself is very much live — it serves a brand-new Stored head, the
    /// extension of a Stored branch, and a deepened tail-point in event (ii).
    pub(crate) fn on_blocks_deleted<const MAX_BLOCKS: usize, const B: usize>(
        &mut self,
        blocks: &mut BlockTable<MAX_BLOCKS, B>,
        deleted: &[u32],
        reattach_idx: u32,
    ) {
        // Ordering contract: every decision below — the childless-tip scan,
        // `recompute_caches`, `recompute_head_ref_counts` — reads the
        // *post-deletion* tree. Called before the slots are freed it would
        // silently produce inflated ref-counts and suppress the retarget, with
        // no error anywhere. Free in release.
        debug_assert!(
            deleted.iter().all(|idx| blocks.get(*idx).is_none()),
            "on_blocks_deleted runs after the blocks have been freed"
        );

        // Is the deleted root's parent now a childless, untracked tip?
        let reattach = blocks.get(reattach_idx).is_some()
            && self.slot_of_head(reattach_idx).is_none()
            && !(0..MAX_BLOCKS).any(|i| {
                blocks
                    .get(i as u32)
                    .is_some_and(|e| e.parent_ref() == reattach_idx)
            });
        let mut reattached = false;

        // (a) Remove the entries whose head block is gone — retargeting the
        // first of them to the new tip when there is one.
        for slot in 0..MAX_BRANCH_COUNT {
            if self.heads[slot].is_empty() {
                continue;
            }
            if !deleted.contains(&self.heads[slot].head_idx) {
                continue;
            }
            if reattach && !reattached {
                self.heads[slot].head_idx = reattach_idx;
                reattached = true;
            } else {
                self.heads[slot] = ChainHeadEntry::new_empty();
            }
        }

        // (b) Recompute the survivors' caches. There is no just-processed block
        // on this path, so the `anchor_block_idx` shortcut is disabled with
        // `NONE_REF` + a zero hash: `recompute_caches` then falls back to a
        // sibling head's cached missing-parent hash for the same tail-point, or
        // retains the entry's current one. Reading the hash from durable
        // storage instead is deliberately not done — FR5 recovery performs zero
        // block reads.
        for slot in 0..MAX_BRANCH_COUNT {
            if self.heads[slot].is_empty() {
                continue;
            }
            self.recompute_caches(slot, blocks, NONE_REF, &[0u8; 32]);
        }

        // (c) Restore the FR19 structural ref-counts.
        Self::recompute_head_ref_counts(blocks);
    }

    /// Recompute every surviving block's FR19 `head_ref_count` from the
    /// post-deletion tree (Story 5.5, ratified: recompute — not incremental
    /// unwinding — because several branches can vanish at once and heads may
    /// share fork points *inside* the deleted subtree, which per-branch `-1`
    /// unwinding gets subtly wrong).
    ///
    /// `head_ref_count[b]` is the module's branch-count (see the module doc):
    /// the number of distinct head-bearing branches leaving `b` — i.e. `b`'s
    /// **out-degree** in the block tree, with a tip (out-degree 0) counting 1
    /// for its own branch. That is exactly what the eviction walk needs: a
    /// block is exclusive to the branch being evicted iff its count is 1.
    ///
    /// **Deliberate deviation from the story's literal recipe** ("walk each
    /// surviving head to its anchor incrementing the blocks it passes"): that
    /// counts *branches passing through* `b` rather than `b`'s out-degree, so
    /// with two forks stacked above one block (`g ← a ← {a2, a3}`) it would
    /// leave `g` at 2 where the maintained invariant is 1 — and an inflated
    /// count below a fork point terminates a later eviction walk early, leaking
    /// blocks that are in fact exclusive to the evicted branch.
    ///
    /// Three bounded linear passes over the table (no nested walk): zero, count
    /// child edges, then floor tips at 1. Takes no `&self`: the counts are a
    /// function of the block-tree's edges alone, so the tip table is
    /// deliberately not consulted.
    pub(crate) fn recompute_head_ref_counts<const MAX_BLOCKS: usize, const B: usize>(
        blocks: &mut BlockTable<MAX_BLOCKS, B>,
    ) {
        for idx in 0..MAX_BLOCKS {
            blocks.set_head_ref_count(idx as u32, 0);
        }
        for idx in 0..MAX_BLOCKS {
            let parent = match blocks.get(idx as u32) {
                Some(entry) => entry.parent_ref(),
                None => continue,
            };
            if parent != NONE_REF {
                blocks.adjust_head_ref_count(parent, 1);
            }
        }
        for idx in 0..MAX_BLOCKS {
            if blocks.head_ref_count(idx as u32) == Some(0) {
                blocks.set_head_ref_count(idx as u32, 1);
            }
        }
    }

    #[cfg(test)]
    fn head_at(&self, slot: usize) -> &ChainHeadEntry {
        &self.heads[slot]
    }

    /// The FR19 per-head request stamp of the head entry at `head_idx`.
    #[cfg(test)]
    pub(crate) fn last_request_timestamp_of(&self, head_idx: u32) -> Option<u64> {
        self.slot_of_head(head_idx)
            .map(|slot| self.heads[slot].last_request_timestamp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::BlockEntry;

    fn hash_of(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    // Insert a metadata-only block, returning its index. The chain_heads logic is
    // over the block-tree metadata graph, so we build exact ancestry shapes with
    // `BlockEntry::new(hash, parent_ref, sequence)` without signed blocks.
    fn put<const N: usize>(t: &mut BlockTable<N, 4>, byte: u8, parent: u32, seq: u32) -> u32 {
        t.insert(BlockEntry::new(hash_of(byte), parent, seq))
            .unwrap()
    }

    /// Test-only stand-in for the deleted by-value `BlockTable::new()`: runs
    /// the safe `init` into a local slot and moves the finished table out.
    fn empty_blocks<const N: usize>() -> BlockTable<N, 4> {
        let mut table = core::mem::MaybeUninit::<BlockTable<N, 4>>::uninit();
        BlockTable::init(&mut table);
        // SAFETY: `init` returned, so every entry of `table` is initialized.
        unsafe { table.assume_init() }
    }

    /// Test-only stand-in for the deleted by-value `ChainHeadsTable::new()`:
    /// same rationale as [`empty_blocks`].
    fn empty_chain_heads<const N: usize>() -> ChainHeadsTable<N> {
        let mut table = core::mem::MaybeUninit::<ChainHeadsTable<N>>::uninit();
        ChainHeadsTable::init(&mut table);
        // SAFETY: `init` returned, so every entry of `table` is initialized.
        unsafe { table.assume_init() }
    }

    /// `init` must produce exactly what the by-value specification `new()`
    /// produces (field-by-field `PartialEq`, never a byte compare).
    #[test]
    fn init_is_equivalent_to_new() {
        let mut slot = core::mem::MaybeUninit::<ChainHeadsTable<4>>::uninit();
        let built = ChainHeadsTable::init(&mut slot);
        let spec = ChainHeadsTable::<4>::new();
        let ChainHeadsTable { heads } = &*built;
        let ChainHeadsTable { heads: spec_heads } = &spec;
        assert!(heads[..] == spec_heads[..]);
    }

    #[test]
    fn empty_table_has_no_heads() {
        let ch = empty_chain_heads::<4>();
        assert_eq!(ch.count(), 0);
        assert!(!ch.has_stored_head());
    }

    #[test]
    fn new_stored_head_on_unresolved_parent() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let b = put(&mut blocks, 5, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, b, None, hash_of(9));
        assert_eq!(ch.count(), 1);
        assert!(ch.has_stored_head());
        assert!(ch.head_at(0).is_stored());
        assert_eq!(ch.head_at(0).tail_or_connection_idx, b);
        assert_eq!(ch.head_at(0).missing_parent_hash, hash_of(9));
        assert_eq!(ch.head_at(0).last_request_timestamp, 0);
        assert_eq!(blocks.head_ref_count(b), Some(1));
    }

    #[test]
    fn extend_advances_single_head() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let a = put(&mut blocks, 1, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, a, None, hash_of(9));
        let b = put(&mut blocks, 2, a, 6);
        ch.on_block_admitted(&mut blocks, b, Some(a), hash_of(1));
        assert_eq!(ch.count(), 1, "extend does not create a new head");
        assert_eq!(ch.head_at(0).head_idx, b);
        assert_eq!(
            blocks.head_ref_count(a),
            Some(1),
            "extend leaves parent unchanged"
        );
        assert_eq!(blocks.head_ref_count(b), Some(1));
    }

    // Regression guard for the Copilot-Autofix corruption of `recompute_caches`
    // (fix/copilot-autofix-chain-heads): the `Anchor::Tail(tail_idx)` match arm —
    // which clears FLAG_CONNECTED, sets the tail-point, and preserves the head's
    // missing-parent hash — must run when a *Stored* branch is extended. Extending
    // an orphan head (tail-point deeper than the new head block) exercises exactly
    // the arm the mangled autofix had deleted (undefined `tail_idx`, missing
    // `locate_anchor` brace). Asserts the recomputed cache, not just the ref-count.
    #[test]
    fn extend_of_stored_branch_recomputes_tail_cache() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        // Orphan A (seq 5) whose parent (hash 9) is missing → Stored head, tail = A.
        let a = put(&mut blocks, 1, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, a, None, hash_of(9));
        // Extend with B (seq 6, parent = A). Head advances A→B; the branch is still
        // Stored (tail-point A's parent is still missing), so `recompute_caches`
        // takes the Tail arm with tail_idx = A != new_idx = B.
        let b = put(&mut blocks, 2, a, 6);
        ch.on_block_admitted(&mut blocks, b, Some(a), hash_of(1));
        assert!(ch.head_at(0).is_stored(), "extended branch stays Stored");
        assert_eq!(
            ch.head_at(0).tail_or_connection_idx,
            a,
            "tail-point remains the deepest unresolved-parent block A"
        );
        assert_eq!(
            ch.head_at(0).missing_parent_hash,
            hash_of(9),
            "the head's own missing-parent hash is preserved (fallback branch), \
             not overwritten with the extending block's previous_hash"
        );
    }

    #[test]
    fn fork_creates_second_head_and_bumps_fork_point() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let a = put(&mut blocks, 1, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, a, None, hash_of(9));
        let b = put(&mut blocks, 2, a, 6);
        ch.on_block_admitted(&mut blocks, b, Some(a), hash_of(1));
        let bp = put(&mut blocks, 3, a, 6);
        ch.on_block_admitted(&mut blocks, bp, Some(a), hash_of(1));
        assert_eq!(ch.count(), 2, "fork creates a second head");
        assert_eq!(
            blocks.head_ref_count(a),
            Some(2),
            "fork-point gains a branch (+1) for eviction safety"
        );
        assert_eq!(blocks.head_ref_count(b), Some(1));
        assert_eq!(blocks.head_ref_count(bp), Some(1));
    }

    #[test]
    fn scheduler_selects_most_overdue_then_tie_breaks() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let lo = put(&mut blocks, 20, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, lo, None, hash_of(20));
        let hi = put(&mut blocks, 30, NONE_REF, 9);
        ch.on_block_admitted(&mut blocks, hi, None, hash_of(30));
        let (slot, req) = ch
            .select_parent_recovery(&blocks, 1_000_000, 100)
            .expect("an eligible head");
        assert_eq!(
            ch.head_at(slot).head_idx,
            lo,
            "smaller head_sequence wins the lrt=0 tie"
        );
        assert_eq!(req.missing_parent_hash(), &hash_of(20));
        assert_eq!(req.claimed_parent_sequence(), 4, "tail.sequence - 1");
    }

    #[test]
    fn scheduler_per_head_retry_window_gates() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let h = put(&mut blocks, 20, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, h, None, hash_of(20));
        let (slot, _) = ch.select_parent_recovery(&blocks, 1_000, 500).unwrap();
        ch.mark_requested(slot, 1_000);
        assert!(
            ch.select_parent_recovery(&blocks, 1_400, 500).is_none(),
            "per-head retry window not yet elapsed"
        );
        assert!(
            ch.select_parent_recovery(&blocks, 1_500, 500).is_some(),
            "retry window elapsed at now == lrt + retry"
        );
    }

    #[test]
    fn scheduler_never_requested_head_is_immediately_eligible() {
        // FR46: a never-requested head (`last_request_timestamp == 0`) is
        // eligible immediately — even at a `now` smaller than `per_head_retry`
        // (a freshly booted node must not wait a full retry window for its first
        // request).
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let h = put(&mut blocks, 20, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, h, None, hash_of(20));
        assert!(
            ch.select_parent_recovery(&blocks, 5, 120_000).is_some(),
            "lrt == 0 is eligible even at now (5) << per_head_retry (120000)"
        );
        assert_eq!(ch.earliest_recovery_deadline(120_000), Some(0));
        // After a request, the head's next eligibility is lrt + per_head_retry.
        let (slot, _) = ch.select_parent_recovery(&blocks, 5, 120_000).unwrap();
        ch.mark_requested(slot, 1_000);
        assert_eq!(ch.earliest_recovery_deadline(120_000), Some(121_000));
        assert!(ch.select_parent_recovery(&blocks, 5, 120_000).is_none());
    }

    #[test]
    fn earliest_recovery_deadline_none_without_stored_heads() {
        let ch = empty_chain_heads::<4>();
        assert_eq!(ch.earliest_recovery_deadline(120_000), None);
    }

    #[test]
    fn scheduler_ignores_connected_heads() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        // Active genesis block (is_on_active_chain set) at seq 0.
        let mut e = BlockEntry::new(hash_of(1), NONE_REF, 0);
        e.set_on_active_chain(true);
        let g = blocks.insert(e).unwrap();
        ch.on_block_admitted(&mut blocks, g, None, [0; 32]);
        assert!(
            ch.head_at(0).is_connected(),
            "genesis/active head is Connected"
        );
        assert!(!ch.has_stored_head());
        assert!(ch.select_parent_recovery(&blocks, 1_000_000, 1).is_none());
    }

    #[test]
    fn event_ii_resolves_tail_to_new_deeper_tail() {
        // Stored head H = block T (seq 6, parent missing, waiting for hash 5).
        // Admit X (seq 5, hash 5, parent still missing) → T links to X, tail
        // migrates to X, head stays Stored with X's missing parent.
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let t = put(&mut blocks, 6, NONE_REF, 6);
        ch.on_block_admitted(&mut blocks, t, None, hash_of(5));
        assert_eq!(ch.head_at(0).tail_or_connection_idx, t);
        // X arrives: hash 5 (== H.missing_parent_hash), seq 5 (== tail.seq - 1),
        // its own parent (hash 4) still missing. Reverse arrival (child before
        // parent) → X merges into H's branch, X's transient own-head is dropped.
        let x = put(&mut blocks, 5, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, x, None, hash_of(4));
        assert_eq!(
            ch.count(),
            1,
            "X's transient head merges into H (one branch)"
        );
        // H's tail migrated to X; H still Stored, now waiting for X's parent.
        let h_slot = (0..4).find(|&s| ch.head_at(s).head_idx == t).unwrap();
        assert!(ch.head_at(h_slot).is_stored());
        assert_eq!(ch.head_at(h_slot).tail_or_connection_idx, x);
        assert_eq!(ch.head_at(h_slot).missing_parent_hash, hash_of(4));
        assert_eq!(blocks.get(t).unwrap().parent_ref(), x, "tail linked to X");
        // Branch-count: X has exactly one child (T) — out-degree 1, not 2.
        assert_eq!(blocks.head_ref_count(x), Some(1));
    }

    /// Story 6.0 AC7 — once the extension is the active head, refreshing its
    /// entry anchors it on itself.
    #[test]
    fn a_refreshed_active_head_anchors_on_itself() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let mut ge = BlockEntry::new(hash_of(1), NONE_REF, 0);
        ge.set_on_active_chain(true);
        let g = blocks.insert(ge).unwrap();
        ch.on_block_admitted(&mut blocks, g, None, [0; 32]);
        let b = put(&mut blocks, 2, g, 1);
        ch.on_block_admitted(&mut blocks, b, Some(g), hash_of(1));
        assert_eq!(
            ch.head_at(0).tail_or_connection_idx,
            g,
            "EXTEND left the old head as the connection point"
        );
        blocks.set_on_active_chain(b, true);
        ch.refresh_head(&blocks, b);
        assert_eq!(ch.head_at(0).tail_or_connection_idx, b);
    }

    #[test]
    fn event_ii_shared_tail_resolves_all_heads_no_zombie() {
        // Review Finding B: two heads U and V share tail-point T (a fork *above*
        // T). Admitting T's missing parent X must migrate BOTH — not leave V a
        // zombie still requesting X's hash.
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let t = put(&mut blocks, 6, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, t, None, hash_of(4));
        let u = put(&mut blocks, 7, t, 6); // extend T
        ch.on_block_admitted(&mut blocks, u, Some(t), hash_of(6));
        let v = put(&mut blocks, 8, t, 6); // fork at T
        ch.on_block_admitted(&mut blocks, v, Some(t), hash_of(6));
        assert_eq!(ch.count(), 2, "two heads U and V share tail T");
        // Admit X = T's missing parent (hash 4, seq 4).
        let x = put(&mut blocks, 4, NONE_REF, 4);
        ch.on_block_admitted(&mut blocks, x, None, hash_of(3));
        // Neither head is a zombie: none still points its missing-parent cache at
        // X's hash; both migrated to X's own missing parent (hash 3).
        for slot in 0..4 {
            let h = ch.head_at(slot);
            if !h.is_empty() && !h.is_connected() {
                assert_ne!(
                    h.missing_parent_hash,
                    hash_of(4),
                    "no head still requests the now-present block X"
                );
                assert_eq!(
                    h.tail_or_connection_idx, x,
                    "both heads' tails migrated to X"
                );
                assert_eq!(h.missing_parent_hash, hash_of(3));
            }
        }
        assert_eq!(ch.count(), 2, "U and V both survive as heads");
        assert_eq!(blocks.head_ref_count(x), Some(1), "X has one child (T)");
        assert_eq!(blocks.head_ref_count(t), Some(2), "T forks to U and V");
        // The scheduler no longer selects anything for X (no zombie request).
        let (_, req) = ch.select_parent_recovery(&blocks, 1_000_000, 1).unwrap();
        assert_eq!(
            req.missing_parent_hash(),
            &hash_of(3),
            "requests X's parent, not X"
        );
    }

    #[test]
    fn event_ii_connects_to_active_chain() {
        // Stored head H = T (seq 1, waiting for G); the active genesis G (seq 0)
        // arrives after it.
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let t = put(&mut blocks, 6, NONE_REF, 1);
        ch.on_block_admitted(&mut blocks, t, None, hash_of(7));
        assert!(ch.head_at(0).is_stored());
        let mut ge = BlockEntry::new(hash_of(7), NONE_REF, 0);
        ge.set_on_active_chain(true);
        let g = blocks.insert(ge).unwrap();
        ch.on_block_admitted(&mut blocks, g, None, [0; 32]);
        // H's branch now reaches the active chain → Connected.
        let h_slot = (0..4).find(|&s| ch.head_at(s).head_idx == t).unwrap();
        assert!(
            !ch.head_at(h_slot).is_stored(),
            "H transitions to Connected"
        );
        assert_eq!(
            ch.head_at(h_slot).tail_or_connection_idx,
            g,
            "connection-point is the active block"
        );
        assert!(!ch.has_stored_head());
    }

    // --- Story 9.6 AC8: a reverse arrival adds no tip (DEC-565) -------------

    /// `(head, tail, missing parent)` of the entry of `head`.
    fn entry_of<const N: usize>(ch: &ChainHeadsTable<N>, head: u32) -> (u32, u32, [u8; 32]) {
        let slot = ch.slot_of_head(head).expect("the tip has an entry");
        let entry = ch.head_at(slot);
        (
            entry.head_idx,
            entry.tail_or_connection_idx,
            entry.missing_parent_hash,
        )
    }

    /// The missing block arrives into a full table with its own parent missing,
    /// interior, or a head: no entry is needed and no other head changes.
    #[test]
    fn a_reverse_arrival_needs_no_entry_in_a_full_table() {
        // Parent missing: T waits for X, O fills the table.
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<2>();
        let t = put(&mut blocks, 6, NONE_REF, 6);
        ch.on_block_admitted(&mut blocks, t, None, hash_of(5));
        let o = put(&mut blocks, 9, NONE_REF, 3);
        ch.on_block_admitted(&mut blocks, o, None, hash_of(8));
        assert!(!ch.needs_entry(&blocks, None, &hash_of(5), 5));
        assert!(
            ch.needs_entry(&blocks, None, &hash_of(5), 4),
            "a block at another sequence is not the missing one"
        );
        assert!(ch.needs_entry(&blocks, None, &hash_of(7), 5));
        let x = put(&mut blocks, 5, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, x, None, hash_of(4));
        assert_eq!(ch.count(), 2);
        assert_eq!(entry_of(&ch, t), (t, x, hash_of(4)));
        assert_eq!(entry_of(&ch, o), (o, o, hash_of(8)));
        assert_eq!([x, t].map(|i| blocks.head_ref_count(i)), [Some(1); 2]);

        // Parent interior: P ← Q, and T waits for X, a second child of P.
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<2>();
        let p = put(&mut blocks, 4, NONE_REF, 4);
        ch.on_block_admitted(&mut blocks, p, None, hash_of(3));
        let q = put(&mut blocks, 9, p, 5);
        ch.on_block_admitted(&mut blocks, q, Some(p), hash_of(4));
        let t = put(&mut blocks, 6, NONE_REF, 6);
        ch.on_block_admitted(&mut blocks, t, None, hash_of(5));
        assert!(!ch.needs_entry(&blocks, Some(p), &hash_of(5), 5));
        let x = put(&mut blocks, 5, p, 5);
        ch.on_block_admitted(&mut blocks, x, Some(p), hash_of(4));
        assert_eq!(ch.count(), 2);
        assert_eq!(entry_of(&ch, t), (t, p, hash_of(3)));
        assert_eq!(entry_of(&ch, q), (q, p, hash_of(3)));
        assert_eq!(blocks.head_ref_count(p), Some(2));
    }

    /// The missing block's parent lies in a fragment, as its tip or below it:
    /// the upper branch now waits for what the lower one waits for, whichever
    /// entry stands first (as built before Story 9.6 it kept asking for the
    /// block that had just arrived).
    #[test]
    fn a_reverse_arrival_that_joins_two_fragments_keeps_the_missing_parent() {
        for (upper_first, interior) in [(false, false), (true, false), (false, true), (true, true)]
        {
            let mut blocks = empty_blocks::<8>();
            let mut ch = empty_chain_heads::<2>();
            let upper = |blocks: &mut _, ch: &mut ChainHeadsTable<2>| {
                let t = put(blocks, 6, NONE_REF, 6);
                ch.on_block_admitted(blocks, t, None, hash_of(5));
                t
            };
            let early = upper_first.then(|| upper(&mut blocks, &mut ch));
            let p = put(&mut blocks, 4, NONE_REF, 4);
            ch.on_block_admitted(&mut blocks, p, None, hash_of(3));
            if interior {
                let fork = put(&mut blocks, 7, p, 5);
                ch.on_block_admitted(&mut blocks, fork, Some(p), hash_of(4));
            }
            let t = early.unwrap_or_else(|| upper(&mut blocks, &mut ch));
            let x = put(&mut blocks, 5, p, 5);
            ch.on_block_admitted(&mut blocks, x, Some(p), hash_of(4));
            assert_eq!(ch.count(), 1 + usize::from(interior));
            assert_eq!(entry_of(&ch, t), (t, p, hash_of(3)));
            assert_eq!(
                [p, x, t].map(|i| blocks.head_ref_count(i)),
                [Some(1 + u8::from(interior)), Some(1), Some(1)]
            );
        }
    }

    /// Two branches wait for the same block: both are linked onto it.
    #[test]
    fn a_reverse_arrival_links_every_branch_that_waited() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<2>();
        let t = put(&mut blocks, 6, NONE_REF, 6);
        ch.on_block_admitted(&mut blocks, t, None, hash_of(5));
        let u = put(&mut blocks, 7, NONE_REF, 6);
        ch.on_block_admitted(&mut blocks, u, None, hash_of(5));
        let x = put(&mut blocks, 5, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, x, None, hash_of(4));
        assert_eq!(ch.count(), 2);
        assert_eq!(entry_of(&ch, t), (t, x, hash_of(4)));
        assert_eq!(entry_of(&ch, u), (u, x, hash_of(4)));
        assert_eq!(blocks.head_ref_count(x), Some(2));
    }

    // --- Story 5.5: FR19 mutation event (iv) — block deletion ---------------

    /// (a) An entry whose head block was deleted is removed; (b) an untouched
    /// survivor's caches come through the recompute loop unchanged; (c) the
    /// surviving blocks' `head_ref_count` is restored to the fork-free value.
    ///
    /// (b) is the loop's *reachable* half. Its live purpose is the retargeted
    /// entry (which names a different block afterwards and genuinely needs new
    /// caches — see `event_iv_retargets_entry_to_the_new_tip`); for every other
    /// survivor it must be a no-op, which is what the cache assertions here
    /// pin. There is deliberately no demotion test: an FR5 delete-set is closed
    /// under the child relation, so no survivor's ancestry can contain a deleted
    /// block, and the FR23 chain switch reconciles *to a common ancestor* that
    /// stays on the active chain — so a Connected head always still reaches the
    /// active chain through it. The Connected→Stored transition is unreachable
    /// by construction, not merely undriven.
    #[test]
    fn event_iv_removes_entry_of_deleted_head() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        // A (orphan) ← B, and a fork A ← C.
        let a = put(&mut blocks, 1, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, a, None, hash_of(9));
        let b = put(&mut blocks, 2, a, 6);
        ch.on_block_admitted(&mut blocks, b, Some(a), hash_of(1));
        let c = put(&mut blocks, 3, a, 6);
        ch.on_block_admitted(&mut blocks, c, Some(a), hash_of(1));
        assert_eq!(ch.count(), 2);
        assert_eq!(blocks.head_ref_count(a), Some(2), "A forks to B and C");
        // Give B a recovery schedule so "untouched" is observable through the
        // recompute loop rather than assumed.
        let b_slot = (0..4).find(|&s| ch.head_at(s).head_idx == b).unwrap();
        ch.mark_requested(b_slot, 7_000);

        // Delete branch C (as the FR5 recovery does: free the slots, then drive
        // event (iv) with the deleted set).
        blocks.delete(c);
        ch.on_blocks_deleted(&mut blocks, &[c], a);

        assert_eq!(ch.count(), 1, "C's entry is removed");
        assert_eq!(
            ch.head_at((0..4).find(|&s| !ch.head_at(s).is_empty()).unwrap())
                .head_idx,
            b,
            "B's entry survives untouched"
        );
        assert!(ch.head_at(b_slot).is_stored(), "B is still Stored");
        assert_eq!(
            ch.head_at(b_slot).tail_or_connection_idx,
            a,
            "B's tail-point is unchanged by the recompute"
        );
        assert_eq!(
            ch.head_at(b_slot).missing_parent_hash,
            hash_of(9),
            "B still requests its own missing parent"
        );
        assert_eq!(
            ch.head_at(b_slot).last_request_timestamp,
            7_000,
            "B's recovery schedule survives the recompute loop"
        );
        assert_eq!(
            blocks.head_ref_count(a),
            Some(1),
            "A is back to a single branch after the fork arm is gone"
        );
        assert_eq!(blocks.head_ref_count(b), Some(1));
    }

    /// (c) A block's count is its out-degree, a tip counting 1: with a stacked
    /// fork (`g ← a ← {a2, a3}`) `g` counts its own children only, not the
    /// branches that pass through it.
    #[test]
    fn admission_counts_child_edges() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let g = put(&mut blocks, 1, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, g, None, hash_of(9));
        let a = put(&mut blocks, 2, g, 6);
        ch.on_block_admitted(&mut blocks, a, Some(g), hash_of(1));
        let a2 = put(&mut blocks, 3, a, 7);
        ch.on_block_admitted(&mut blocks, a2, Some(a), hash_of(2));
        let a3 = put(&mut blocks, 4, a, 7);
        ch.on_block_admitted(&mut blocks, a3, Some(a), hash_of(2));
        let g2 = put(&mut blocks, 5, g, 6);
        ch.on_block_admitted(&mut blocks, g2, Some(g), hash_of(1));
        let counts: [Option<u8>; 5] = [g, a, a2, a3, g2].map(|i| blocks.head_ref_count(i));
        assert_eq!(
            counts,
            [Some(2), Some(2), Some(1), Some(1), Some(1)],
            "g forks to a and g2; a forks to a2 and a3"
        );
    }

    /// (c) After a subtree deletion the recompute agrees with what the
    /// incremental maintenance would have produced for the surviving shape,
    /// even when the two deleted heads shared a fork point *inside* the deleted
    /// subtree — the case per-branch `-1` unwinding gets wrong.
    #[test]
    fn event_iv_recomputes_shared_fork_point_inside_deleted_subtree() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        // R ← keep, and R ← d1 ← {d2, d3}: the deleted heads d2/d3 share the
        // fork point d1, which is itself inside the deleted subtree.
        let r = put(&mut blocks, 1, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, r, None, hash_of(9));
        let keep = put(&mut blocks, 2, r, 6);
        ch.on_block_admitted(&mut blocks, keep, Some(r), hash_of(1));
        let d1 = put(&mut blocks, 3, r, 6);
        ch.on_block_admitted(&mut blocks, d1, Some(r), hash_of(1));
        let d2 = put(&mut blocks, 4, d1, 7);
        ch.on_block_admitted(&mut blocks, d2, Some(d1), hash_of(3));
        let d3 = put(&mut blocks, 5, d1, 7);
        ch.on_block_admitted(&mut blocks, d3, Some(d1), hash_of(3));
        assert_eq!(blocks.head_ref_count(r), Some(2));
        assert_eq!(blocks.head_ref_count(d1), Some(2));
        assert_eq!(ch.count(), 3, "heads: keep, d2, d3");

        // Delete the d1 subtree (as `mark_subtree` would return it).
        for idx in [d1, d2, d3] {
            blocks.delete(idx);
        }
        ch.on_blocks_deleted(&mut blocks, &[d1, d2, d3], r);

        assert_eq!(ch.count(), 1, "both deleted heads' entries are removed");
        assert_eq!(
            blocks.head_ref_count(r),
            Some(1),
            "R loses exactly the one branch that passed through d1 — not two"
        );
        assert_eq!(blocks.head_ref_count(keep), Some(1));
    }

    /// (a, retarget) Deleting a branch's tip leaves its parent a childless tip:
    /// the entry is retargeted to it — same branch, so the cached
    /// missing-parent hash and the FR19 recovery schedule are preserved — so the
    /// shortened branch stays visible to FR2 / the parent-recovery scheduler.
    #[test]
    fn event_iv_retargets_entry_to_the_new_tip() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        // Stored branch T(orphan, waiting for hash 9) ← U ← V (head V).
        let t = put(&mut blocks, 1, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, t, None, hash_of(9));
        let u = put(&mut blocks, 2, t, 6);
        ch.on_block_admitted(&mut blocks, u, Some(t), hash_of(1));
        let v = put(&mut blocks, 3, u, 7);
        ch.on_block_admitted(&mut blocks, v, Some(u), hash_of(2));
        let slot = (0..4).find(|&s| ch.head_at(s).head_idx == v).unwrap();
        ch.mark_requested(slot, 7_000);

        // FR5 head-fallback: delete exactly the tip V; U becomes the new tip.
        blocks.delete(v);
        ch.on_blocks_deleted(&mut blocks, &[v], u);

        assert_eq!(ch.count(), 1, "the branch is still tracked");
        assert_eq!(
            ch.head_at(slot).head_idx,
            u,
            "entry retargeted to the new tip"
        );
        assert!(ch.head_at(slot).is_stored());
        assert_eq!(
            ch.head_at(slot).tail_or_connection_idx,
            t,
            "the branch's tail-point is unchanged"
        );
        assert_eq!(
            ch.head_at(slot).missing_parent_hash,
            hash_of(9),
            "the cached missing-parent hash survives the retarget (no storage read)"
        );
        assert_eq!(
            ch.head_at(slot).last_request_timestamp,
            7_000,
            "the same branch keeps its FR19 recovery schedule"
        );
        assert_eq!(blocks.head_ref_count(u), Some(1), "U is now a tip");
        assert_eq!(blocks.head_ref_count(t), Some(1));
        // The scheduler still targets the branch's missing parent.
        let (_, req) = ch.select_parent_recovery(&blocks, 1_000_000, 1).unwrap();
        assert_eq!(req.missing_parent_hash(), &hash_of(9));
    }

    /// (a, retarget) No retarget when the deleted root's parent still has other
    /// children: it is not a tip, and its surviving branches carry their own
    /// entries.
    #[test]
    fn event_iv_does_not_retarget_a_parent_with_other_children() {
        let mut blocks = empty_blocks::<8>();
        let mut ch = empty_chain_heads::<4>();
        let r = put(&mut blocks, 1, NONE_REF, 5);
        ch.on_block_admitted(&mut blocks, r, None, hash_of(9));
        let keep = put(&mut blocks, 2, r, 6);
        ch.on_block_admitted(&mut blocks, keep, Some(r), hash_of(1));
        let gone = put(&mut blocks, 3, r, 6);
        ch.on_block_admitted(&mut blocks, gone, Some(r), hash_of(1));

        blocks.delete(gone);
        ch.on_blocks_deleted(&mut blocks, &[gone], r);

        assert_eq!(ch.count(), 1, "only the surviving branch is tracked");
        assert_eq!(
            (0..4).filter(|&s| ch.head_at(s).head_idx == r).count(),
            0,
            "R keeps no entry of its own — it still has a child"
        );
    }
}
