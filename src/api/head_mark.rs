//! Durable head marks (Story 9.9): the head each call ends on is marked, a node
//! that comes back resumes on its marked chain (FR59, FR2), and a slot whose
//! integrity check fails, or that reads as empty, is released (DEC-320,
//! DEC-584, DEC-616). The rules follow the formal model (`moonblokz-model`, `blocktree.qnt`: `restartTree`,
//! `restartPick`, `keptTips`, `corruptOf`).

use super::*;

/// The highest marked block of the tree, once the chain was `W` blocks long
/// there: what binds FR2 (DEC-467).
pub(super) struct MarkedTop {
    sequence: u32,
    /// The block `H` below it on the marked chain. `NONE_REF` when the marked
    /// chain has a gap above that point (a released slot): then no block is
    /// known to fork below it.
    root: u32,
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
    /// Marks the active head's slot at the end of a call (DEC-582). In Ready
    /// only: block #0 of a collecting node was never a head. A failed program
    /// is tried again by the next call.
    pub(super) fn mark_active_head(&mut self) {
        let head = self.active_chain_head_idx;
        if self.is_ready() && !self.is_marked(head) {
            let marked = self.storage.mark_block(head);
            self.slot_faults.tell(head, Op::Mark, &marked);
        }
    }

    /// A failed read counts as unmarked.
    fn is_marked(&self, idx: u32) -> bool {
        let marked = self.storage.is_marked(idx);
        self.slot_faults.tell(idx, Op::ReadMark, &marked);
        marked.unwrap_or(false)
    }

    /// The held blocks marked at `sequence`: more than one after a switch
    /// between heads of one height.
    fn marked_at(&self, sequence: u32) -> impl Iterator<Item = u32> + '_ {
        (0..MAX_BLOCKS as u32).filter(move |idx| {
            self.blocks
                .get(*idx)
                .is_some_and(|entry| entry.sequence() == sequence)
                && self.is_marked(*idx)
        })
    }

    /// The marked top of the blocks now in the tree, `None` when no mark binds
    /// FR2: without a configuration, and on a chain shorter than `W` there,
    /// where nothing was final (DEC-467). A freed slot's mark does not count.
    pub(super) fn marked_top(&self) -> Option<MarkedTop> {
        let w = self.active_chain_length()?;
        let h = self.verification_horizon()?;
        let mut top = None;
        for idx in 0..MAX_BLOCKS as u32 {
            if let Some(entry) = self.blocks.get(idx)
                && top.is_none_or(|top| entry.sequence() > top)
                && self.is_marked(idx)
            {
                top = Some(entry.sequence());
            }
        }
        let sequence = top.filter(|top| *top >= w - 1)?;
        // Heads of one height that followed each other share this block: FR58
        // bounds the switch between them.
        let root = self
            .marked_at(sequence)
            .find_map(|idx| self.held_ancestor(idx, sequence.checked_sub(h)?))
            .unwrap_or(NONE_REF);
        Some(MarkedTop { sequence, root })
    }

    /// The ancestor of `idx` at `sequence`, `None` across a gap.
    fn held_ancestor(&self, idx: u32, sequence: u32) -> Option<u32> {
        self.ancestor_at(idx, sequence).ok().flatten()
    }

    /// Whether FR2 may take the candidate `tip` under the marks: not lower than
    /// the marked top, and not forked below the switch bound under it.
    pub(super) fn may_follow(&self, tip: u32, top: &MarkedTop) -> bool {
        self.blocks
            .get(tip)
            .is_some_and(|entry| entry.sequence() >= top.sequence)
            && !self.forks_below_root(tip, top.root)
    }

    /// Whether `idx` is known to leave the marked chain below `root`: it has
    /// another block at that height, or it is lower and hangs on an ancestor of
    /// `root`. A fragment whose gap hides that stays.
    fn forks_below_root(&self, idx: u32, root: u32) -> bool {
        let (Some(root_entry), Some(entry)) = (self.blocks.get(root), self.blocks.get(idx)) else {
            return false;
        };
        match self.held_ancestor(idx, root_entry.sequence()) {
            Some(beside) => beside != root,
            None => {
                entry.sequence() < root_entry.sequence()
                    && self
                        .shared_ancestor(idx, root)
                        .is_some_and(|ancestor| ancestor != idx)
            }
        }
    }

    /// Drops every block that forks below the switch bound under the marked
    /// top (DEC-467): the node had left it for good. The set is closed under
    /// the child relation. The caller rebuilds the counts and `chain_heads`. A
    /// marked block means that the node was Ready, so its configuration is
    /// locked and none of these blocks is a tentative one's source.
    #[inline(never)]
    pub(super) fn drop_blocks_the_marks_exclude(&mut self) {
        let Some(top) = self.marked_top() else {
            return;
        };
        let mut excluded = [false; MAX_BLOCKS];
        for (idx, excluded) in excluded.iter_mut().enumerate() {
            *excluded = self.forks_below_root(idx as u32, top.root);
        }
        self.record_excluded(&excluded);
        for (idx, _) in excluded.iter().enumerate().filter(|(_, x)| **x) {
            self.blocks.delete(idx as u32);
        }
    }

    /// The blocks whose branches no eviction takes outside Ready: FR2's pick,
    /// and beside it the FR21-best block at the marked top, the old head, so
    /// that a pick that fails its pass does not cost the node its own chain
    /// (DEC-559, DEC-586). The part of the marked chain below a released slot is
    /// a branch like any other (DEC-588).
    pub(super) fn kept_branches(&self) -> [u32; 2] {
        if self.is_ready() {
            return [NONE_REF; 2];
        }
        let top = self.marked_top();
        let marked = top.as_ref().and_then(|top| {
            self.marked_at(top.sequence).reduce(|best, idx| {
                // Without a common ancestor each is valued down to its gap
                // (DEC-588).
                let ancestor = self.shared_ancestor(best, idx).unwrap_or(NONE_REF);
                if self.outranks_above(idx, best, ancestor) {
                    idx
                } else {
                    best
                }
            })
        });
        [
            self.pick_under(top.as_ref()).unwrap_or(NONE_REF),
            marked.unwrap_or(NONE_REF),
        ]
    }

    /// Whether one of `deleted`, just freed, was marked.
    pub(super) fn any_marked(&self, deleted: &[u32]) -> bool {
        deleted.iter().any(|idx| self.is_marked(*idx))
    }

    /// Rewrites every marked slot without its mark (DEC-469, DEC-583), freed
    /// ones included, whose blocks a restart brings back: the marked chain
    /// itself failed its pass, and the node acquires like a joiner. A slot that
    /// cannot be read or written keeps its mark (DEC-589). After a crash or such a
    /// failure the marks left bind a restart as any marks do; a condemned block
    /// that returns with one fails again and brings the node back here.
    #[inline(never)]
    pub(super) fn clear_marks(&mut self) {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        for idx in 0..self.durable_scan_limit() {
            if self.is_marked(idx)
                && let Ok(flag) = self.read_slot(idx, &mut buf)
                && let Ok(view) = BlockView::from_bytes(&buf)
            {
                let _ = self.persist(idx, &view, flag);
            }
        }
    }

    /// Reads slot `idx` and notes it when its integrity check fails or it reads
    /// as empty: its block is lost for good and is released at the end of the
    /// call (DEC-584, DEC-616). The first one noted waits for its turn; another
    /// one is met again. A slot that holds no block has nothing to release.
    pub(super) fn read_slot(
        &self,
        idx: u32,
        buf: &mut [u8; MAX_BLOCK_SIZE],
    ) -> Result<bool, StorageError> {
        fact::read_noting(&self.storage, &self.slot_faults, idx, buf)
    }

    /// Releases the block of the slot noted as corrupt, to be fetched again
    /// (FR19; DEC-320, DEC-584). It runs at the end of a call, never inside a
    /// walk. A hole in the active chain sends the node to Collecting, where the
    /// marks left bind FR2. The rebuild's own reads may note another slot: the
    /// caller comes back. Returns whether a block was released.
    ///
    /// The one deletion that leaves children behind. The indices of the block
    /// kept elsewhere: the children's `parent_ref`, `chain_heads`, the anchor
    /// of a collecting node and the tentative configuration, all renewed here;
    /// the active head and the tail, reset with the active chain; and
    /// `run_obligation_tip`, which the slot's next admission clears.
    pub(super) fn release_corrupt_slot(&mut self) -> bool {
        let idx = self.slot_faults.corrupt.replace(NONE_REF);
        let Some(active) = self.blocks.get(idx).map(BlockEntry::is_on_active_chain) else {
            return false;
        };
        let given_up = self.head_name();
        let config = self.config_source();
        let block = logging::name(self.blocks.get(idx));
        self.delete_alone(idx);
        record!(
            error,
            "slot-released slot={} block={} active={}",
            idx,
            block,
            active
        );
        self.reload_lost_configuration(config, "corrupt-slot");
        if self.is_ready() && active {
            self.name_reentry(logging::cause("corrupt-slot"));
            self.leave_ready(given_up);
            return true;
        }
        if self.active_chain_head_idx == idx {
            self.active_chain_head_idx = NONE_REF;
        }
        // The new table holds no branch values: the side-branch driver judges
        // and values every side branch again (DEC-570).
        for side in 0..MAX_BLOCKS as u32 {
            if self
                .blocks
                .get(side)
                .is_some_and(|entry| !entry.is_on_active_chain())
            {
                self.blocks.set_status(side, BlockStatus::Stored);
            }
        }
        self.rebuild_readable_heads(None);
        true
    }

    /// Record 11 for the blocks the marks exclude, one per subtree. Whatever
    /// stands on an excluded block is excluded too, so a subtree starts where
    /// the parent is not. Written before the deletion, which cannot fail.
    fn record_excluded(&self, excluded: &[bool; MAX_BLOCKS]) {
        if !logging::ON {
            return;
        }
        let is_out = |idx: u32| excluded.get(idx as usize).copied().unwrap_or(false);
        let parent = |idx: u32| {
            self.blocks
                .get(idx)
                .map_or(NONE_REF, BlockEntry::parent_ref)
        };
        let first_of = |idx: u32| {
            let mut first = idx;
            for _ in 0..MAX_BLOCKS {
                if !is_out(parent(first)) {
                    break;
                }
                first = parent(first);
            }
            first
        };
        for first in (0..MAX_BLOCKS as u32).filter(|idx| is_out(*idx) && !is_out(parent(*idx))) {
            let count = (0..MAX_BLOCKS as u32)
                .filter(|idx| is_out(*idx) && first_of(*idx) == first)
                .count();
            record!(
                debug,
                "deleted first={} count={} cause=head-marks",
                logging::name(self.blocks.get(first)),
                count
            );
        }
    }

    /// Deletes the block at `idx` and unlinks its children, which stay as
    /// fragments. Returns how many there were. The caller renews the rest.
    pub(super) fn delete_alone(&mut self, idx: u32) -> usize {
        self.blocks.delete(idx);
        let mut unlinked = 0;
        for child in 0..MAX_BLOCKS as u32 {
            if self
                .blocks
                .get(child)
                .is_some_and(|entry| entry.parent_ref() == idx)
            {
                self.blocks.set_parent_ref(child, NONE_REF);
                unlinked += 1;
            }
        }
        unlinked
    }
}
