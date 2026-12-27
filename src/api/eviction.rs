//! Capacity-pressure eviction (FR57, FR19; Story 9.6): one victim policy for a
//! full block table, a full `chain_heads` and a restart with more tips than
//! `chain_heads` holds. The order and the exceptions follow the formal model
//! (`moonblokz-model`, `blocktree.qnt`: `victim`, `admit`, `rebuilt`).

use super::restart::Unread;
use super::*;

/// The table that is full.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    /// The block table: any block of a branch frees a slot.
    Slot,
    /// `chain_heads`: only a whole branch frees an entry.
    Entry,
}

/// The block an eviction makes room for.
#[derive(Clone, Copy)]
struct Arriving<'a> {
    hash: &'a [u8; 32],
    sequence: u32,
    /// `NONE_REF` for an orphan.
    parent: u32,
}

/// Where a victim is looked for, in this order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Resort {
    /// The phase's order, own blocks exempt (DEC-522, DEC-554, DEC-563).
    Ordinary,
    /// A branch with an own block, whole: outside Ready (DEC-563), and in
    /// Ready for a rebuild (DEC-590).
    OwnBranch,
    /// Ready, block table: the tip of a branch that waits for the arriving
    /// block (DEC-560).
    WaitingTip,
    /// Ready, block table, extension of the active head: the own branch that
    /// forks lowest, whole (DEC-558).
    OwnYields,
}

/// A chosen eviction: the blocks from `tip` down to, not including, `keep`.
#[derive(Clone, Copy)]
pub(super) struct Victim {
    tip: u32,
    /// The first block that stays, or `NONE_REF` when the branch goes down to
    /// its lowest held block.
    keep: u32,
}

/// What an arriving block costs, chosen before anything changes (DEC-564).
#[derive(Clone, Copy)]
pub(super) enum Eviction {
    /// Room in both tables.
    None,
    /// The block table is full: before the slot is taken.
    BeforeSlot(Victim),
    /// Only `chain_heads` is full: after the block is judged and saved.
    BeforeEntry(Victim),
}

/// A tip as the eviction order sees it.
struct Candidate {
    tip: u32,
    sequence: u32,
    hash: [u8; 32],
    /// The class and the class's first key; the lower goes first. Ready: an
    /// unconnected branch `(0, u32::MAX − distance)`, a connected one `(1,
    /// value)`; [`Resort::OwnYields`]: `(waits, fork)`. Elsewhere `(0, 0)`, at
    /// a rebuild `(1, 0)` for a branch FR2 could take (DEC-655).
    key: (u8, u64),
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
    /// The eviction an arriving block needs (FR57; DEC-564, DEC-566): none,
    /// one branch, or `Err(TableFull)` when nothing may go. Changes nothing.
    /// A block that needs a slot and an entry takes the `chain_heads` victim
    /// alone, whose whole branch frees both; only without one the block
    /// table's, if every tip then has an entry.
    pub(super) fn plan_eviction(
        &self,
        hash: &[u8; 32],
        sequence: u32,
        parent: Option<u32>,
    ) -> Result<Eviction, AdmitError> {
        let slot = self.blocks.next_free_index().is_none();
        let entry = self
            .chain_heads
            .needs_entry(&self.blocks, parent, hash, sequence);
        if !slot && !entry {
            return Ok(Eviction::None);
        }
        let kept = self.kept_branches();
        let arriving = Arriving {
            hash,
            sequence,
            parent: parent.unwrap_or(NONE_REF),
        };
        if entry && let Some(victim) = self.victim(Need::Entry, Some(arriving), kept) {
            return Ok(if slot {
                Eviction::BeforeSlot(victim)
            } else {
                Eviction::BeforeEntry(victim)
            });
        }
        if slot
            && let Some(victim) = self.victim(Need::Slot, Some(arriving), kept)
            && (!entry || self.frees_entry(victim.keep, arriving.parent))
        {
            return Ok(Eviction::BeforeSlot(victim));
        }
        Err(AdmitError::TableFull)
    }

    /// Builds `chain_heads` from the block table, for the restart (FR59) and
    /// the re-entry to Collecting (DEC-205). The counts come first: an
    /// eviction stops at a block another branch needs. While there are more
    /// tips than entries, one branch goes, never one of
    /// [`Self::kept_branches`], own branches last (DEC-563). Outside Ready the
    /// blocks the head marks exclude go before all that (DEC-467). Returns the
    /// first tail-point that could not be read for its missing parent's hash.
    pub(super) fn rebuild_chain_heads(&mut self) -> Option<Unread> {
        if !self.is_ready() {
            self.drop_blocks_the_marks_exclude();
        }
        ChainHeadsTable::<MAX_BRANCH_COUNT>::recompute_head_ref_counts(&mut self.blocks);
        let mut tips = self.tips();
        // Of four tips one is neither the active head (block #0) nor kept.
        const { assert!(MAX_BRANCH_COUNT >= 3) };
        while count(&tips) > MAX_BRANCH_COUNT {
            // Again after each eviction: one can change the tentative
            // configuration, and `W` and `H` with it (DEC-567).
            let kept = self.kept_branches();
            // There is a victim, an own branch as the last resort (DEC-563,
            // DEC-590); the guard only ends the loop.
            let Some(victim) = self.victim(Need::Entry, None, kept) else {
                break;
            };
            self.evict(victim, logging::no_name());
            tips = self.tips();
        }
        self.chain_heads.rebuild_from_blocks(&self.blocks, &tips);
        self.seed_missing_parent_hashes()
    }

    /// The tips of the block tree: every block no held block names as its
    /// parent. One pass, one flag per slot.
    pub(super) fn tips(&self) -> [bool; MAX_BLOCKS] {
        let mut tips = [false; MAX_BLOCKS];
        for (idx, tip) in tips.iter_mut().enumerate() {
            *tip = self.blocks.get(idx as u32).is_some();
        }
        for idx in 0..MAX_BLOCKS as u32 {
            if let Some(entry) = self.blocks.get(idx)
                && let Some(parent) = tips.get_mut(entry.parent_ref() as usize)
            {
                *parent = false;
            }
        }
        tips
    }

    /// The branch that goes for `need`, or `None`. The active chain never
    /// does, nor a branch with a block of `kept`.
    #[inline(never)]
    fn victim(&self, need: Need, arriving: Option<Arriving<'_>>, kept: [u32; 2]) -> Option<Victim> {
        let extends = arriving
            .is_some_and(|b| b.parent != NONE_REF && b.parent == self.active_chain_head_idx);
        let resorts: &[Resort] = match (self.is_ready(), need) {
            // Only a rebuild has no arriving block; in Ready, after a corrupt
            // slot was released (DEC-590).
            (true, Need::Entry) if arriving.is_none() => &[Resort::Ordinary, Resort::OwnBranch],
            (true, Need::Entry) => &[Resort::Ordinary],
            (true, Need::Slot) if extends => {
                &[Resort::Ordinary, Resort::WaitingTip, Resort::OwnYields]
            }
            (true, Need::Slot) => &[Resort::Ordinary, Resort::WaitingTip],
            // An arriving block takes no own branch for an entry; a restart
            // has to (DEC-563).
            (false, Need::Entry) if arriving.is_some() => &[Resort::Ordinary],
            (false, _) => &[Resort::Ordinary, Resort::OwnBranch],
        };
        resorts
            .iter()
            .find_map(|resort| self.victim_by(*resort, need, arriving, kept))
    }

    /// The first branch in the resort's order that may go. Blocks are read
    /// only for the candidates tried, and for a tie of FR57's order.
    fn victim_by(
        &self,
        resort: Resort,
        need: Need,
        arriving: Option<Arriving<'_>>,
        kept: [u32; 2],
    ) -> Option<Victim> {
        let mut tips = self.tips();
        if let Some(tip) = tips.get_mut(self.active_chain_head_idx as usize) {
            *tip = false;
        }
        // At most one round per tip.
        for _ in 0..MAX_BLOCKS {
            let mut first: Option<Candidate> = None;
            for (idx, _) in tips.iter().enumerate().filter(|(_, tip)| **tip) {
                if let Some(candidate) = self.candidate(resort, idx as u32, arriving)
                    && first
                        .as_ref()
                        .is_none_or(|best| self.goes_before(resort, &candidate, best))
                {
                    first = Some(candidate);
                }
            }
            let tip = first?.tip;
            if let Some(keep) = self.first_kept(resort, need, tip, arriving, kept) {
                return Some(Victim { tip, keep });
            }
            tips[tip as usize] = false;
        }
        None
    }

    /// `tip`'s place in the resort's order; `None` when it is no candidate: a
    /// branch that waits for the arriving block is one only as a last resort
    /// (DEC-555).
    fn candidate(
        &self,
        resort: Resort,
        tip: u32,
        arriving: Option<Arriving<'_>>,
    ) -> Option<Candidate> {
        let entry = self.blocks.get(tip)?;
        let sequence = entry.sequence();
        let waits = arriving.is_some_and(|b| {
            self.chain_heads
                .waits_for(&self.blocks, tip, b.hash, b.sequence)
        });
        let admitted = match resort {
            Resort::Ordinary | Resort::OwnBranch => !waits,
            Resort::WaitingTip => waits,
            Resort::OwnYields => true,
        };
        if !admitted {
            return None;
        }
        let key = if !self.is_ready() {
            // At a rebuild a branch FR2 cannot take goes first (DEC-655).
            let whole = arriving.is_none() && self.is_acquisition_candidate(tip, self.fr2_length());
            (u8::from(whole), 0)
        } else {
            let (fork, lowest) = self.branch_foot(tip);
            match self.blocks.get(self.active_chain_head_idx) {
                _ if resort == Resort::OwnYields => (u8::from(waits), u64::from(lowest)),
                Some(head) if fork == NONE_REF => {
                    let distance = sequence.abs_diff(head.sequence());
                    (0, u64::from(u32::MAX - distance))
                }
                // It starts at a stored child of the active head (DEC-562).
                _ if fork == self.active_chain_head_idx => (1, self.active_branch_value),
                // Also when it is not judged yet (DEC-570).
                _ => (1, self.chain_heads.branch_value_of(tip).unwrap_or(0)),
            }
        };
        Some(Candidate {
            tip,
            sequence,
            hash: *entry.hash(),
            key,
        })
    }

    /// The active block the branch of `tip` starts on (`NONE_REF` when its
    /// ancestry does not reach the active chain) and the sequence of its
    /// lowest held block above that. RAM only.
    fn branch_foot(&self, tip: u32) -> (u32, u32) {
        let (mut cur, mut lowest) = (tip, 0);
        for _ in 0..MAX_BLOCKS {
            match self.blocks.get(cur) {
                Some(entry) if entry.is_on_active_chain() => return (cur, lowest),
                Some(entry) => {
                    lowest = entry.sequence();
                    cur = entry.parent_ref();
                }
                None => break,
            }
        }
        (NONE_REF, lowest)
    }

    /// `true` iff `a` goes before `b`: the key; then in Ready's order for two
    /// unconnected branches the hash (DEC-188), for two connected ones FR57's
    /// tip sequence, tip creator, hash; elsewhere the tip sequence, the hash.
    /// The creators are read only when they decide; a failed read leaves the
    /// hash to decide, for this pair: among three tied branches the slot order
    /// may then matter.
    fn goes_before(&self, resort: Resort, a: &Candidate, b: &Candidate) -> bool {
        if a.key != b.key {
            return a.key < b.key;
        }
        let ranked = self.is_ready() && resort != Resort::OwnYields;
        let connected = a.key.0 == 1;
        if a.sequence != b.sequence && (!ranked || connected) {
            return a.sequence < b.sequence;
        }
        if ranked
            && connected
            && let (Some((creator_a, _)), Some((creator_b, _))) =
                (self.header_at(a.tip), self.header_at(b.tip))
            && creator_a != creator_b
        {
            return creator_a < creator_b;
        }
        a.hash < b.hash
    }

    /// The first block that stays when the branch of `tip` goes for `need`, or
    /// `None` when it may not go. The walk stops at the active chain and at a
    /// block another branch needs; at the block table it also stops above the
    /// topmost own block, unless the resort takes own blocks (DEC-557). The
    /// arriving block's parent never goes (DEC-555): at `chain_heads` the
    /// arriving block shares it, so the walk stops there.
    fn first_kept(
        &self,
        resort: Resort,
        need: Need,
        tip: u32,
        arriving: Option<Arriving<'_>>,
        kept: [u32; 2],
    ) -> Option<u32> {
        let parent = arriving.map_or(NONE_REF, |b| b.parent);
        let own_stay = matches!(resort, Resort::Ordinary | Resort::WaitingTip);
        // An unconnected branch gives only its tip for a slot (DEC-560).
        let tip_only = need == Need::Slot
            && self.is_ready()
            && resort != Resort::OwnYields
            && self.branch_foot(tip).0 == NONE_REF;
        let mut cur = tip;
        for _ in 0..MAX_BLOCKS {
            let Some(entry) = self.blocks.get(cur) else {
                break;
            };
            if entry.is_on_active_chain() || entry.head_ref_count() > 1 {
                break;
            }
            if kept.contains(&cur) {
                return None;
            }
            if cur == parent {
                match need {
                    Need::Entry => break,
                    Need::Slot => return None,
                }
            }
            if own_stay && self.is_kept_own(cur) {
                match need {
                    Need::Entry => return None,
                    Need::Slot => break,
                }
            }
            cur = entry.parent_ref();
            if tip_only {
                break;
            }
        }
        (cur != tip && (need == Need::Slot || self.frees_entry(cur, parent))).then_some(cur)
    }

    /// `true` iff the entry of a branch that goes down to `keep` is free
    /// afterwards: `keep` is no tip then, because another branch or the
    /// arriving block continues it. The active head left childless takes the
    /// entry back (DEC-562, DEC-568).
    fn frees_entry(&self, keep: u32, parent: u32) -> bool {
        keep == NONE_REF
            || keep == parent
            || self
                .blocks
                .head_ref_count(keep)
                .is_none_or(|branches| branches > 1)
    }

    /// `true` iff `idx` is an own block an ordinary eviction leaves: in Ready
    /// one above `S_tail`, elsewhere any (DEC-554, DEC-563). One header read;
    /// a failed one counts as own.
    fn is_kept_own(&self, idx: u32) -> bool {
        let below_window = self
            .blocks
            .get(self.snake_chain_tail_idx)
            .zip(self.blocks.get(idx))
            .is_some_and(|(tail, entry)| entry.sequence() <= tail.sequence());
        !below_window
            && self
                .header_at(idx)
                .is_none_or(|(creator, _)| creator == self.local_node_id)
    }

    /// Deletes the victim's blocks and repairs what named them: the entry
    /// moves to the new tip if there is one, and the tentative configuration
    /// is loaded again from another block if its own went (DEC-567).
    /// `arriving` is the block that needs the room, for the record.
    #[inline(never)]
    pub(super) fn evict(&mut self, victim: Victim, arriving: Note<Name>) {
        let Victim { tip, keep } = victim;
        let config = self.config_source();
        let evicted = logging::name(self.blocks.get(tip));
        let evicted_value = Note::new(|| logging::OrNone(self.known_value(tip)));
        // The value of the branch without the evicted blocks, when `keep` may
        // become its tip.
        let value = self
            .blocks
            .get(tip)
            .filter(|entry| entry.status() == BlockStatus::Connected)
            .filter(|_| self.blocks.head_ref_count(keep) == Some(1))
            .and_then(|_| self.chain_heads.branch_value_of(tip))
            .and_then(|value| Some(value.saturating_sub(self.segment_value(tip, keep)?)));
        let mut count = 0;
        let mut cur = tip;
        while cur != keep {
            let Some(parent) = self.blocks.get(cur).map(|entry| entry.parent_ref()) else {
                break;
            };
            self.blocks.delete(cur);
            count += 1;
            cur = parent;
        }
        self.chain_heads
            .on_blocks_deleted(&mut self.blocks, &[tip], keep);
        // A side branch lost its tip: its value follows, or, when that is
        // unknown, the side-branch driver judges and values it again; until
        // then it ranks as one never valued (DEC-570).
        if self.chain_heads.is_head(keep)
            && self
                .blocks
                .get(keep)
                .is_some_and(|entry| !entry.is_on_active_chain())
        {
            if value.is_none() {
                self.blocks.set_status(keep, BlockStatus::Stored);
            }
            self.chain_heads.set_branch_value(keep, value.unwrap_or(0));
        }
        record!(
            debug,
            "evicted tip={} count={} value={} room_for={}",
            evicted,
            count,
            evicted_value,
            arriving
        );
        self.reload_lost_configuration(config, "evicted");
    }

    /// Loads the tentative configuration again from another block if the one it
    /// came from was just deleted (DEC-567). Only outside Ready, where the vote
    /// engine is empty: loading another configuration parameterizes it.
    /// `source` is that block's name, taken before the deletion.
    pub(super) fn reload_lost_configuration(&mut self, source: Note<Name>, cause: &'static str) {
        let idx = self.tentative_config_block_idx;
        if idx != NONE_REF && self.blocks.get(idx).is_none() {
            self.drop_tentative_config(source, cause);
            self.reestablish_tentative_chain_config();
        }
    }
}

fn count(tips: &[bool]) -> usize {
    tips.iter().filter(|tip| **tip).count()
}
