//! FR22 branch comparison and the FR23 reversible chain switch (Stories 6.2,
//! 6.3; DEC-171).

use super::*;
use crate::reconciliation::SwitchRefusal;

/// An upper bound on a balance block's entries (the payload also carries
/// its header): the owner list a committed-block undo copies before its
/// seed-source scan (Story 6.3 AC2).
const MAX_BALANCE_ENTRIES: usize = MAX_PAYLOAD_SIZE / NODE_INFO_SIZE;

/// What an FR70 twin check found (Story 6.12 AC2, DEC-273).
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(super) enum Twin {
    /// Another creator: an honest fork.
    No,
    /// The candidate block claims the active block's creator but its creator
    /// signature is invalid under that creator's key, which every branch
    /// through the parent shares: exact evidence against it.
    Forged,
    /// A twin; `verified_now` when this check verified the candidate block's
    /// signature, for a caller that may mark it (DEC-157).
    Yes { verified_now: bool },
    /// A read failed, or the key was not derivable (only under pre-seed
    /// trust, DEC-157): not evidence either way, so the producer builds
    /// nothing (DEC-452).
    Unknown,
}

/// The equivocator of a fact block from its table entry, `None` where node ids
/// can be larger than the entry holds.
fn filtered(node: u16, max_nodes: usize) -> logging::OrNone<u16> {
    logging::OrNone((!super::fact::ids_exceed_filter(max_nodes)).then_some(node))
}

/// The block a switch failed on, the value of its parent's branch and the
/// cause of its deletion.
type Offender = (u32, u64, Cause);

/// A tip that may not be taken, with its value and sequence.
type Refused = Note<Option<(u32, (Option<u64>, u32))>>;

/// What the end record of a switch tells.
struct SwitchEnd {
    undone: Note<u32>,
    applied: Note<u32>,
    cause: Cause,
}

impl SwitchEnd {
    fn new() -> Self {
        Self {
            undone: Note::new(|| 0),
            applied: Note::new(|| 0),
            cause: logging::cause("none"),
        }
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
    /// The FR21 rank of a valued side head — Connected, and named by a
    /// `chain_heads` entry with its value (DEC-144) — from RAM only (D4).
    fn head_rank(&self, head: u32) -> Option<Rank> {
        let entry = self.blocks.get(head)?;
        if entry.status() != BlockStatus::Connected {
            return None;
        }
        Some(Rank {
            value: self.chain_heads.branch_value_of(head)?,
            len: entry.len(),
            hash: *entry.hash(),
        })
    }

    /// The FR21 rank of the active branch: `active_branch_value` (never an
    /// entry, DEC-144) with the active tip's size and hash.
    fn active_rank(&self) -> Option<Rank> {
        let entry = self.blocks.get(self.active_chain_head_idx)?;
        Some(Rank {
            value: self.active_branch_value,
            len: entry.len(),
            hash: *entry.hash(),
        })
    }

    /// FR21 operational admissibility of a side head on the current window
    /// (Story 6.2 D3, DEC-154; [`crate::branch_value::is_admissible`]).
    fn is_admissible_head(&self, head: u32) -> bool {
        let (Some(tail), Some(top), Some(tip), Some(w)) = (
            self.blocks.get(self.snake_chain_tail_idx),
            self.blocks.get(self.active_chain_head_idx),
            self.blocks.get(head),
            self.active_chain_length(),
        ) else {
            return false;
        };
        crate::branch_value::is_admissible(tail.sequence(), top.sequence(), tip.sequence(), w)
    }

    /// Keeps the higher-ranked admissible valued side head in `best`.
    pub(super) fn consider(&self, best: &mut Option<(u32, Rank)>, head: u32) {
        if head == self.active_chain_head_idx || !self.is_admissible_head(head) {
            return;
        }
        let Some(rank) = self.head_rank(head) else {
            return;
        };
        if best.as_ref().is_none_or(|(_, top)| rank.outranks(top)) {
            *best = Some((head, rank));
        }
    }

    /// FR22 (Story 6.2 D1, DEC-152): the head an FR23 switch should go to,
    /// if any. `candidates` are the heads this admission valued — the block
    /// judged at intake and the side-branch driver's best — or, after a failed
    /// switch, every side head (DEC-574). Anything no longer a valued Connected
    /// head (the active extension, a Stored block, a block an orphan merged
    /// away, a fork the tail advance released) drops out. The highest-ranked
    /// admissible one wins iff it outranks the active branch. RAM only; with no
    /// candidate, nothing is read.
    pub(super) fn switch_target(
        &self,
        candidates: impl IntoIterator<Item = Option<u32>>,
    ) -> Option<u32> {
        let mut best = None;
        let mut refused = Note::new(|| None);
        for head in candidates.into_iter().flatten() {
            self.consider(&mut best, head);
            refused = self.higher_refused(refused, head);
        }
        let Some((head, rank)) = best else {
            if let Some((head, _)) = refused.get().flatten() {
                let short = !self.is_admissible_head(head);
                self.record_comparison(
                    head,
                    logging::cause(if short { "too-short" } else { "no-value" }),
                );
            }
            return None;
        };
        if !rank.outranks(&self.active_rank()?) {
            self.record_comparison(head, logging::cause("lower"));
            return None;
        }
        Some(head)
    }

    /// For record 15: of the tips that may not be taken, the one with the
    /// highest value, then sequence. A block this call moved past is no tip.
    #[inline(always)]
    fn higher_refused(&self, best: Refused, head: u32) -> Refused {
        Note::new(|| {
            let best = best.get().flatten();
            let entry = self
                .blocks
                .get(head)
                .filter(|entry| !entry.is_on_active_chain() && self.chain_heads.is_head(head));
            let key = entry.map(|entry| (self.known_value(head), entry.sequence()));
            match key {
                Some(key) if best.is_none_or(|(_, top)| key > top) => Some((head, key)),
                _ => best,
            }
        })
    }

    /// The value of the side branch up to `tip`, once it is judged.
    pub(super) fn known_value(&self, tip: u32) -> Option<u64> {
        self.blocks
            .get(tip)
            .filter(|entry| entry.status() == BlockStatus::Connected)
            .and_then(|_| self.chain_heads.branch_value_of(tip))
    }

    /// Record 15: `result` says what the comparison with the active branch led
    /// to.
    fn record_comparison(&self, tip: u32, result: Cause) {
        record!(
            debug,
            "compare tip={} value={} active={} result={}",
            logging::name(self.blocks.get(tip)),
            logging::OrNone(self.known_value(tip)),
            self.active_branch_value,
            result
        );
    }

    /// FR70 (Story 6.12 AC2, DEC-273): whether `x` is a twin of the active
    /// block `y`, two children of one retained parent. Two entries at one
    /// sequence never share a hash (FR11), so they are twins when they have one
    /// creator and `x`'s creator signature is valid (`y` is committed). `y`'s
    /// creator is seeded on the prefix both blocks share, so the key the check
    /// uses is the one every branch through the parent uses. The signature is
    /// verified only when the creators match and bit 5 is unset; `&self`: the
    /// caller marks the bit.
    /// No state is kept: the check reads both blocks each time, one after the
    /// other into its one read buffer (DEC-136).
    pub(super) fn twin_of(&self, x: u32, y: u32) -> Twin {
        let (twin, creator) = self.compare_twins(x, y);
        if let Some(creator) = creator {
            self.record_twin(
                !matches!(twin, Twin::Forged),
                creator,
                self.blocks.get(x).map(|x| (x.sequence(), *x.hash())),
                y,
            );
        }
        twin
    }

    /// Record 24: `block` claims the creator of the active block at `active`,
    /// and its signature is valid or not. A valid twin is told once, though
    /// every scan meets it again.
    pub(super) fn record_twin(
        &self,
        valid: bool,
        creator: u32,
        block: Option<(u32, [u8; HASH_SIZE])>,
        active: u32,
    ) {
        let Some((sequence, hash)) = block.filter(|_| logging::ON) else {
            return;
        };
        if valid && !self.twins_told.is_new(NonConflictRing::key_of(&hash)) {
            return;
        }
        record!(
            debug,
            "twin state={} creator={creator} block={} active={}",
            if valid { "found" } else { "forged" },
            logging::name_of(sequence, &hash),
            logging::name(self.blocks.get(active))
        );
    }

    /// [`Self::twin_of`], and the creator both blocks claim when it could be
    /// judged.
    #[inline(never)]
    fn compare_twins(&self, x: u32, y: u32) -> (Twin, Option<u32>) {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let Some(creator) = self.view_retained(y, &mut buf).map(|view| view.creator()) else {
            return (Twin::Unknown, None);
        };
        let Some(verified) = self
            .blocks
            .get(x)
            .map(|entry| entry.is_signature_verified())
        else {
            return (Twin::Unknown, None);
        };
        let Some(view) = self.view_retained(x, &mut buf) else {
            return (Twin::Unknown, None);
        };
        if view.creator() != creator {
            return (Twin::No, None);
        }
        let twin = if verified {
            Twin::Yes {
                verified_now: false,
            }
        } else {
            match self.verify_block_creator_signature(&view) {
                Some(true) => Twin::Yes { verified_now: true },
                Some(false) => Twin::Forged,
                None => return (Twin::Unknown, None),
            }
        };
        (twin, Some(creator))
    }

    /// FR22's one comparison and the FR23 switch it may run. A switch whose
    /// restore failed leaves a chain shorter than the window and horizon that
    /// every ready-state rule assumes, so the node re-enters collecting
    /// (DEC-205); a re-entry that reaches `Ready` again runs the restart's one
    /// comparison, and a second restore failure re-enters without a further
    /// one (the next FR22 trigger compares). Each comparison has its own retry
    /// ([`Self::switch_with_retry`]); at most two switches complete per call.
    pub(super) fn compare_and_switch(&mut self, candidates: [Option<u32>; 2]) {
        let mut candidates = candidates;
        for comparisons_left in [true, false] {
            // A Ready entry whose recount failed left the currency total stale
            // (DEC-390), and a program may read it: no walk before the root
            // re-enters, or it could condemn a valid block (DEC-579).
            if self.reentry_due {
                return;
            }
            let Some(given_up) = self.switch_with_retry(candidates) else {
                return;
            };
            let Some(driver_best) = self.reenter_collecting_from(given_up) else {
                return;
            };
            if !comparisons_left {
                return;
            }
            candidates = [None, driver_best];
        }
    }

    /// The switch toward the best of `candidates` and, while a switch fails on
    /// evidence, toward the best of all side heads (DEC-193 as amended by
    /// DEC-574): the heads the admission did not name matter too, first of all
    /// the failed branch's valid rest, whose entry the deletion moved to its
    /// new tip. Each round deletes at least one block, which bounds the loop.
    /// A local failure or a refused switch deletes nothing, so the same head
    /// would come first again: it ends the call's comparison (DEC-575).
    /// Returns the head given up when the node must re-enter collecting: the
    /// restore failed, or an evidence check on the walk could not restore the
    /// vote engine (Story 6.7 AC8) — before any further walk.
    fn switch_with_retry(&mut self, candidates: [Option<u32>; 2]) -> Option<Note<logging::Name>> {
        let mut target = self.switch_target(candidates);
        for _ in 0..MAX_BLOCKS {
            let Some(head) = target else {
                break;
            };
            // A failed restore leaves the head where the walk stopped.
            let before = self.head_name();
            let outcome = self.switch_toward(head);
            if matches!(outcome, SwitchOutcome::RestoreFailed) {
                self.name_reentry(logging::cause("switch-restore"));
                return Some(before);
            }
            if self.reentry_due {
                return Some(self.head_name());
            }
            if !matches!(outcome, SwitchOutcome::Deleted) {
                break;
            }
            target = self.switch_target(
                (0..MAX_BRANCH_COUNT).map(|slot| self.chain_heads.connected_head_at(slot)),
            );
        }
        None
    }

    /// DEC-205: `Ready → Collecting` over the retained tree, then the
    /// acquisition spine a restart drives (FR59 steps 2–5). Nothing durable
    /// changed — a switch writes no block bytes and defers its releases — so
    /// the tree is the node's durable footprint, and the FR2 stopping
    /// condition applies unchanged: a window-anchored segment qualifies at
    /// `W + H` (DEC-177). The derived state is discarded as the FR5 recovery
    /// discards it, the marking and statuses go back to collecting's (every
    /// block Stored, block #0 the root if retained), and `chain_heads` is
    /// rebuilt from the tree ([`Self::leave_ready`]). The FR8 lock is
    /// irrevocable and stays. Returns the side-branch driver's best when the
    /// spine reached `Ready`.
    ///
    /// After the release of a corrupt slot the node is in Collecting already
    /// (DEC-587), and only the spine runs.
    pub(super) fn reenter_collecting(&mut self) -> Option<Option<u32>> {
        self.reenter_collecting_from(self.head_name())
    }

    /// [`Self::reenter_collecting`] with the name of the head given up.
    fn reenter_collecting_from(&mut self, given_up: Note<logging::Name>) -> Option<Option<u32>> {
        if self.is_ready() {
            self.leave_ready(given_up);
        }
        self.reentry_due = false;
        if self.chain_config.active_configuration().is_none()
            || self.drive_dominant_chain_acquisition()
        {
            self.record_collecting();
        }
        // Story 6.1 AC3: side branches are valued after the Ready entry.
        self.is_ready().then(|| self.connect_side_branches())
    }

    /// Asks the call's root for the return to Collecting, when `due`.
    #[inline(always)]
    pub(super) fn ask_reentry(&mut self, due: bool, cause: Cause) {
        self.name_reentry(cause);
        self.reentry_due |= due;
    }

    /// Names the cause of a return to Collecting for its record. Once the
    /// return is due the cause stays: a later fault follows from it.
    #[inline(always)]
    pub(super) fn name_reentry(&mut self, cause: Cause) {
        if !self.reentry_due {
            self.reentry_cause = cause;
        }
    }

    /// `Ready → Collecting` alone, without a new acquisition: the first half
    /// of [`Self::reenter_collecting`]. `given_up` is the head's name, for the
    /// record: a released slot no longer has it.
    pub(super) fn leave_ready(&mut self, given_up: Note<logging::Name>) {
        let dropped = Note::new(|| self.mempool.entry_count());
        #[cfg(test)]
        crate::approval::test_seams::count(&crate::approval::test_seams::READY_EXITS);
        // Story 6.6 AC4: the accumulator is Ready-state work.
        self.approval.clear();
        // Story 8.5: the grace schedule too, as at a not-Ready end, so a
        // return to Ready in the same root is not on the old origin (code
        // review RP5).
        self.grace_state = super::grace::GraceState::Unarmed;
        self.grace_marker = 0;
        self.grace_told.forget();
        self.support_off_told.forget();
        // DEC-315: the mempool restarts empty, as after FR59's restart; no
        // FR32 trigger exists for the FR3 → Ready return.
        self.mempool.clear();
        // DEC-371: nothing is left to re-judge.
        self.reevaluation_due = false;
        self.active_open_run = NO_OPEN_RUN;
        // Story 6.7 AC8: this re-entry is the one a failed restore asked for.
        self.reentry_due = false;
        self.node_info.reset();
        self.reset_vote_engine();
        for idx in 0..MAX_BLOCKS as u32 {
            self.blocks.clear_available_utxo(idx);
            self.blocks.set_on_active_chain(idx, false);
            self.blocks.set_status(idx, BlockStatus::Stored);
        }
        self.active_chain_head_idx = NONE_REF;
        self.snake_chain_tail_idx = NONE_REF;
        self.active_branch_value = 0;
        for idx in 0..MAX_BLOCKS as u32 {
            if self
                .blocks
                .get(idx)
                .is_some_and(|entry| entry.sequence() == 0)
            {
                self.blocks.set_on_active_chain(idx, true);
                self.active_chain_head_idx = idx;
                break; // the single-genesis guard admits at most one block #0
            }
        }
        self.stalled.forget();
        self.creation_told.forget();
        self.enter_phase(LifecyclePhase::Collecting);
        self.rebuild_readable_heads(None);
        record!(
            info,
            "phase from=ready to=collecting cause={} head={} given_up={} dropped={}",
            self.reentry_cause,
            self.head_name(),
            given_up,
            dropped
        );
    }

    /// The FR23 chain switch toward `head` (FR22; Story 6.3, DEC-166..171,
    /// DEC-204): an atomic, in-place walk — back from the active head to the
    /// common ancestor by exact per-block inverses, then forward to `head`
    /// through the shared Tier-3 step — that completes, or restores the
    /// original chain exactly, or, after a second fault while restoring, stops
    /// for [`Self::compare_and_switch`] to re-enter collecting (AC6, DEC-205).
    /// It runs inside this call, so no
    /// query or event surface sees a blend of the two branches (FR24), and it
    /// writes no block bytes. The walk is these `Blockchain` methods, not
    /// `reconciliation.rs` (D6, DEC-171): the fields are private to `api`.
    ///
    /// The mempool follows the walk through the step pair (FR32, DEC-365):
    /// each undone block's transactions return as Deferred entries
    /// (`undo_committed_block`), each applied block's leave
    /// (`commit_block`), and the window expiry runs first in the commit — the
    /// restore takes the same path and expires at its end.
    pub(super) fn switch_toward(&mut self, head: u32) -> SwitchOutcome {
        #[cfg(test)]
        crate::approval::test_seams::count(&crate::approval::test_seams::SWITCH_ATTEMPTS);
        let Some(ancestor) = self.common_ancestor(head) else {
            self.record_comparison(head, logging::cause("no-common-block"));
            return SwitchOutcome::NotAdmitted;
        };
        if let Err(refusal) = self.in_place_switch_allowed(ancestor) {
            self.record_comparison(
                head,
                match refusal {
                    SwitchRefusal::Local => {
                        logging::because("local", &ProcessingError::MissingBlock)
                    }
                    _ => logging::why(&refusal),
                },
            );
            return SwitchOutcome::NotAdmitted;
        }
        match self.switch_signature_prepass(head, ancestor) {
            PrePass::Clean => self.record_comparison(head, logging::cause("taken")),
            PrePass::Local(err) => {
                self.record_comparison(head, logging::because("local", &err));
                return SwitchOutcome::Kept;
            }
            PrePass::Invalid { block, through } => {
                // No projection was mutated (the pre-pass only marked the
                // signatures it verified): delete the forgery, and give the
                // entry retargeted onto its parent the value below it.
                let value = self
                    .chain_heads
                    .branch_value_of(head)
                    .map(|value| value.saturating_sub(through));
                self.record_comparison(head, logging::cause("forged"));
                self.delete_offender(block, value, logging::cause("forged"));
                return SwitchOutcome::Deleted;
            }
        }
        let from = self.head_name();
        let to = logging::name(self.blocks.get(head));
        let fork = logging::name(self.blocks.get(ancestor));
        let above = Note::new(|| self.blocks.get(ancestor).map(BlockEntry::sequence));
        let old_top = Note::new(|| {
            self.blocks
                .get(self.active_chain_head_idx)
                .map_or(0, BlockEntry::sequence)
        });
        record!(info, "switch from={} to={} ancestor={}", from, to, fork);
        let mut end = SwitchEnd::new();
        let outcome = self.carry_out_switch(head, ancestor, &mut end);
        if matches!(outcome, SwitchOutcome::Switched) {
            record!(
                info,
                "switch-end from={} to={} ancestor={} undone={} applied={} result=done",
                from,
                to,
                fork,
                end.undone,
                end.applied
            );
            self.record_new_heads(above, old_top);
        } else {
            record!(
                warn,
                "switch-end from={} to={} ancestor={} undone={} applied={} result={} cause={}",
                from,
                to,
                fork,
                end.undone,
                end.applied,
                if matches!(outcome, SwitchOutcome::RestoreFailed) {
                    "restore-failed"
                } else {
                    "abandoned"
                },
                end.cause
            );
        }
        outcome
    }

    /// Notes how far the walk came, before a failed one goes back: `undoing`
    /// while it still undoes the old branch.
    #[inline(always)]
    fn note_steps(
        &self,
        end: &mut SwitchEnd,
        ancestor: u32,
        old_head: u32,
        undoing: bool,
        cause: Cause,
    ) {
        let sequence = |idx| self.blocks.get(idx).map_or(0, BlockEntry::sequence);
        let at = || sequence(self.active_chain_head_idx);
        let lowest = || if undoing { at() } else { sequence(ancestor) };
        *end = SwitchEnd {
            undone: Note::new(|| sequence(old_head).saturating_sub(lowest())),
            applied: Note::new(|| at().saturating_sub(lowest())),
            cause,
        };
    }

    /// Record 32: the block table, all in RAM, lost a block of the walk toward
    /// `head`.
    fn record_lost_step(&self, site: &'static str, head: u32) {
        record!(
            error,
            "impossible site={} tip={} at={}",
            site,
            logging::name(self.blocks.get(head)),
            self.head_name()
        );
    }

    /// The walk of [`Self::switch_toward`] after its checks; `end` gets what
    /// its record tells.
    #[inline(always)]
    fn carry_out_switch(&mut self, head: u32, ancestor: u32, end: &mut SwitchEnd) -> SwitchOutcome {
        let old_head = self.active_chain_head_idx;
        let old_value = self.active_branch_value;

        // AC3 — the backward walk; each undo re-adds its block's
        // transactions to the mempool (FR32 (1)).
        while self.active_chain_head_idx != ancestor {
            if let Err(err) = self.undo_active_head() {
                self.note_steps(end, ancestor, old_head, true, logging::why(&err));
                return self.restore_original(ancestor, old_head, old_value, None);
            }
        }

        // AC4 — the forward replay, with the tail advances against a virtual
        // tail and released only at the commit (D3, DEC-168); each commit
        // removes its block's transactions from the mempool (FR32 (2)).
        //
        // Story 6.4 D2: the active set follows the virtual window — each
        // replayed block enters it, and each virtual advance removes the block
        // that leaves it, whose creator the previous advance read (the
        // physical tail's is kept). A failure unwinds those removals before the
        // restore ([`Self::abort_switch`]).
        let mut virtual_tail = self.snake_chain_tail_idx;
        let mut virtual_tail_creator = self.active_set.tail_creator();
        let mut advances = 0usize;
        let mut released_value = 0u64;
        while self.active_chain_head_idx != head {
            let Some(next) = self.next_toward(head) else {
                self.record_lost_step("switch-next", head);
                self.note_steps(end, ancestor, old_head, false, logging::cause("next-block"));
                return self.abort_switch(ancestor, old_head, old_value, None, advances);
            };
            match self.apply_stored_child(next, virtual_tail) {
                ChildStep::Applied {
                    advance,
                    value,
                    creator,
                    ..
                } => {
                    self.promote_replayed(next, value, creator);
                    if let Some(step) = advance {
                        let Some(successor) = self.tail_successor(virtual_tail) else {
                            self.record_lost_step("switch-successor", head);
                            self.note_steps(end, ancestor, old_head, false, logging::cause("tail"));
                            return self
                                .abort_switch(ancestor, old_head, old_value, None, advances);
                        };
                        virtual_tail = successor;
                        advances += 1;
                        released_value = released_value.saturating_add(step.value);
                        self.active_set.remove(virtual_tail_creator);
                        virtual_tail_creator = step.creator;
                    }
                }
                ChildStep::Invalid(err) => {
                    self.note_steps(end, ancestor, old_head, false, logging::why(&err));
                    // `next`'s parent is the current head: its value is the
                    // active value now, before anything is undone.
                    let parent_value = self.active_branch_value;
                    return self.abort_switch(
                        ancestor,
                        old_head,
                        old_value,
                        Some((next, parent_value, logging::because("invalid", &err))),
                        advances,
                    );
                }
                ChildStep::Local(err) => {
                    self.note_steps(end, ancestor, old_head, false, logging::why(&err));
                    return self.abort_switch(ancestor, old_head, old_value, None, advances);
                }
            }
        }
        // The walk must land on the value the comparison ranked (FR21): a
        // mismatch means an inconsistent table — a local failure.
        if self.chain_heads.branch_value_of(head) != Some(self.active_branch_value) {
            record!(
                error,
                "impossible site=switch-value tip={} ranked={} reached={}",
                logging::name(self.blocks.get(head)),
                logging::OrNone(self.chain_heads.branch_value_of(head)),
                self.active_branch_value
            );
            self.note_steps(end, ancestor, old_head, false, logging::cause("value"));
            return self.abort_switch(ancestor, old_head, old_value, None, advances);
        }
        // Every deferred release must succeed, so the commit's summed FR21
        // (iii) subtraction is exact (AC5): the physical tail is the flagged
        // root and the virtual tail lies on the new head's ancestry, the chain
        // `advance_snake_chain_tail` walks. A breach is a local failure,
        // before anything is committed.
        if advances > 0 && !self.releases_will_succeed(head, virtual_tail) {
            record!(
                error,
                "impossible site=switch-release tip={} advances={}",
                logging::name(self.blocks.get(head)),
                advances
            );
            self.note_steps(end, ancestor, old_head, false, logging::cause("release"));
            return self.abort_switch(ancestor, old_head, old_value, None, advances);
        }
        self.note_steps(end, ancestor, old_head, false, logging::cause("none"));
        // Before the commit, which may delete the undone blocks.
        self.record_undone_drops(ancestor, old_head);
        self.commit_switch(head, old_head, old_value, advances, released_value);
        if advances > 0 {
            self.active_set.set_tail_creator(virtual_tail_creator);
        }
        SwitchOutcome::Switched
    }

    /// FR64: one record for each block a completed switch made active, lowest
    /// first, with what is in RAM (DEC-636), and what it does to the credit
    /// drops. `above` is the common ancestor's sequence, `old_top` the old
    /// head's: the drops that ended below it are told.
    #[inline(always)]
    fn record_new_heads(&self, above: Note<Option<u32>>, old_top: Note<u32>) {
        if !logging::ON {
            return;
        }
        let head = self.active_chain_head_idx;
        let top = self.blocks.get(head).map(BlockEntry::sequence);
        let (Some(Some(above)), Some(top)) = (above.get(), top) else {
            return;
        };
        for sequence in above + 1..=top {
            if let Ok(Some(idx)) = self.ancestor_at(head, sequence) {
                let entry = self.blocks.get(idx);
                record!(info, "head block={}", logging::name(entry));
                self.record_drop_start(idx);
                if old_top.get().is_some_and(|old_top| sequence > old_top) {
                    self.record_drop_end(sequence);
                }
            }
        }
    }

    /// Record 25 for a fact block that is active now, without its bytes.
    fn record_drop_start(&self, idx: u32) {
        let fact = self.blocks.get(idx);
        if let Some(node) = fact.and_then(BlockEntry::equivocator_filter) {
            record!(
                info,
                "credit-drop state=starts creator={} fact={}",
                filtered(node, MAX_NODES),
                logging::name(fact)
            );
        }
    }

    /// Record 25 on the way to Ready: the drops of the fact blocks less than
    /// `H` below the head run, lowest first. Record 2 ended them when the node
    /// left Ready.
    pub(super) fn record_running_drops(&self) {
        if !logging::ON {
            return;
        }
        let head = self.active_chain_head_idx;
        let top = self.blocks.get(head).map(BlockEntry::sequence);
        let (Some(top), Some(h)) = (top, self.verification_horizon()) else {
            return;
        };
        for sequence in (top + 1).saturating_sub(h)..=top {
            if let Ok(Some(idx)) = self.ancestor_at(head, sequence) {
                self.record_drop_start(idx);
            }
        }
    }

    /// Record 25: the head at `sequence` is the last block to which the drop of
    /// a fact block `H` below applies.
    #[inline(always)]
    pub(super) fn record_drop_end(&self, sequence: u32) {
        if !logging::ON {
            return;
        }
        let fact = self
            .verification_horizon()
            .and_then(|h| {
                self.ancestor_at(self.active_chain_head_idx, sequence.checked_sub(h)?)
                    .ok()?
            })
            .and_then(|idx| self.blocks.get(idx));
        if let Some(node) = fact.and_then(BlockEntry::equivocator_filter) {
            record!(
                info,
                "credit-drop state=ends creator={} fact={} cause=passed",
                filtered(node, MAX_NODES),
                logging::name(fact)
            );
        }
    }

    /// Record 25 for the fact blocks a completed switch undid.
    #[inline(always)]
    fn record_undone_drops(&self, ancestor: u32, old_head: u32) {
        if !logging::ON {
            return;
        }
        let mut idx = old_head;
        while idx != ancestor
            && let Some(entry) = self.blocks.get(idx)
        {
            if let Some(node) = entry.equivocator_filter() {
                record!(
                    info,
                    "credit-drop state=ends creator={} fact={} cause=undone",
                    filtered(node, MAX_NODES),
                    logging::name(Some(entry))
                );
            }
            idx = entry.parent_ref();
        }
    }

    /// A failed replay: unwinds the active set's virtual-advance removals,
    /// then restores the original chain (Story 6.4 D2).
    fn abort_switch(
        &mut self,
        ancestor: u32,
        old_head: u32,
        old_value: u64,
        offender: Option<Offender>,
        advances: usize,
    ) -> SwitchOutcome {
        self.unwind_virtual_advances(advances);
        self.restore_original(ancestor, old_head, old_value, offender)
    }

    /// Puts back the creators the replay's `advances` virtual advances removed
    /// from the active set: the physical tail's, then its successors' along
    /// the flagged chain, read again — the failure path's only reads for the
    /// active set. A failed read invalidates it (no support until the next
    /// ready entry).
    fn unwind_virtual_advances(&mut self, advances: usize) {
        if advances == 0 || !self.active_set.is_valid() {
            return;
        }
        let mut released = self.snake_chain_tail_idx;
        self.active_set.add(self.active_set.tail_creator());
        for _ in 1..advances {
            let Some((next, creator)) = self
                .tail_successor(released)
                .and_then(|next| Some((next, self.header_at(next)?.0)))
            else {
                self.active_set
                    .invalidate(logging::cause("tail-unreadable"));
                return;
            };
            self.active_set.add(creator);
            released = next;
        }
    }

    /// Whether the commit's deferred advances, from the physical tail up to
    /// `virtual_tail`, will all succeed: the tail is flagged and
    /// `virtual_tail` is a proper ancestor of `head`, so every block the
    /// window advances over has a flagged child on the way to `head`. The
    /// horizon releases they trigger take roots below the tail, which the walk
    /// never touched (`A ≥ S_tail`, DEC-207), so they succeed whenever the
    /// advances do. RAM only.
    fn releases_will_succeed(&self, head: u32, virtual_tail: u32) -> bool {
        let tail = self.snake_chain_tail_idx;
        let tail_is_flagged = self
            .blocks
            .get(tail)
            .is_some_and(|entry| entry.is_on_active_chain());
        tail_is_flagged
            && virtual_tail != head
            && self.blocks.get(virtual_tail).is_some_and(|entry| {
                matches!(self.ancestor_at(head, entry.sequence()), Ok(Some(idx)) if idx == virtual_tail)
            })
    }

    /// The common ancestor of the active chain and `head`'s branch: the first
    /// block on the active chain below `head` (the connection point). RAM only.
    pub(super) fn common_ancestor(&self, head: u32) -> Option<u32> {
        let mut cur = head;
        for _ in 0..MAX_BLOCKS {
            let entry = self.blocks.get(cur)?;
            if entry.is_on_active_chain() {
                return Some(cur);
            }
            cur = entry.parent_ref();
        }
        None
    }

    /// Whether a switch with common ancestor `ancestor` may run in place
    /// (Story 6.3 AC1; [`crate::reconciliation::switch_admitted`]).
    pub(super) fn in_place_switch_allowed(&self, ancestor: u32) -> Result<(), SwitchRefusal> {
        let (Some(ancestor), Some(tail), Some(root), Some(top), Some(w), Some(h)) = (
            self.blocks.get(ancestor),
            self.blocks.get(self.snake_chain_tail_idx),
            self.blocks.get(self.horizon_root()),
            self.blocks.get(self.active_chain_head_idx),
            self.active_chain_length(),
            self.verification_horizon(),
        ) else {
            return Err(SwitchRefusal::Local);
        };
        crate::reconciliation::switch_admitted(
            ancestor.sequence(),
            tail.sequence(),
            root.sequence(),
            top.sequence(),
            w,
            h,
        )
    }

    /// The next block toward `target` above the active head: `target`'s
    /// ancestor one sequence higher. RAM only.
    fn next_toward(&self, target: u32) -> Option<u32> {
        let sequence = self.blocks.get(self.active_chain_head_idx)?.sequence() + 1;
        self.ancestor_at(target, sequence).ok().flatten()
    }

    /// Story 6.3 D5 (DEC-170): verifies, before anything is mutated, the
    /// creator signature of every unmarked new-branch block above `ancestor`
    /// whose creator is fork-independent; a verified block is marked, so the
    /// replay does not verify it again (DEC-157). Top-down from `head`, so the
    /// lowest bad block is the one reported. Every block is read once for its
    /// FR21 value, so a deletion can value the retargeted entry. One read
    /// buffer in this frame (DEC-136).
    #[inline(never)]
    fn switch_signature_prepass(&mut self, head: u32, ancestor: u32) -> PrePass {
        let Some(bound) = self.blocks.get(ancestor).map(|entry| entry.sequence()) else {
            return PrePass::Local(ProcessingError::MissingBlock);
        };
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let mut through = 0u64;
        let mut lowest = None;
        let mut cur = head;
        for _ in 0..MAX_BLOCKS {
            if cur == ancestor {
                return match lowest {
                    Some((block, through)) => PrePass::Invalid { block, through },
                    None => PrePass::Clean,
                };
            }
            let Some((parent, verified)) = self
                .blocks
                .get(cur)
                .map(|entry| (entry.parent_ref(), entry.is_signature_verified()))
            else {
                return PrePass::Local(ProcessingError::MissingBlock);
            };
            let Some(view) = self.view_retained(cur, &mut buf) else {
                return PrePass::Local(ProcessingError::StorageRead);
            };
            through = through.saturating_add(block_value::<MAX_NODES>(&view));
            if !verified && self.key_is_branch_independent(view.creator(), bound) {
                match self.verify_block_creator_signature(&view) {
                    Some(true) => {
                        self.blocks.mark_signature_verified(cur);
                    }
                    Some(false) => lowest = Some((cur, through)),
                    None => {}
                }
            }
            cur = parent;
        }
        PrePass::Local(ProcessingError::MissingBlock)
    }

    /// AC2 + AC3: undoes the active head block — the exact inverse of
    /// [`Self::validate_and_derive_block`] — demotes it Active → Connected
    /// and moves the head to its parent. `Err` is a local failure with nothing
    /// changed: a failed read, an inconsistent seed source or value, or a
    /// vote-engine refusal — never evidence (AC2 step 2).
    pub(super) fn undo_active_head(&mut self) -> Result<(), ProcessingError> {
        let idx = self.active_chain_head_idx;
        let parent = self
            .blocks
            .get(idx)
            .ok_or(ProcessingError::MissingBlock)?
            .parent_ref();
        let creator = self.undo_block_at(idx, true)?;
        self.active_set.remove(creator);
        self.blocks.set_status(idx, BlockStatus::Connected);
        self.blocks.set_on_active_chain(idx, false);
        self.active_chain_head_idx = parent;
        Ok(())
    }

    /// The undo beneath [`Self::undo_active_head`], on the top applied block
    /// `idx` of whichever branch the derived state stands at (the active
    /// head, or DEC-537's projected branch): the preparation it reads, then
    /// [`Self::undo_committed_block`] (`mempool` as there). Moves neither the
    /// head nor a status, a flag or the active set. Returns the creator.
    pub(super) fn undo_block_at(
        &mut self,
        idx: u32,
        mempool: bool,
    ) -> Result<u32, ProcessingError> {
        let entry = self.blocks.get(idx).ok_or(ProcessingError::MissingBlock)?;
        let (parent, payload_type) = (entry.parent_ref(), entry.payload_type());
        let mut owners = [NONE_REF; MAX_BALANCE_ENTRIES];
        let mut sources = [NONE_REF; MAX_BALANCE_ENTRIES];
        let mut count = 0;
        if payload_type == PAYLOAD_TYPE_BALANCE {
            count = self
                .balance_owners(idx, &mut owners)
                .ok_or(ProcessingError::StorageRead)?;
            // Undone top-down, so every later block listing an owner is
            // undone already: its seed source is this block (D9).
            if owners[..count]
                .iter()
                .any(|owner| self.node_info.seed_source_of(*owner) != Some(idx))
            {
                return Err(ProcessingError::UndoMismatch);
            }
            self.previous_seed_sources(parent, &owners[..count], &mut sources[..count])?;
        }
        // DEC-339: the liveness candidate the apply used, read before the
        // undo's own read buffer exists (DEC-136).
        let liveness = self.liveness_candidate(idx, entry.sequence(), 0)?;
        // DEC-346: the late-node hold's exit slot the apply used (RAM).
        let hold_exit = self.hold_exit_slot(idx, entry.sequence(), 0)?;
        // Story 7.6 (DEC-384): what the block pushed out of the logical window,
        // block `s − W` — its bits frozen since the apply — read before the
        // undo's own read buffer exists.
        let dropped_unspent = self.dropped_unspent_of(idx, entry.sequence())?;
        self.undo_committed_block(
            idx,
            &owners[..count],
            &sources[..count],
            (liveness, hold_exit),
            dropped_unspent,
            mempool,
        )
    }

    /// The owner ids of the balance block at `idx`, copied out so the
    /// seed-source scan's read buffer never lives beside this one (AC12).
    #[inline(never)]
    fn balance_owners(&self, idx: u32, owners: &mut [u32; MAX_BALANCE_ENTRIES]) -> Option<usize> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self.view_retained(idx, &mut buf)?;
        let mut count = 0;
        for info in view.balances()?.iter() {
            *owners.get_mut(count)? = info.owner();
            count += 1;
        }
        Some(count)
    }

    /// Story 6.3 D4 (DEC-169): each owner's previous FR50 seed source — the
    /// nearest block at or below `from` that lists it in a balance block or
    /// registers it, walking down to the root (the lowest retained block);
    /// `SEED_SOURCE_RELEASED` when the root misses too. One scan for every
    /// owner; FR50 coverage puts each previous source within `W` of `from`,
    /// and the walk stops once every owner is found. On a valid chain the
    /// root never misses (Story 9.3): a listed owner's previous source is at
    /// or above `s − W`, the block's drop, which the switch bound retains;
    /// the `SEED_SOURCE_RELEASED` arm stays as the exact inverse of a source
    /// the horizon released (leaving `NONE_REF` would unseed the node). A block that can hold
    /// neither is skipped unread. Its own read buffer (DEC-136). `Err` on a
    /// failed read or a walk that does not reach the root (a corrupt
    /// `parent_ref` cycle): a local failure.
    #[inline(never)]
    pub(super) fn previous_seed_sources(
        &self,
        from: u32,
        owners: &[u32],
        out: &mut [u32],
    ) -> Result<(), ProcessingError> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let mut remaining = owners.len();
        let mut cur = from;
        let mut ended = false;
        for _ in 0..=MAX_BLOCKS {
            if remaining == 0 || cur == NONE_REF {
                ended = true;
                break;
            }
            let entry = self.blocks.get(cur).ok_or(ProcessingError::MissingBlock)?;
            let (parent, payload_type) = (entry.parent_ref(), entry.payload_type());
            if payload_type == PAYLOAD_TYPE_BALANCE || payload_type == PAYLOAD_TYPE_TRANSACTION {
                let view = self
                    .view_retained(cur, &mut buf)
                    .ok_or(ProcessingError::StorageRead)?;
                let mut found = |node: u32| {
                    for (owner, source) in owners.iter().zip(out.iter_mut()) {
                        if *owner == node && *source == NONE_REF {
                            *source = cur;
                            remaining -= 1;
                        }
                    }
                };
                if let Some(payload) = view.balances() {
                    for info in payload.iter() {
                        found(info.owner());
                    }
                } else if let Some(txs) = view.transactions() {
                    for tx in txs.iter() {
                        if let Some(reg) = tx.as_registration() {
                            found(reg.new_node_id());
                        }
                    }
                }
            }
            cur = parent;
        }
        if !ended {
            return Err(ProcessingError::MissingBlock);
        }
        for source in out.iter_mut() {
            if *source == NONE_REF {
                *source = SEED_SOURCE_RELEASED;
            }
        }
        Ok(())
    }

    /// Story 6.3 AC2: the exact inverse of the per-block step on the
    /// committed block at `idx` — fallible preparation first, then infallible
    /// effects, so `Err` leaves everything unchanged (Story 6.0 D1):
    /// the vote undo (atomic), the block's own available-UTXO bits, the
    /// seed-source restore (`owners` → `sources`), the FR36 creator credit,
    /// and [`Self::invert_transactions`]; its FR21 value leaves the active
    /// value. A balance block seeds nothing in Ready (D9), so its seeding
    /// inverse is the identity (O-009, DEC-025). Its own read buffer. Returns
    /// the block's creator, which leaves the active set (Story 6.4 D2).
    /// `mempool` false skips the FR32 re-add (DEC-537's projection mode).
    #[inline(never)]
    fn undo_committed_block(
        &mut self,
        idx: u32,
        owners: &[u32],
        sources: &[u32],
        (liveness, hold_exit): (Option<u32>, Option<u32>),
        dropped_unspent: u128,
        mempool: bool,
    ) -> Result<u32, ProcessingError> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self
            .view_retained(idx, &mut buf)
            .ok_or(ProcessingError::StorageRead)?;
        let value = block_value::<MAX_NODES>(&view);
        let remaining_value = self
            .active_branch_value
            .checked_sub(value)
            .ok_or(ProcessingError::UndoMismatch)?;
        // Story 7.6 (DEC-384): the apply's currency delta, the same function,
        // subtracted before any effect (checked, DEC-387).
        let reward = replay_reward(&self.chain_config, &view);
        let (added, removed) = currency_delta(&view, reward, dropped_unspent)
            .ok_or(ProcessingError::CurrencyOutOfRange)?;
        let remaining_currency = self
            .circulating_currency
            .checked_sub(added)
            .and_then(|total| total.checked_add(removed))
            .ok_or(ProcessingError::CurrencyOutOfRange)?;
        // AC2 precondition, a real check: undone top-down, the block's bits are
        // exactly its own outputs, all set (every later spend of them is undone
        // already).
        let (fees, outputs) = fees_and_utxo_outputs(&view);
        if (0..Self::UTXO_BITFIELD_WIDTH as usize)
            .any(|bit| self.blocks.utxo_available(idx, bit) != Some(bit < outputs))
        {
            return Err(ProcessingError::UndoMismatch);
        }
        // The vote engine refuses atomically; its errors are the node's own
        // state, never evidence against the block (AC2 step 2).
        // The FR72 credit drop and the late-node hold's exit the apply used
        // (Story 6.13 AC6, DEC-346).
        match self.run_vote_step(&view, idx, true, liveness, hold_exit) {
            VoteRun::Ran(undone) => undone.map_err(ProcessingError::Vote)?,
            VoteRun::Unread => return Err(ProcessingError::StorageRead),
            VoteRun::Faulted => {
                // The engine's result is not trusted: escalate (DEC-205), as
                // the commit and the vote step do; the FR3 pass has no
                // re-entry of its own (code review P7).
                self.ask_reentry(self.is_ready(), logging::cause("vote-fault"));
                return Err(ProcessingError::VoteFault);
            }
        }
        // Undone top-down: every descendant spend of this block's outputs is
        // undone already and side branches never touch bits, so its bits are
        // exactly its own outputs.
        self.blocks.clear_available_utxo(idx);
        for (owner, source) in owners.iter().zip(sources) {
            self.node_info.move_seed_source(*owner, *source);
        }
        if !is_fr36_exempt(&view) && self.node_info.is_seeded(view.creator()) {
            self.node_info
                .debit(view.creator(), view.mined_amount() as u64 + fees + reward);
        }
        self.invert_transactions(&view, idx, usize::MAX);
        self.active_branch_value = remaining_value;
        self.circulating_currency = remaining_currency;
        self.active_open_run = run_before(self.active_open_run, &view);
        // FR32 step (1) (Story 7.4, DEC-365): the infallible tail, with the
        // view in scope.
        if mempool {
            self.readd_to_mempool(&view);
        }
        Ok(view.creator())
    }

    /// Promotes a block the replay (or the restore) just applied: Connected →
    /// Active (FR9), on the active chain, the new head; its FR21 value joins
    /// the active value and its `creator` the active set (Story 6.4 D2). The
    /// tail is left to the commit (D3).
    pub(super) fn promote_replayed(&mut self, idx: u32, value: u64, creator: u32) {
        self.blocks.set_status(idx, BlockStatus::Active);
        self.blocks.set_on_active_chain(idx, true);
        self.active_chain_head_idx = idx;
        self.active_branch_value += value;
        self.active_set.add(creator);
    }

    /// AC5 — the commit, after which nothing fails: FR19 event (iii) first
    /// (the release step's fragment reclamation reads current caches), the
    /// FR21 (iv) value hand-over before any release (a release may delete the
    /// old head), then the deferred tail advances and their FR21 (iii)
    /// subtraction, and last the FR58 reclamation of every block that left the
    /// switch bound between the old head and the new one — the demoted branch
    /// included once its common ancestor did (DEC-208). No comparison follows
    /// (FR22 (d)). The mempool window expiry (FR32 (3), DEC-365) reads only
    /// the new head and `W` (literal under the irrevocable lock), neither of
    /// which the commit changes, so it runs first.
    pub(super) fn commit_switch(
        &mut self,
        head: u32,
        old_head: u32,
        old_value: u64,
        advances: usize,
        released_value: u64,
    ) {
        self.stalled.forget();
        self.creation_told.forget();
        self.expire_mempool();
        let old_head_seq = self.blocks.get(old_head).map(|entry| entry.sequence());
        self.chain_heads.recompute_all_caches(&self.blocks);
        // The active value is never an entry (DEC-144); the old head, if an
        // entry still names it, carries the old active value.
        self.chain_heads.set_branch_value(head, 0);
        self.chain_heads.set_branch_value(old_head, old_value);
        for _ in 0..advances {
            if !self.advance_snake_chain_tail() {
                // Unreachable by construction — the replay advanced the
                // virtual tail along the same flagged chain. The active set no
                // longer matches the window (Story 6.4 D2).
                record!(
                    error,
                    "impossible site=switch-tail tip={} tail={}",
                    logging::name(self.blocks.get(head)),
                    logging::name(self.blocks.get(self.snake_chain_tail_idx))
                );
                self.active_set.invalidate(logging::cause("switch-tail"));
                return;
            }
        }
        self.active_branch_value = self.active_branch_value.saturating_sub(released_value);
        self.chain_heads
            .subtract_branch_value(&self.blocks, released_value);
        // The old head's bound was `S_head_old − H`: everything from there up to
        // the new bound crossed it with this switch.
        if let (Some(seq), Some(h)) = (old_head_seq, self.verification_horizon()) {
            self.reclaim_out_of_bound(seq.saturating_sub(h));
        }
    }

    /// AC6 — restores the original chain after a failed walk: undoes every
    /// block above the original chain's path (never below `ancestor`),
    /// re-applies the original branch up to `old_head` by the same step (its
    /// blocks are marked, so no signature is verified again), and, for exact
    /// evidence at `offender`, deletes it with its descendants. Any error
    /// while restoring stops it where it is (a restore failure), whatever its
    /// kind.
    pub(super) fn restore_original(
        &mut self,
        ancestor: u32,
        old_head: u32,
        old_value: u64,
        offender: Option<Offender>,
    ) -> SwitchOutcome {
        while !self.on_path_to(old_head) {
            if self.active_chain_head_idx == ancestor || self.undo_active_head().is_err() {
                return self.stop_restore(offender);
            }
        }
        let tail = self.snake_chain_tail_idx;
        while self.active_chain_head_idx != old_head {
            let Some(next) = self.next_toward(old_head) else {
                return self.stop_restore(offender);
            };
            match self.apply_stored_child(next, tail) {
                ChildStep::Applied {
                    advance,
                    value,
                    creator,
                    ..
                } => {
                    // Its effects are committed: promote it either way. The
                    // original chain fit the window, so an advance means an
                    // inconsistent window — stop (the caller re-enters collecting,
                    // DEC-205).
                    self.promote_replayed(next, value, creator);
                    if advance.is_some() {
                        return self.stop_restore(offender);
                    }
                }
                _ => return self.stop_restore(offender),
            }
        }
        // The recorded value stands even where the walk came to another one.
        if self.active_branch_value != old_value {
            record!(
                error,
                "impossible site=restored-value head={} recorded={} reached={}",
                logging::name(self.blocks.get(old_head)),
                old_value,
                self.active_branch_value
            );
        }
        self.active_branch_value = old_value;
        self.chain_heads.recompute_all_caches(&self.blocks);
        // FR32 step (3) (DEC-365): the undone new blocks returned entries
        // whose references may lie below the original head's bound.
        self.expire_mempool();
        match offender {
            Some((block, parent_value, cause)) => {
                self.delete_offender(block, Some(parent_value), cause);
                SwitchOutcome::Deleted
            }
            None => SwitchOutcome::Kept,
        }
    }

    /// Whether the active head lies on the path from the root to `target`.
    fn on_path_to(&self, target: u32) -> bool {
        let head = self.active_chain_head_idx;
        self.blocks.get(head).is_some_and(|entry| {
            matches!(self.ancestor_at(target, entry.sequence()), Ok(Some(idx)) if idx == head)
        })
    }

    /// AC6 restore failure: the walk stops where the restore reached — on
    /// the original chain, or on a prefix of the new one when an undo failed.
    /// Every step is atomic, so nothing is half-applied, but the chain is
    /// shorter than the window and horizon the ready-state rules assume: the
    /// caller re-enters collecting (DEC-205), which rebuilds every derived
    /// structure from the tree. Nothing of the original chain is deleted; the
    /// offender, if any, is still exact evidence and goes first.
    fn stop_restore(&mut self, offender: Option<Offender>) -> SwitchOutcome {
        if let Some((block, parent_value, cause)) = offender {
            self.delete_offender(block, Some(parent_value), cause);
        }
        SwitchOutcome::RestoreFailed
    }

    /// Deletes an offending new-branch block with its descendants (exact
    /// evidence, FR9; no FR5 in Ready, DEC-019) and gives the entry the
    /// deletion retargets onto its parent that parent's value, when the
    /// parent is a Connected side block.
    pub(super) fn delete_offender(&mut self, block: u32, parent_value: Option<u64>, cause: Cause) {
        let parent = self
            .blocks
            .get(block)
            .map_or(NONE_REF, |entry| entry.parent_ref());
        self.delete_subtree(block, cause);
        if let Some(value) = parent_value
            && self
                .blocks
                .get(parent)
                .is_some_and(|entry| entry.status() == BlockStatus::Connected)
        {
            self.chain_heads.set_branch_value(parent, value);
        }
    }
}
