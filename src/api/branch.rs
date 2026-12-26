//! DEC-537 / DEC-538 (Story 9.3 D1, D2): the exact derived state of the
//! local node's own run branch off the active chain, projected in place.
//!
//! An off-chain own run — DEC-200's sibling, or an own deviation beside a
//! heavier block at `p` — owes its next positions' replays on its own
//! branch's state, which no projection holds (DEC-513: seed handling cannot
//! rest on the active branch). [`Blockchain::branch_projection`] runs the
//! switch walk's own undo and apply on the live projections, runs a consumer
//! at the tip and restores them: no working copy, no second inverse. Its
//! consumers are the off-chain run replay (content, header and FR36 credit
//! check, [`Blockchain::emit_run_replay`]) and D2's classification of the
//! run's next position ([`Blockchain::record_run_obligation`]), which runs
//! once per own emission and is read by `run_step` from RAM.

use super::*;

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
    /// DEC-537 (D1) — runs `consumer` on the derived state at `tip`, a block
    /// of the local node's own run off the active chain, by the switch
    /// walk's primitives, in place:
    ///
    /// 1. A RAM pre-check: `tip` is off the active chain, its fork (the
    ///    highest active block on its path) passes the in-place switch bound
    ///    (the walk's own admission, so every block either side is
    ///    retained), and every block above the fork up to `tip` is judged
    ///    (Connected).
    /// 2. The active blocks above the fork are undone top-down
    ///    ([`Self::undo_block_at`]).
    /// 3. The blocks above the fork up to `tip` are applied bottom-up, each
    ///    the local node's own ([`Self::project_apply`]).
    /// 4. `consumer` runs on the state at `tip`.
    /// 5. They are undone again and the active blocks re-applied.
    ///
    /// Projection mode: the FR32 mempool tail of the undo / apply pair is
    /// skipped (the re-add is no exact inverse of the confirm); the head,
    /// every status, the active-path flags, the active set, the tail and the
    /// branch table never move. `node_info`, the vote engine, the UTXO bits,
    /// `active_open_run`, `circulating_currency` and `active_branch_value`
    /// (each apply adds its block's value, as the replay's promotion does, so
    /// the undo's subtraction finds it) are restored by the undo / apply
    /// symmetry the switch walk and its restore rely on.
    ///
    /// The apply is the switch walk's step, [`Self::judge_extension`]
    /// (Story 9.3 review P10): the FR48 binding and the run rules are RAM
    /// checks, deterministic on the same state, and the signature and
    /// evidence checks are skipped for every block it applies — each carries
    /// the signatures-accepted mark (bit 6), which `commit_derived` sets on
    /// every committed block, an own side block gets at its admission, and
    /// no undo clears. So no own block is re-verified, as DEC-537 states,
    /// and the evidence judgement never reads the creator counter this
    /// projection leaves on the active window. A projected block without
    /// the mark would be judged against that counter.
    ///
    /// A failure before the consumer restores what this call did:
    /// `Refused`, the consumer not run. A failure while restoring is 6.3's
    /// `RestoreFailed`, which the caller escalates (DEC-205), as with
    /// [`Self::vote_projection`]. Power loss is harmless: the projections are
    /// RAM-only. Cost: up to `H` undos and applies each way, an undone
    /// balance block's `previous_seed_sources` scan included; it runs only
    /// at an own off-chain run emission, never per root.
    pub(super) fn branch_projection(
        &mut self,
        tip: u32,
        consumer: impl FnOnce(&Self),
    ) -> Projected {
        let of = logging::name(self.blocks.get(tip));
        logging::trial("own-branch", of);
        let projected = self.project_branch(tip, consumer);
        logging::trial_end("own-branch", of, projected.word(), "none");
        projected
    }

    /// The trial of [`Self::branch_projection`].
    #[inline(never)]
    fn project_branch(&mut self, tip: u32, consumer: impl FnOnce(&Self)) -> Projected {
        #[cfg(test)]
        crate::approval::test_seams::count(&crate::approval::test_seams::BRANCH_PROJECTIONS);
        let head = self.active_chain_head_idx;
        let Some(fork) = self.common_ancestor(tip) else {
            return Projected::Refused;
        };
        let seq = |bc: &Self, idx: u32| bc.blocks.get(idx).map(BlockEntry::sequence);
        let (Some(fork_seq), Some(tip_seq), Some(top_seq)) =
            (seq(self, fork), seq(self, tip), seq(self, head))
        else {
            return Projected::Refused;
        };
        let at = |bc: &Self, from: u32, s: u32| bc.ancestor_at(from, s).ok().flatten();
        // 1. Pre-check, RAM only.
        if fork == tip
            || self.in_place_switch_allowed(fork).is_err()
            || (fork_seq + 1..=tip_seq).any(|s| {
                at(self, tip, s).is_none_or(|idx| {
                    self.blocks
                        .get(idx)
                        .is_none_or(|entry| entry.status() != BlockStatus::Connected)
                })
            })
        {
            return Projected::Refused;
        }
        // 2. The active side, top-down.
        let mut undone = 0u32;
        while fork_seq + undone < top_seq {
            let Some(idx) = at(self, head, top_seq - undone) else {
                break;
            };
            if self.undo_block_at(idx, false).is_err() {
                break;
            }
            undone += 1;
        }
        // 3. The own branch, bottom-up.
        let mut applied = 0u32;
        let mut ok = fork_seq + undone == top_seq;
        if ok {
            while fork_seq + applied < tip_seq {
                let Some(idx) = at(self, tip, fork_seq + applied + 1) else {
                    break;
                };
                if !self.project_apply(idx, true) {
                    break;
                }
                applied += 1;
            }
            ok = fork_seq + applied == tip_seq;
        }
        // 4.
        if ok {
            consumer(self);
        }
        // 5. The restore.
        while applied > 0 {
            let restored = at(self, tip, fork_seq + applied)
                .is_some_and(|idx| self.undo_block_at(idx, false).is_ok());
            if !restored {
                return Projected::RestoreFailed;
            }
            applied -= 1;
        }
        while undone > 0 {
            let restored = at(self, head, top_seq - undone + 1)
                .is_some_and(|idx| self.project_apply(idx, false));
            if !restored {
                return Projected::RestoreFailed;
            }
            undone -= 1;
        }
        if ok {
            Projected::Done
        } else {
            Projected::Refused
        }
    }

    /// One apply of [`Self::branch_projection`]: the block at `idx` read,
    /// judged as the extension of its parent (the block the derived state
    /// stands at, [`Self::judge_extension`] against the physical tail, as the
    /// switch replay judges it) and committed without the FR32 tail; its
    /// FR21 value joins `active_branch_value`. `own`: it must be the local
    /// node's (the branch side; a runtime guard — the callers' tips are own
    /// blocks and the run rules admit above `p` only its proposer's). `false`
    /// on a failed read, a foreign block or a refused step, with nothing
    /// changed (D1). Its own read buffer.
    #[inline(never)]
    fn project_apply(&mut self, idx: u32, own: bool) -> bool {
        let Some(parent) = self.blocks.get(idx).map(BlockEntry::parent_ref) else {
            return false;
        };
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let Some(view) = self.view_retained(idx, &mut buf) else {
            return false;
        };
        if own && view.creator() != self.local_node_id {
            return false;
        }
        let tail = self.snake_chain_tail_idx;
        let Extension::Valid { derivation, .. } =
            self.judge_extension(&view, idx, parent, tail, false)
        else {
            return false;
        };
        if self.commit_derived(&view, idx, derivation, false).is_err() {
            return false;
        }
        self.active_branch_value += block_value::<MAX_NODES>(&view);
        true
    }

    /// The obligation of `tip`'s extension on the derived state as it
    /// stands — the active head's, or a branch's inside
    /// [`Self::branch_projection`]: the block the extension drops
    /// ([`Self::dropped_by_extension`]) classified by `tail_obligation`'s
    /// first match; `Some(None)` while nothing drops. `None` when it cannot
    /// be computed (no configuration, a block not retained, a failed read).
    pub(super) fn obligation_after(&self, tip: u32) -> Option<TailObligation> {
        let w = self.active_chain_length()?;
        match self.dropped_by_extension(tip, self.snake_chain_tail_idx, w) {
            Ok(None) => Some(TailObligation::None),
            Ok(Some(dropped)) => self.tail_obligation(dropped).ok(),
            Err(()) => None,
        }
    }

    /// DEC-538 (D2) — records the obligation of the next position after the
    /// own run block at `idx` the local node just emitted (the deviation,
    /// the sibling, a run replay): on the head's state when `idx` became the
    /// head, else inside [`Self::branch_projection`] at `idx`. A refused
    /// projection records `None` (a local failure: the run holds, never
    /// emits evidence, as an unreadable `next_obligation`); a failed restore
    /// sets `reentry_due` (the caller's root re-enters, DEC-205).
    pub(super) fn record_run_obligation(&mut self, idx: u32) {
        let obligation = if idx == self.active_chain_head_idx {
            self.obligation_after(idx)
        } else {
            let mut classified = None;
            if let Projected::RestoreFailed =
                self.branch_projection(idx, |bc| classified = bc.obligation_after(idx))
            {
                self.ask_reentry(true, logging::cause("projection-restore"));
            }
            classified
        };
        self.run_obligation = obligation;
        self.run_obligation_tip = idx;
    }
}
