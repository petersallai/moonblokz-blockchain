//! The FR32 mempool drive (Story 7.4; DEC-362..367): the three mutations the
//! per-block step and its inverse issue to the mempool, and their rules.
//!
//! - Step (2), [`Blockchain::confirm_in_mempool`]: at the end of
//!   `commit_block`, every entry FR14 would now answer Already-confirmed for
//!   leaves (DEC-362), and an entry spending a UTXO input the block spent
//!   becomes Deferred (DEC-366).
//! - Step (1), [`Blockchain::readd_to_mempool`]: at the end of
//!   `undo_committed_block`, every verified bit clears (DEC-364) and the
//!   block's transactions return as Deferred, unverified entries (DEC-309).
//! - Step (3), [`Blockchain::expire_mempool`]: once per completion — after
//!   each promoted head extension (Trigger A: the bound only rises, so this
//!   equals once at its end), a switch's commit, a restore that kept the chain
//!   (DEC-365) — every entry the next block could not include for its window
//!   leaves (DEC-363).
//!
//! - FR15, [`Blockchain::reevaluate_deferred`] (Story 7.5, DEC-371..375):
//!   once per call at the root, when step (3) ran in it, every Deferred entry
//!   is judged again by intake's chain half; Promoted ones become ordinary,
//!   none is rejected, and the only removal is a scan-pending entry the
//!   rescan finds on the chain (DEC-373).
//!
//! The block's view is in scope at each site, so nothing is read again
//! (DEC-136), and every call sits after the last fallible operation of its
//! half: a mempool call never fails the step. Nothing is journaled across a
//! failed switch: FR33 evictions and same-key variant swaps stand (DEC-365).

use super::duplicate::{confirms, same_key};
use super::step::{anchor_outside, transaction_fee, utxo_outside};
use super::*;
use LocalTransactionOutcome as Outcome;
use moonblokz_chain_types::TransactionBlockPayloadView;

/// DEC-363: whether a block `s` could not include `tx` for its window — an
/// anchor (a transfer's, a registration's, any balance input's) below
/// `s − W`, or a UTXO input `W` or more below `s` — the step's own two rules
/// ([`Blockchain::anchor_below_window`], [`Blockchain::locate_utxo_source`]).
/// For `s = h + 1` this is the KB's "anchor `< S_tail` / UTXO `≤ S_tail`" in
/// every reachable Ready state: once matured, the window stays exactly `W`
/// (DEC-154 / DEC-209 admit no switch to a shorter tip), and before that both
/// bounds are 0.
pub(super) fn expired(tx: &TransactionView<'_>, s: u32, w: u32) -> bool {
    if let Some(nt) = tx.as_node_transfer() {
        return anchor_outside(nt.anchor_sequence(), s, w);
    }
    if let Some(reg) = tx.as_registration() {
        return anchor_outside(reg.anchor_sequence(), s, w);
    }
    tx.as_complex().is_some_and(|cx| {
        cx.inputs().any(|input| {
            input
                .as_balance()
                .is_some_and(|bi| anchor_outside(bi.anchor_sequence(), s, w))
                || input
                    .as_utxo()
                    .is_some_and(|ui| utxo_outside(ui.block_sequence(), s, w))
        })
    })
}

/// DEC-366: whether `entry` spends a UTXO output one of `txs` spends — the
/// same `(block_sequence, output_index)` — so that FR14 now answers Deferred
/// for it (DEC-353: a spent input).
fn shares_utxo_input(entry: &TransactionView<'_>, txs: &TransactionBlockPayloadView<'_>) -> bool {
    let Some(cx) = entry.as_complex() else {
        return false;
    };
    cx.inputs().filter_map(|input| input.as_utxo()).any(|mine| {
        txs.iter().any(|tx| {
            tx.as_complex().is_some_and(|spent| {
                spent
                    .inputs()
                    .filter_map(|input| input.as_utxo())
                    .any(|theirs| {
                        theirs.block_sequence() == mine.block_sequence()
                            && theirs.output_index() == mine.output_index()
                    })
            })
        })
    })
}

/// Whether any transaction of `txs` has a UTXO input.
fn spends_utxo(txs: &TransactionBlockPayloadView<'_>) -> bool {
    txs.iter().any(|tx| {
        tx.as_complex()
            .is_some_and(|cx| cx.inputs().any(|input| input.as_utxo().is_some()))
    })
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
    /// FR32 step (2) for the block `view` just committed: removes every entry
    /// one of its transactions confirms (DEC-362), then marks Deferred every
    /// entry spending a UTXO input the block spent (DEC-366) — its exact twin
    /// already left by the key. In the FR3 pass the mempool is empty.
    pub(super) fn confirm_in_mempool(&mut self, view: &BlockView<'_>) {
        let Some(txs) = view.transactions() else {
            return;
        };
        let block = logging::name_in(view);
        self.mempool.remove_where(|entry| {
            let confirmed = txs.iter().any(|tx| confirms(&tx, entry));
            // A match by the key: the block may hold a variant of the entry.
            let cause = Note::new(|| {
                if txs.iter().any(|tx| tx.as_bytes() == entry.as_bytes()) {
                    "included"
                } else {
                    "variant"
                }
            });
            logging::changed(confirmed, entry, "in-block", cause, block)
        });
        if spends_utxo(&txs) {
            self.mempool.defer_where(|entry| {
                let spent = shares_utxo_input(entry, &txs);
                logging::changed(spent, entry, "deferred", "output-spent", block)
            });
        }
    }

    /// FR32 step (1) for the block `view` just undone: the keys the entries
    /// were verified against may now differ, so every verified bit clears
    /// (DEC-364); then each transaction of the block but a zero-input
    /// carry-forward returns as a Deferred, unverified entry, subject to FR33
    /// (DEC-309) — a refusal is a capacity outcome, not an error. One whose
    /// key the pool already holds is skipped (DEC-370): step (2) removed every
    /// same-key entry when the block joined, but intake admits a transaction
    /// already on the chain as Deferred when its scan read fails (DEC-350).
    pub(super) fn readd_to_mempool(&mut self, view: &BlockView<'_>) {
        self.mempool.clear_verified();
        let Some(txs) = view.transactions() else {
            return;
        };
        let block = logging::name_in(view);
        for tx in txs.iter() {
            if tx.as_complex().is_some_and(|cx| cx.input_count() == 0) {
                continue;
            }
            if let Some(held) = self
                .mempool
                .entries_iter()
                .find(|entry| same_key(entry, &tx))
            {
                if held.as_bytes() != tx.as_bytes() {
                    logging::tx_state(logging::tx_name(&tx), "not-fitted", "variant", block);
                }
                continue;
            }
            let fee = transaction_fee(&tx, false);
            let name = logging::tx_name(&tx);
            let (change, cause) = match self.mempool.try_add(tx, fee, true, false, false) {
                AddResult::Admitted => ("returned", "undone"),
                AddResult::Rejected => ("not-fitted", "no-room"),
            };
            logging::tx_state(name, change, cause, block);
        }
    }

    /// FR32 step (3): removes every entry the next block `h + 1` could not
    /// include for its window (DEC-363), once per completion (DEC-365).
    /// Without a configuration nothing expires. FR15 follows it, once per
    /// call at the root (DEC-371).
    pub(super) fn expire_mempool(&mut self) {
        self.reevaluation_due = true;
        let (Some(w), Some(h)) = (
            self.active_chain_length(),
            self.blocks
                .get(self.active_chain_head_idx)
                .map(|entry| entry.sequence()),
        ) else {
            return;
        };
        let s = h.saturating_add(1);
        let head = self.head_name();
        self.mempool.remove_where(|entry| {
            logging::changed(expired(entry, s, w), entry, "expired", "window", head)
        });
    }
    /// FR15 (DEC-371..375): when step (3) ran in this call, judges every
    /// Deferred entry once more, at the root, on the final state of the call.
    /// Every root that can run step (3) calls it at its end: `receive_block`
    /// and `initialize_from_storage` today; Epic 8's roots (local creation,
    /// the grace path, the evidence builder) when they are wired. Ready only:
    /// a re-entry to collecting empties the pool and clears the flag; outside
    /// Ready the flag is consumed without a pass.
    pub(super) fn reevaluate_if_due(&mut self) {
        if core::mem::take(&mut self.reevaluation_due) && self.is_ready() {
            self.reevaluate_deferred();
        }
    }

    /// The FR15 pass over the Deferred entries, in slot order. Each entry's
    /// bytes are copied into this frame (the dry-run takes `&mut self`, which
    /// the pool's own bytes would stay borrowed from) and judged by FR14's
    /// chain half (DEC-372): Promoted on Accepted-to-mempool, Remains-Deferred
    /// otherwise — never Rejected, never removed — with its verified bit
    /// joined (DEC-374). A scan-pending entry (DEC-373) is rescanned first: on
    /// the chain it is removed (FR32 step (2)'s removal, late: its block
    /// committed before its admission), also past an unreadable block
    /// (DEC-609); a read fault without a match leaves it as it is. Slots stay stable throughout: a removal's compaction moves offsets,
    /// not slots. No budget (DEC-375).
    #[inline(never)]
    fn reevaluate_deferred(&mut self) {
        #[cfg(test)]
        crate::approval::test_seams::count(&crate::approval::test_seams::FR15_PASSES);
        let Ok(next) = self.next_block() else {
            return;
        };
        let mut copy = [0u8; MAX_TRANSACTION_SIZE];
        let mut slot = 0;
        while let Some((at, len, scan_pending)) =
            self.mempool
                .deferred_from(slot)
                .map(|(at, tx, scan_pending)| {
                    // An entry the buffer cannot hold (none can: the buffer
                    // is the protocol's bound) is skipped, never the pass.
                    let bytes = tx.as_bytes();
                    let len = copy.get_mut(..bytes.len()).map_or(0, |target| {
                        target.copy_from_slice(bytes);
                        bytes.len()
                    });
                    (at, len, scan_pending)
                })
        {
            slot = at + 1;
            let Some(tx) = TransactionView::from_bytes(&copy[..len]) else {
                continue;
            };
            let judgment = self.judge_on_chain(&tx, next, scan_pending);
            if scan_pending {
                // For a scan-pending entry the scan runs first, so
                // Already-confirmed is its verdict (a registration's scan is
                // the dry-run's registered-key check).
                if judgment.outcome == Outcome::Rejected(LocalRejectReason::AlreadyConfirmed) {
                    let bytes = tx.as_bytes();
                    self.mempool.remove_where(|entry| {
                        let found = entry.as_bytes() == bytes;
                        logging::changed(found, entry, "in-block", "on-chain", logging::no_name())
                    });
                    continue;
                }
                if judgment.scan_fault {
                    continue;
                }
            }
            let promoted = judgment.outcome == Outcome::Created;
            self.mempool
                .settle_deferred(at, promoted, judgment.signatures_verified);
            logging::changed(promoted, &tx, "promoted", "valid", self.head_name());
        }
    }
}
