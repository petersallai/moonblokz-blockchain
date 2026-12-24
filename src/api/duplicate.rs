//! The FR6 window duplicate check (I-22; Story 7.3, DEC-349) and the
//! transaction uniqueness keys it and FR14 intake share (DEC-354).
//!
//! A transfer or a balance-only complex transaction is guarded by nothing but
//! its key: an earlier inclusion lies above its highest anchor (Tier 1) — or
//! is block #0's own self-transfer, at anchor 0 (FR54) — hence inside the
//! parent's window (DEC-174), so an exact scan of the ancestry down to that
//! floor is complete. No state is kept: the cached payload type skips
//! the blocks that carry no transaction without a read, and each other block is
//! read once per applied block, whatever its transaction count. A registration
//! is guarded by key uniqueness, a UTXO-bearing transaction by the spent bit.

use super::*;

/// Whether `tx` is in DEC-354's balance-only form: a transfer, or a complex
/// transaction with at least one input, every input a balance input — the
/// transactions only the window duplicate check guards.
pub(super) fn is_balance_only(tx: &TransactionView<'_>) -> bool {
    if tx.as_node_transfer().is_some() {
        return true;
    }
    tx.as_complex().is_some_and(|cx| {
        cx.input_count() != 0 && cx.inputs().all(|input| input.as_balance().is_some())
    })
}

/// The lowest sequence a block including `tx` can have: one above its highest
/// anchor or UTXO reference (Tier 1: each lies strictly below the block) —
/// and 0 when that reference is 0, where block #0 carries its genesis
/// self-transfer at anchor 0 (FR54). Intake also judges a future-referenced
/// transaction's Tier 1 at it (Story 7.3 RD1).
pub(super) fn inclusion_floor(tx: &TransactionView<'_>) -> u32 {
    let highest = if let Some(nt) = tx.as_node_transfer() {
        nt.anchor_sequence()
    } else if let Some(reg) = tx.as_registration() {
        reg.anchor_sequence()
    } else if let Some(cx) = tx.as_complex() {
        cx.inputs()
            .map(|input| {
                input
                    .as_balance()
                    .map(|bi| bi.anchor_sequence())
                    .or_else(|| input.as_utxo().map(|ui| ui.block_sequence()))
                    .unwrap_or(0)
            })
            .max()
            .unwrap_or(0)
    } else {
        0
    };
    if highest == 0 {
        0
    } else {
        highest.saturating_add(1)
    }
}

/// FR14's uniqueness-key equality (DEC-354): a transfer by `(initializer,
/// receiver, amount, anchor_sequence, comment)`; a registration by
/// `(new_public_key, initializer)` — the mempool's key (Story 7.3 RD2): a copy
/// under another sponsor, unverifiable while that sponsor is unseeded, must
/// not shut out the genuine registration; on the chain a registration is
/// matched by its key alone (DEC-352, `key_is_registered`), and only the
/// mempool search reaches this arm; a balance-only complex transaction by its ordered balance
/// inputs' `(initializer, anchor_sequence, amount, comment)` — outputs, `vote`
/// and signatures excluded, so a fee-bumped variant is a duplicate; any other
/// complex transaction (UTXO-bearing, or zero-input) by its exact bytes.
pub(super) fn same_key(a: &TransactionView<'_>, b: &TransactionView<'_>) -> bool {
    if let (Some(x), Some(y)) = (a.as_node_transfer(), b.as_node_transfer()) {
        return x.initializer() == y.initializer()
            && x.receiver() == y.receiver()
            && x.amount() == y.amount()
            && x.anchor_sequence() == y.anchor_sequence()
            && x.comment() == y.comment();
    }
    if let (Some(x), Some(y)) = (a.as_registration(), b.as_registration()) {
        return x.new_public_key() == y.new_public_key() && x.initializer() == y.initializer();
    }
    let (Some(x), Some(y)) = (a.as_complex(), b.as_complex()) else {
        return false;
    };
    if !(is_balance_only(a) && is_balance_only(b)) {
        return a.as_bytes() == b.as_bytes();
    }
    x.input_count() == y.input_count()
        && x.inputs()
            .zip(y.inputs())
            .all(|(p, q)| match (p.as_balance(), q.as_balance()) {
                (Some(p), Some(q)) => {
                    p.initializer() == q.initializer()
                        && p.anchor_sequence() == q.anchor_sequence()
                        && p.amount() == q.amount()
                        && p.comment() == q.comment()
                }
                _ => false,
            })
}

/// The FR32 step (2) relation (DEC-362): whether including `included`
/// makes FR14 answer Already-confirmed for the mempool `entry` — `same_key`,
/// except that a registration matches by `new_public_key` alone, whichever
/// sponsor: once the key is registered no registration of it can be included
/// on this chain (DEC-352), so a copy under another sponsor (DEC-358) leaves
/// too.
pub(super) fn confirms(included: &TransactionView<'_>, entry: &TransactionView<'_>) -> bool {
    match (included.as_registration(), entry.as_registration()) {
        (Some(x), Some(y)) => x.new_public_key() == y.new_public_key(),
        _ => same_key(included, entry),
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
    /// The FR6 window duplicate check of a transaction block whose parent is
    /// `parent` (DEC-349): whether one of its balance-only transactions shares
    /// its key with another of the same block, or with a transaction of a
    /// block on its ancestry at or above the lowest inclusion floor among them
    /// and at or above `below` (a window-anchored pass's segment start; below
    /// it is trusted history, DEC-129). `Err` when a block could not be read
    /// and no other carries one (DEC-606): local, never evidence.
    pub(super) fn block_carries_duplicate(
        &self,
        view: &BlockView<'_>,
        parent: u32,
        below: u32,
    ) -> Result<bool, ()> {
        let Some(txs) = view.transactions() else {
            return Ok(false);
        };
        let mut floor = u32::MAX;
        for (i, tx) in txs.iter().enumerate() {
            if !is_balance_only(&tx) {
                continue;
            }
            floor = floor.min(inclusion_floor(&tx));
            if txs.iter().take(i).any(|earlier| same_key(&earlier, &tx)) {
                return Ok(true);
            }
        }
        if floor == u32::MAX {
            return Ok(false);
        }
        let floor = floor.max(below).max(self.window_floor(view.sequence()));
        self.ancestry_carries(parent, floor, &mut |included| {
            txs.iter()
                .any(|tx| is_balance_only(&tx) && same_key(&tx, included))
        })
        .map(|at| at.is_some())
    }

    /// The lowest sequence at which a valid transaction of a block `s` can
    /// have been included before: above `max(0, s − W)`, its earliest anchor
    /// or UTXO reference (DEC-174, DEC-196) — block #0 itself while that bound
    /// is 0 (its self-transfer sits at anchor 0). It bounds every scan to the
    /// window whatever a candidate's own references claim — one below the
    /// window is invalid anyway. Without a configuration there is no bound.
    pub(super) fn window_floor(&self, seq: u32) -> u32 {
        self.active_chain_length()
            .map_or(0, |w| match seq.saturating_sub(w) {
                0 => 0,
                tail => tail.saturating_add(1),
            })
    }

    /// The sequence of the highest transaction block on the ancestry from
    /// `parent` down to sequence `floor` that carries a transaction `matches`
    /// accepts (DEC-349), for the duplicate check, FR14 and FR40 (DEC-606): a
    /// RAM walk up `parent_ref`; a block whose cached payload type is not a
    /// transaction block costs no read, every other one read once into this
    /// frame's buffer (DEC-136). A block that cannot be read is passed over;
    /// without a match the answer is then `Err`, as at once on an inconsistent
    /// ancestry.
    #[inline(never)]
    pub(super) fn ancestry_carries(
        &self,
        parent: u32,
        floor: u32,
        matches: &mut dyn FnMut(&TransactionView<'_>) -> bool,
    ) -> Result<Option<u32>, ()> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let mut idx = parent;
        let mut steps = 0usize;
        let mut unread = false;
        while idx != NONE_REF {
            let entry = self.blocks.get(idx).ok_or(())?;
            if entry.sequence() < floor {
                break;
            }
            steps += 1;
            if steps > MAX_BLOCKS {
                return Err(());
            }
            if entry.payload_type() == PAYLOAD_TYPE_TRANSACTION {
                #[cfg(test)]
                crate::approval::test_seams::count(
                    &crate::approval::test_seams::DUPLICATE_SCAN_READS,
                );
                match self.view_retained(idx, &mut buf) {
                    Some(view) => {
                        if let Some(txs) = view.transactions()
                            && txs.iter().any(|tx| matches(&tx))
                        {
                            return Ok(Some(entry.sequence()));
                        }
                    }
                    None => unread = true,
                }
            }
            idx = entry.parent_ref();
        }
        if unread { Err(()) } else { Ok(None) }
    }
}
