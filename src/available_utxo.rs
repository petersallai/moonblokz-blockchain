//! `available_utxo.rs` — ADR-016, FR3, FR6, FR34, FR51.
//!
//! Stateless helpers over the per-block `BlockEntry.available_utxo` bitfields
//! co-located in `BlockTable` (bit read/write live on `BlockEntry` /
//! `BlockTable`).
//!
//! **The bit meaning (DEC-132).** Bit *i* of a block's bitfield is 1 exactly
//! when the block's *i*-th UTXO output exists and is unspent on the current
//! derived chain; it is 0 when that output is spent, when the block has no
//! such output, and on every block outside the derived chain. The FR6 pass
//! sets an output's bit when it derives the block and clears it on the spend.
//! Because a set bit implies the output exists, the resolver rejects a missing
//! or spent output from RAM, and a block with no bit set owes no FR51
//! carry-forward without a read; a set bit costs one read of the dropping
//! block, to compare the amounts with the custodian fee (DEC-330) and to sum
//! what leaves the circulating currency (Story 7.6, DEC-384).
//!
//! **The ADR-016 reference model.** A UTXO input names the output it spends
//! as `(block_sequence, output_index)`. `block_sequence` selects the
//! referenced block, a strict ancestor of the consuming block; `output_index`
//! is the output's position in that block's **UTXO-output stream**: UTXO
//! outputs only, transaction by transaction in block order, output by output
//! within each transaction (PRD FR34). That position is also the output's bit
//! index, so resolving an input needs no transaction hash: the resolver walks
//! the in-memory ancestry to the referenced block, checks the bit, and reads
//! that one block for the output's amount and address ([`utxo_output_at`]).
//!
//! No per-output amount cache exists (DEC-304): every amount comes from the
//! block's bytes. FR51's carry-forward content is checked against the same
//! stream in the dropping block's one read ([`carry_forward_matches`], Story
//! 9.5, DEC-520).

use moonblokz_chain_types::{
    BlockView, ComplexTransactionView, OutputIterator, PAYLOAD_TYPE_TRANSACTION, UtxoOutputView,
};
use moonblokz_crypto::PUBLIC_KEY_SIZE;

/// `view`'s UTXO-output stream: an output's position in it is its
/// `output_index` and its bit. `None` when the block has no transaction list.
/// One step function, not an adapter chain, which compiles a loop of its own
/// for each kind of consumer (1.6 KB more on the RP2040).
pub(crate) fn utxo_outputs<'a>(
    view: &BlockView<'a>,
) -> Option<impl Iterator<Item = UtxoOutputView<'a>>> {
    let mut txs = view.transactions()?.iter();
    let mut outputs = None::<OutputIterator<'a>>;
    Some(core::iter::from_fn(move || {
        loop {
            if let Some(utxo) = outputs
                .as_mut()
                .and_then(|outputs| outputs.find_map(|output| output.as_utxo()))
            {
                return Some(utxo);
            }
            outputs = Some(txs.find_map(|tx| tx.as_complex())?.outputs());
        }
    }))
}

/// Returns the `output_index`-th output of `view`'s UTXO-output stream as
/// `(address, amount)`, or `None` when the block has fewer UTXO outputs (or
/// is not a transaction block).
pub(crate) fn utxo_output_at(
    view: &BlockView,
    output_index: u16,
) -> Option<([u8; PUBLIC_KEY_SIZE], u64)> {
    utxo_outputs(view)?
        .nth(output_index as usize)
        .and_then(|utxo| Some((utxo.address().try_into().ok()?, utxo.amount())))
}

/// Story 7.6 (DEC-384): the sum of the amounts of the block's available UTXO
/// outputs — `available(i)` is its bit `i` — the part of the circulating
/// currency the block holds. A block that is not a transaction block holds
/// no output, so 0; `None` when a transaction block's transactions do not
/// parse (storage and RAM disagree: the caller's local failure). A `u128`,
/// so the outputs of a block cannot overflow it (DEC-387).
pub(crate) fn unspent_sum(view: &BlockView, available: impl Fn(usize) -> bool) -> Option<u128> {
    if view.payload_type() != PAYLOAD_TYPE_TRANSACTION {
        return Some(0);
    }
    Some(
        utxo_outputs(view)?
            .enumerate()
            .filter(|(i, _)| available(*i))
            .map(|(_, utxo)| u128::from(utxo.amount()))
            .sum(),
    )
}

/// DEC-330: whether a block still holds an unspent UTXO output whose amount
/// exceeds the custodian `fee` — the only case in which FR51 owes a
/// carry-forward when the block drops, since an output at most the fee is
/// discarded (DEC-196(d)). `available(i)` is the block's available-UTXO bit
/// `i`; the amounts come from the block's bytes. `None` when the block's
/// transactions do not parse: a block with a set bit always holds them, so
/// that is storage and RAM disagreeing — the caller's local failure, never
/// "no obligation".
pub(crate) fn carries_output_above(
    view: &BlockView,
    available: impl Fn(usize) -> bool,
    fee: u64,
) -> Option<bool> {
    Some(
        utxo_outputs(view)?
            .enumerate()
            .any(|(i, utxo)| available(i) && utxo.amount() > fee),
    )
}
/// FR51 (iii)–(v) (DEC-520, DEC-196 (d)): whether `carry`'s outputs are
/// exactly the dropping block's owed outputs — every available output
/// (`available(i)`, its bit `i`) whose amount exceeds `fee`, in the block's
/// UTXO-output order, each as a UTXO output `(address, amount − fee)` — and
/// nothing else. One lockstep pass over both streams, inside the dropping
/// block's single read. `None` when the dropping block's transactions do
/// not parse (the caller's local failure, as for [`carries_output_above`]).
pub(crate) fn carry_forward_matches(
    dropping: &BlockView,
    available: impl Fn(usize) -> bool,
    fee: u64,
    carry: &ComplexTransactionView,
) -> Option<bool> {
    let mut owed = utxo_outputs(dropping)?
        .enumerate()
        .filter(|(i, utxo)| available(*i) && utxo.amount() > fee)
        .map(|(_, utxo)| utxo);
    let mut carried = carry.outputs();
    loop {
        match (owed.next(), carried.next()) {
            (None, None) => return Some(true),
            (Some(owed), Some(output)) => {
                let Some(output) = output.as_utxo() else {
                    return Some(false);
                };
                if output.address() != owed.address() || output.amount() != owed.amount() - fee {
                    return Some(false);
                }
            }
            _ => return Some(false),
        }
    }
}
