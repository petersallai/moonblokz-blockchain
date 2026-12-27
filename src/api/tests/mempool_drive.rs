//! Story 7.4 — the FR32 mempool drive (DEC-362..367): step (2) at the commit,
//! step (1) at the undo, step (3) at each completion, the verified-entry
//! signature skip, and the DEC-315 clear.

use super::super::duplicate::same_key;
use super::super::mempool_drive::expired;
use super::intake::transfer_by;
use super::switch::{
    full_w6_genesis_with_node_one, seeding_balance_block, w6_node_one_deviation, w6_node_one_prefix,
};
use super::*;

type O = ReceiveTransactionOutcome;

pub(super) fn submit<S: StorageTrait>(bc: &mut Chain16<S>, bytes: &[u8]) -> O {
    let tx = TransactionView::from_bytes(bytes).expect("a transaction");
    bc.receive_transaction(tx, 0).0
}

/// Puts `bytes` into the mempool directly, bypassing FR14 (the drive's rules
/// read only the entry's bytes).
pub(super) fn put<S: StorageTrait>(
    bc: &mut Chain16<S>,
    bytes: &[u8],
    deferred: bool,
    verified: bool,
) {
    let tx = TransactionView::from_bytes(bytes).expect("a transaction");
    assert!(matches!(
        bc.mempool.try_add(tx, 1, deferred, verified, false),
        AddResult::Admitted
    ));
}

/// Admitted, with or without an FR13 addendum (Story 7.5): a block that joins
/// the active chain may return one of the pool's transactions to send again.
pub(super) fn accepted(outcome: &ReceiveBlockOutcome) -> bool {
    matches!(
        outcome,
        ReceiveBlockOutcome::AcceptedSilently
            | ReceiveBlockOutcome::AcceptedAndSendReDisseminatedTx(_)
    )
}

pub(super) fn hash_of(bytes: &[u8]) -> [u8; 32] {
    TransactionView::from_bytes(bytes)
        .expect("a transaction")
        .hash()
}

pub(super) fn in_pool<S: StorageTrait>(bc: &Chain16<S>, bytes: &[u8]) -> bool {
    bc.mempool.contains(&hash_of(bytes))
}

/// Present and Deferred: present, but not among the eligible entries.
pub(super) fn is_deferred<S: StorageTrait>(bc: &Chain16<S>, bytes: &[u8]) -> bool {
    in_pool(bc, bytes) && !bc.mempool.eligible_iter().any(|tx| tx.as_bytes() == bytes)
}

pub(super) fn is_verified<S: StorageTrait>(bc: &Chain16<S>, bytes: &[u8]) -> bool {
    bc.mempool.verified_by_hash(&hash_of(bytes))
}

/// Node #0's self-transfer anchored at `anchor`, voting for node #1 (DEC-190).
fn zero_transfer(anchor: u32, fee: u32) -> NodeTransfer {
    transfer_by(0, 1, 0, 5, anchor, fee, 1, 0)
}

/// The spend of the mint's output `(4, 0)` into `outputs` (node #0, vote 0).
pub(super) fn spend_of_mint(
    outputs: &[Result<u64, (u32, u64)>],
) -> moonblokz_chain_types::ComplexTransaction {
    utxo_tx(5, &[(4, 0, 60 + CX_FEE)], None, outputs)
}

/// Node #0's `o5` on the mint, spending `(4, 0)` into one output: a
/// deviation (the mint credited node #1, the top at #5, I-10), worth node
/// #0's 0.
pub(super) fn o5_of<S: StorageTrait>(bc: &Chain16<S>, mint: &Block) -> Block {
    let tx = spend_of_mint(&[Ok(60)]);
    deviation_on(
        bc,
        &complex_tx_block(5, mint.view().hash(), 0, 0, &[&tx]),
        0,
    )
}

/// Node #1's `n5`, spending `(4, 0)` into two outputs: worth 1100, it
/// outranks node #0's `o5` (Story 6.3).
pub(super) fn n5_of(mint: &Block) -> Block {
    let tx = spend_of_mint(&[Ok(30), Ok(30)]);
    resign(
        &complex_tx_block(5, mint.view().hash(), 0, 0, &[&tx]),
        1,
        vote_snapshot(1000),
        NODE_ONE_KEY,
    )
}

/// The mempool as a comparable list: each entry's bytes with its Deferred,
/// verified and scan-pending flags, in slot order.
fn pool_snapshot<S: StorageTrait>(
    bc: &Chain16<S>,
) -> std::vec::Vec<(std::vec::Vec<u8>, bool, bool, bool)> {
    bc.mempool
        .entries_iter()
        .map(|tx| {
            let bytes = tx.as_bytes().to_vec();
            let deferred = is_deferred(bc, &bytes);
            let verified = is_verified(bc, &bytes);
            let pending = scan_pending(bc, &bytes);
            (bytes, deferred, verified, pending)
        })
        .collect()
}

// --- Step (2) ------------------------------------------------------------------

/// DEC-362 — a block removes every entry FR14 would now answer
/// Already-confirmed for: a fee-bumped transfer variant, a balance-only
/// complex variant with other outputs, a registration copy under another
/// sponsor, and a Deferred same-key entry; a resubmission is then
/// Already-confirmed, never Duplicate-in-mempool (7.3 review W1).
#[test]
fn step_two_removes_what_the_block_confirms() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let t = zero_transfer(4, TEST_TRANSFER_FEE);
    let bumped = zero_transfer(4, TEST_TRANSFER_FEE + 9);
    let cx = utxo_tx_vote(1, 5, &[], Some((0, 5 + CX_FEE)), &[Err((1, 5))]);
    let cx_other = utxo_tx_vote(1, 5, &[], Some((0, 5 + CX_FEE)), &[Ok(5)]);
    let reg = registration_tx(4, 0, 2, 0x32);
    let reg_copy = registration_tx(4, 1, 2, 0x32);
    let t2 = transfer_by(0, 1, 1, 7, 4, TEST_TRANSFER_FEE, 1, 0);
    let t2_variant = transfer_by(0, 1, 1, 7, 4, TEST_TRANSFER_FEE + 1, 1, 0);

    assert_eq!(submit(&mut bc, bumped.as_bytes()), O::AcceptedToMempool);
    assert_eq!(submit(&mut bc, cx_other.as_bytes()), O::AcceptedToMempool);
    put(&mut bc, reg_copy.as_bytes(), true, false);
    put(&mut bc, t2_variant.as_bytes(), true, false);
    assert_eq!(bc.mempool.entry_count(), 4);

    // A registration and a complex transaction never share a block (Tier 1).
    let b5 = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_node_transfer(&t).ok().expect("transfer");
            b.add_registration(&reg).ok().expect("registration");
            b.add_node_transfer(&t2).ok().expect("second transfer");
        }),
    );
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        bc.mempool.entry_count(),
        1,
        "only the complex variant is left"
    );
    let b6 = by_top(
        &bc,
        &tx_block(6, b5.view().hash(), 0, |b| {
            b.add_complex_transaction(&cx).ok().expect("balance spend");
        }),
    );
    assert_eq!(receive(&mut bc, &b6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(bc.mempool.entry_count(), 0, "every same-key entry left");

    for bytes in [t.as_bytes(), bumped.as_bytes()] {
        assert_eq!(submit(&mut bc, bytes), O::AlreadyConfirmed);
    }
    assert_eq!(bc.mempool.entry_count(), 0);
}

/// DEC-366 — a competing UTXO-bearing variant stays, marked Deferred with
/// its verified bit kept; its exact twin leaves; a spend of another output
/// of the same block stays ordinary.
#[test]
fn step_two_marks_a_competing_utxo_variant_deferred() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let a = spend_of_mint(&[Ok(60)]);
    let b = spend_of_mint(&[Ok(30), Ok(30)]);
    let c = utxo_tx(5, &[(4, 1, 40 + CX_FEE)], None, &[Ok(40)]);
    for tx in [&a, &b, &c] {
        assert_eq!(submit(&mut bc, tx.as_bytes()), O::AcceptedToMempool);
    }
    // Output 0 of another block: the same index, another `block_sequence`.
    let d = utxo_tx(5, &[(2, 0, 40 + CX_FEE)], None, &[Ok(40)]);
    put(&mut bc, d.as_bytes(), false, true);
    let o5 = o5_of(&bc, &mint);
    assert_eq!(receive(&mut bc, &o5), ReceiveBlockOutcome::AcceptedSilently);
    assert!(!in_pool(&bc, a.as_bytes()), "the confirmed twin left");
    assert!(is_deferred(&bc, b.as_bytes()), "the competing variant");
    assert!(
        is_verified(&bc, b.as_bytes()),
        "its signature still holds here"
    );
    assert!(in_pool(&bc, c.as_bytes()) && !is_deferred(&bc, c.as_bytes()));
    assert!(in_pool(&bc, d.as_bytes()) && !is_deferred(&bc, d.as_bytes()));
}

// --- Step (1) and the switch ------------------------------------------------------

/// DEC-309 / DEC-364 / DEC-365 / DEC-367 — a switch re-adds the undone
/// block's transaction as a Deferred, unverified entry, which FR15 then
/// judges at the switch's end (still Deferred, its input spent, but its
/// signature verified, DEC-374); every surviving entry's verified bit
/// clears and it stays ordinary; no two entries share a key; and the
/// derived state matches a node without a mempool.
#[test]
fn a_switch_re_adds_the_undone_block_and_clears_every_verified_bit() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let (mut replica, _) = faulty_utxo_genesis();
    let o5 = o5_of(&bc, &mint);
    let t = zero_transfer(4, TEST_TRANSFER_FEE);
    let c = utxo_tx(5, &[(4, 1, 40 + CX_FEE)], None, &[Ok(40)]);
    for (chain, submit_too) in [(&mut bc, true), (&mut replica, false)] {
        assert_eq!(receive(chain, &o5), ReceiveBlockOutcome::AcceptedSilently);
        if submit_too {
            assert_eq!(submit(chain, t.as_bytes()), O::AcceptedToMempool);
            assert_eq!(submit(chain, c.as_bytes()), O::AcceptedToMempool);
        }
    }
    assert!(is_verified(&bc, t.as_bytes()));

    let n5 = n5_of(&mint);
    let mut chosen = None;
    for chain in [&mut bc, &mut replica] {
        let outcome = receive(chain, &n5);
        assert!(accepted(&outcome));
        if let ReceiveBlockOutcome::AcceptedAndSendReDisseminatedTx(hash) = outcome {
            chosen.get_or_insert(hash);
        }
        assert_eq!(head_of(chain), (5, n5.view().hash()), "switched");
    }
    let o5_tx = spend_of_mint(&[Ok(60)]);
    let n5_tx = spend_of_mint(&[Ok(30), Ok(30)]);
    assert!(is_deferred(&bc, o5_tx.as_bytes()), "re-added Deferred");
    // FR15 judged it at the switch's end (DEC-371): its input is spent on the
    // new branch, so it stays Deferred, but its signature was verified there
    // against the output's address (DEC-353), which the bit records (DEC-374).
    assert!(is_verified(&bc, o5_tx.as_bytes()));
    assert!(!in_pool(&bc, n5_tx.as_bytes()));
    for survivor in [t.as_bytes(), c.as_bytes()] {
        assert!(
            in_pool(&bc, survivor) && !is_deferred(&bc, survivor),
            "ordinary"
        );
        // Every bit cleared at the undo; FR13's dry-run of the one it chose
        // on n5 verified it again and kept the report (DEC-374).
        assert_eq!(
            is_verified(&bc, survivor),
            chosen == Some(hash_of(survivor)),
            "cleared, unless FR13 chose and verified it"
        );
    }
    assert!(chosen.is_some(), "FR13 chose one of the survivors");
    assert_eq!(bc.mempool.entry_count(), 3);
    let entries: std::vec::Vec<_> = bc.mempool.entries_iter().collect();
    for (i, x) in entries.iter().enumerate() {
        for y in &entries[i + 1..] {
            assert!(!same_key(x, y), "no two entries share a key");
        }
    }
    assert!(
        bc.node_info == replica.node_info
            && bc.vote_engine == replica.vote_engine
            && bc.blocks == replica.blocks,
        "the mempool changes no derived state (FR63)"
    );
}

/// DEC-364 — after the switch, a surviving entry and a re-added one are
/// verified again: the surviving ordinary one when a block of the new branch
/// includes it (DEC-367), the re-added one by FR15 at the switch's end, which
/// promotes it (DEC-371, DEC-374).
#[test]
fn surviving_and_re_added_entries_are_verified_again_after_a_switch() {
    use crate::approval::test_seams::counted;
    let (mut bc, mint) = faulty_utxo_genesis();
    let spend = spend_of_mint(&[Ok(60)]);
    let cx = utxo_tx_vote(1, 5, &[], Some((0, 5 + CX_FEE)), &[Err((1, 5))]);
    let o5 = deviation_on(
        &bc,
        &complex_tx_block(5, mint.view().hash(), 0, 0, &[&spend, &cx]),
        0,
    );
    assert_eq!(receive(&mut bc, &o5), ReceiveBlockOutcome::AcceptedSilently);
    let t = zero_transfer(4, TEST_TRANSFER_FEE);
    assert_eq!(submit(&mut bc, t.as_bytes()), O::AcceptedToMempool);
    let n5 = n5_of(&mint);
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert!(accepted(&receive(&mut bc, &n5)));
    assert!(
        in_pool(&bc, cx.as_bytes()) && !is_deferred(&bc, cx.as_bytes()),
        "re-added, then promoted"
    );
    assert!(is_verified(&bc, cx.as_bytes()));
    assert!(!is_verified(&bc, t.as_bytes()), "the surviving bit cleared");
    let at_switch = counted(&TX_SIGNATURE_VERIFICATIONS) - before;
    let n6 = by_top(
        &bc,
        &tx_block(6, n5.view().hash(), 0, |b| {
            b.add_node_transfer(&t).ok().expect("transfer");
            b.add_complex_transaction(&cx).ok().expect("balance spend");
        }),
    );
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert_eq!(receive(&mut bc, &n6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (6, n6.view().hash()));
    assert_eq!(
        counted(&TX_SIGNATURE_VERIFICATIONS) - before,
        1,
        "the surviving entry; the re-added one skips"
    );
    // n5's own transaction, then FR15's judgments of the two re-added ones:
    // `cx` (promoted) and o5's `spend`, whose input n5 spent — verified first,
    // then Remains-Deferred (DEC-353, DEC-374).
    assert_eq!(at_switch, 3);
    assert!(is_deferred(&bc, spend.as_bytes()) && is_verified(&bc, spend.as_bytes()));
    assert!(!in_pool(&bc, t.as_bytes()) && !in_pool(&bc, cx.as_bytes()));
}

/// DEC-370 — a re-add skips a transaction whose key the pool already holds:
/// the same bytes, or a same-key variant, admitted Deferred while its twin
/// was on the chain (7.3's scan read fault, DEC-350).
#[test]
fn a_re_add_skips_a_key_the_pool_already_holds() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let t = zero_transfer(4, TEST_TRANSFER_FEE);
    let t2 = transfer_by(0, 1, 1, 7, 4, TEST_TRANSFER_FEE, 1, 0);
    let t2_variant = transfer_by(0, 1, 1, 7, 4, TEST_TRANSFER_FEE + 1, 1, 0);
    let b5 = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_node_transfer(&t).ok().expect("transfer");
            b.add_node_transfer(&t2).ok().expect("second transfer");
        }),
    );
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
    put(&mut bc, t.as_bytes(), true, false);
    put(&mut bc, t2_variant.as_bytes(), true, false);
    assert_eq!(bc.undo_active_head(), Ok(()));
    let copies = bc
        .mempool
        .entries_iter()
        .filter(|tx| tx.as_bytes() == t.as_bytes())
        .count();
    assert_eq!(copies, 1, "not twice");
    assert!(!in_pool(&bc, t2.as_bytes()), "the variant holds its key");
    assert_eq!(bc.mempool.entry_count(), 2);
}

/// A chain whose tip `z3`, node #1's, holds one transfer of node #0 (own),
/// and the blocks of the failed switch below: node #1's twin `x3` of `z3`
/// with a transfer of its own, node #0's `x4` with a forged vote header, and
/// node #1's `x5` on it. `x3` alone ranks below `z3` (one value, no larger, a
/// higher hash on a tie), so the restored chain stays the head (DEC-574).
pub(super) fn failed_switch_world() -> (TestChain, Block, [Block; 3]) {
    let (mut bc, _, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    assert_eq!(receive(&mut bc, &a2), ReceiveBlockOutcome::AcceptedSilently);
    let z3 = by_top(
        &bc,
        &tx_block(3, a2.view().hash(), 0, votes_by(3, 0, 1, 1, 8)),
    );
    assert_eq!(z3.view().creator(), 1);
    assert_eq!(receive(&mut bc, &z3), ReceiveBlockOutcome::AcceptedSilently);
    let x3 = (50..114)
        .map(|salt| alt(3, a2.view().hash(), 1, 1, 1, salt, false))
        .find(|x3| !tip_rank(x3).outranks(&tip_rank(&z3)))
        .expect("a lower-ranked twin within 64 salts");
    let x4_honest = alt(4, x3.view().hash(), 0, 1, 1, 51, false);
    let x4 = resign(&x4_honest, 0, x4_honest.view().consumed_votes() + 7, 1);
    let x5 = alt(5, x4.view().hash(), 1, 1, 0, 52, false);
    (bc, z3, [x3, x4, x5])
}

/// A full pool of node #1's transfers (not own for node #0), the first
/// `deferred` of them Deferred.
pub(super) fn fill_pool<S: StorageTrait>(
    bc: &mut Chain16<S>,
    deferred: usize,
) -> std::vec::Vec<NodeTransfer> {
    let fillers: std::vec::Vec<NodeTransfer> = (0..TEST_MEMPOOL_ENTRIES as u64)
        .map(|i| transfer_by(1, NODE_ONE_KEY, 2, 100 + i, 1, TEST_TRANSFER_FEE, 0, 0))
        .collect();
    for (i, filler) in fillers.iter().enumerate() {
        put(bc, filler.as_bytes(), i < deferred, false);
    }
    fillers
}

/// The transactions of `block`, as bytes.
pub(super) fn txs_of(block: &Block) -> std::vec::Vec<std::vec::Vec<u8>> {
    block
        .view()
        .transactions()
        .expect("transactions")
        .iter()
        .map(|tx| tx.as_bytes().to_vec())
        .collect()
}

/// DEC-365 — a failed switch restores through the same step pair: the
/// walk undoes node #0's `z3` (re-adding its own transfer, which an FR33
/// draw makes room for), applies `x3`, fails at `x4`'s forged vote header,
/// and the restore undoes `x3` (re-adding its transfer as Deferred) and
/// re-applies `z3` (removing its transfer again). The filler the walk
/// evicted stays evicted: nothing is journaled. Half the fillers are
/// non-own Deferred, so `x3`'s non-own re-add has entries to draw against
/// (DEC-383); `z3`'s own re-add takes one of them first. Storing `x5` /
/// `x4` runs no step (3), so FR15 does not touch the fillers before the
/// switch.
#[test]
fn a_restore_runs_through_the_step_pair_without_a_journal() {
    let (mut bc, z3, [x3, x4, x5]) = failed_switch_world();
    let fillers = fill_pool(&mut bc, TEST_MEMPOOL_ENTRIES / 2);
    for blk in [&x5, &x4, &x3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (3, z3.view().hash()), "restored");
    assert_eq!(status_of(&bc, &x4), None, "the offender is deleted");
    for bytes in txs_of(&z3) {
        assert!(!in_pool(&bc, &bytes), "re-applied: left again");
    }
    let readded: std::vec::Vec<_> = txs_of(&x3)
        .into_iter()
        .filter(|bytes| in_pool(&bc, bytes))
        .collect();
    assert!(!readded.is_empty(), "x3's transfer won its draw");
    for bytes in &readded {
        // Re-added Deferred, then judged by FR15 at the restore's end
        // (DEC-371): valid on the kept chain, it is Promoted and verified.
        assert!(
            !is_deferred(&bc, bytes) && is_verified(&bc, bytes),
            "an undone new-branch transaction, promoted by FR15"
        );
    }
    let entries: std::vec::Vec<_> = bc.mempool.entries_iter().collect();
    for (i, x) in entries.iter().enumerate() {
        for y in &entries[i + 1..] {
            assert!(!same_key(x, y), "no two entries share a key");
        }
    }
    let kept = fillers
        .iter()
        .filter(|filler| in_pool(&bc, filler.as_bytes()))
        .count();
    assert_eq!(usize::from(bc.mempool.entry_count()), kept + readded.len());
    assert!(
        kept < fillers.len(),
        "z3's own re-add evicted a filler, and the restore does not bring it back"
    );
}

/// DEC-383 (story 7.8 D2) — the same restore into a pool of ordinary
/// fillers only: `x3`'s re-add is a non-own Deferred arrival with no non-own
/// Deferred entry to displace, so it is refused and every ordinary filler
/// the walk left stays. `z3`'s re-apply then frees its own entry's slot, and
/// the refused re-add is not retried. Every filler and both re-adds are
/// transfers of one size, so `z3`'s re-add takes exactly one filler.
#[test]
fn a_restore_readd_never_displaces_an_ordinary_entry() {
    let (mut bc, z3, [x3, x4, x5]) = failed_switch_world();
    let fillers = fill_pool(&mut bc, 0);
    let held = |bc: &TestChain| {
        fillers
            .iter()
            .filter(|filler| in_pool(bc, filler.as_bytes()))
            .count()
    };
    // Where a transfer is larger the pool fills by bytes, one filler short.
    let before = held(&bc);
    for blk in [&x5, &x4, &x3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (3, z3.view().hash()), "restored");
    for bytes in txs_of(&x3).iter().chain(txs_of(&z3).iter()) {
        assert!(!in_pool(&bc, bytes), "x3's re-add refused, z3's left again");
    }
    let kept = held(&bc);
    assert_eq!(kept, before - 1, "only z3's own re-add took a filler");
    assert_eq!(
        usize::from(bc.mempool.entry_count()),
        kept,
        "a slot left free"
    );
}

/// DEC-309 — the undo re-adds the block's ordinary transaction but no
/// zero-input carry-forward: that is the block creator's own (FR51), never a
/// submittable transaction (DEC-360).
#[test]
fn an_undo_re_adds_no_carry_forward() {
    // The W6 founder's mint of 5 at #3 drops at #9, which carries it as 4
    // (custodian fee 1) beside an ordinary transaction: an owed carry-forward
    // (FR51, DEC-392).
    let (mut bc, chain) = super::window::w6_founder_with_mint(&[Ok(5)]);
    let carry = utxo_tx(9, &[], None, &[Ok(4)]);
    let ordinary = utxo_tx(9, &[], Some((0, 10 + CX_FEE)), &[Err((0, 10))]);
    let block = complex_tx_block(9, chain[8].view().hash(), 0, 0, &[&carry, &ordinary]);
    assert_eq!(
        receive(&mut bc, &block),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(bc.undo_active_head(), Ok(()));
    assert_eq!(bc.mempool.entry_count(), 1);
    let ordinary_hash = hash_of(ordinary.as_bytes());
    assert!(
        bc.mempool.contains(&ordinary_hash)
            && !bc
                .mempool
                .eligible_iter()
                .any(|tx| tx.as_bytes() == ordinary.as_bytes()),
        "the ordinary transaction is re-added, Deferred"
    );
    assert!(!bc.mempool.contains(&hash_of(carry.as_bytes())));
}

/// DEC-309 / DEC-364 — undoing a balance block re-adds nothing but still
/// clears every verified bit.
#[test]
fn an_undone_balance_block_re_adds_nothing_and_clears_the_bits() {
    // Node #0's replay at #6, owed by #0's drop (Story 9.3, DEC-519).
    let (mut bc, b5) = genesis_owing_balance(CURRENCY);
    let balance = snapshot_block(&bc, 6, b5.view().hash());
    assert_eq!(
        receive(&mut bc, &balance),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let t = transfer_by(0, 1, 0, 5, 1, TEST_TRANSFER_FEE, 0, 0);
    put(&mut bc, t.as_bytes(), false, true);
    assert_eq!(bc.undo_active_head(), Ok(()));
    assert_eq!(bc.mempool.entry_count(), 1);
    assert!(!is_verified(&bc, t.as_bytes()));
}

/// DEC-365 — a committed switch expires at the new head's bound: on `W = 6`
/// the commit lands on #9 (the next block's bound is 4), so an entry
/// anchored at 3 leaves and one anchored at 4 stays (the branch of
/// `fr23_tail_advances_wait_for_the_commit`). (Story 9.2: the abandoned
/// branch ends at node #0's deviation `b4` ([`w6_node_one_deviation`]): no
/// run block can stand above it before `W`, where its positions owe nothing;
/// the DEC-484 seam is retired.)
#[test]
fn a_committed_switch_expires_at_the_new_heads_bound() {
    let (mut fresh, _, b3) = w6_node_one_prefix();
    let n4 = real_on(
        &fresh,
        &tx_block(4, b3.view().hash(), 0, votes_by(4, 1, 0, 1, 54)),
        1,
        NODE_ONE_KEY,
    );
    assert_eq!(
        receive(&mut fresh, &n4),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let n5 = real_on(
        &fresh,
        &tx_block(5, n4.view().hash(), 0, votes_by(5, 1, 0, 1, 55)),
        0,
        1,
    );
    assert_eq!(
        receive(&mut fresh, &n5),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let n6 = seeding_balance_block(&fresh, 6, n5.view().hash());
    let n7 = w6_config_anchor_block(7, n6.view().hash());
    for blk in [&n6, &n7] {
        assert_eq!(
            receive(&mut fresh, blk),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    // #7's liveness credit goes to `n4`'s creator: node #1 tops #8 (I-10).
    let n8 = by_top(
        &fresh,
        &tx_block(8, n7.view().hash(), 0, votes_by(8, 1, 0, 3, 53)),
    );
    assert_eq!(
        receive(&mut fresh, &n8),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let n9 = by_top(
        &fresh,
        &tx_block(9, n8.view().hash(), 0, votes_by(9, 1, 0, 3, 57)),
    );

    let (mut bc, _, _) = w6_node_one_deviation();
    let stale = transfer_by(0, 1, 1, 5, 3, TEST_TRANSFER_FEE, 1, 0);
    let kept = transfer_by(0, 1, 1, 5, 4, TEST_TRANSFER_FEE, 1, 0);
    put(&mut bc, stale.as_bytes(), false, false);
    put(&mut bc, kept.as_bytes(), false, false);
    for blk in [&n9, &n8, &n7, &n6, &n5, &n4] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (9, n9.view().hash()), "committed");
    assert!(
        !in_pool(&bc, stale.as_bytes()),
        "below the new head's bound"
    );
    assert!(in_pool(&bc, kept.as_bytes()));
}

// --- Step (3) --------------------------------------------------------------------

/// DEC-365 — a restore ends with step (3) at the original head's bound: on
/// `W = 6` with the head at #6 (the next block's bound is 1), an entry
/// anchored at 0 leaves when the switch toward node #1's `s6` fails and
/// restores (Story 6.14's skipped replay), though no extension or commit
/// ran; one anchored at 1 stays.
#[test]
fn a_restore_expires_at_the_original_heads_bound() {
    let (mut bc, _, b5) = full_w6_genesis_with_node_one();
    // Node #0's replay of #0, beside the top node #1: a deviation (I-10).
    let r6 = deviation_on(&bc, &snapshot_block(&bc, 6, b5.view().hash()), 0);
    assert_eq!(receive(&mut bc, &r6), ReceiveBlockOutcome::AcceptedSilently);
    let stale = transfer_by(0, 1, 1, 5, 0, TEST_TRANSFER_FEE, 1, 0);
    let fresh = transfer_by(0, 1, 1, 5, 1, TEST_TRANSFER_FEE, 1, 0);
    put(&mut bc, stale.as_bytes(), false, false);
    put(&mut bc, fresh.as_bytes(), false, false);
    let (at_b5, _, _) = full_w6_genesis_with_node_one();
    let s6 = real_on(
        &at_b5,
        &tx_block(6, b5.view().hash(), 0, votes_for(6, 0, 3, 60)),
        1,
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &s6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(status_of(&bc, &s6), None, "the skipped replay deleted it");
    assert_eq!(head_of(&bc), (6, r6.view().hash()), "restored");
    assert!(
        !in_pool(&bc, stale.as_bytes()),
        "below the restored head's bound"
    );
    assert!(in_pool(&bc, fresh.as_bytes()));
}

/// DEC-363 — the rule at its boundaries for a block `s`: an anchor at
/// `s − W` stays and one below leaves; a UTXO reference `W − 1` below `s`
/// stays and one `W` below leaves; while `s < W` nothing leaves (a
/// `block_sequence = 0` reference included), at `s = W` it does; a reference
/// at or above `s` never expires.
#[test]
fn the_expiry_rule_is_the_steps_window_rule() {
    let w = 6;
    let transfer_at = |anchor| transfer_by(0, 1, 0, 5, anchor, 1, 1, 0);
    let utxo_at = |bs| utxo_tx(bs + 1, &[(bs, 0, 10)], None, &[Ok(10)]);
    let exp = |bytes: &[u8], s| expired(&TransactionView::from_bytes(bytes).expect("tx"), s, w);
    assert!(!exp(transfer_at(4).as_bytes(), 10), "anchor s − W");
    assert!(exp(transfer_at(3).as_bytes(), 10), "anchor s − W − 1");
    assert!(!exp(utxo_at(5).as_bytes(), 10), "UTXO s − W + 1");
    assert!(exp(utxo_at(4).as_bytes(), 10), "UTXO s − W");
    assert!(!exp(utxo_at(0).as_bytes(), 5), "s < W: nothing");
    assert!(!exp(transfer_at(0).as_bytes(), 5));
    assert!(exp(utxo_at(0).as_bytes(), 6), "s = W: the step refuses it");
    assert!(
        !exp(transfer_at(0).as_bytes(), 6),
        "anchor 0 at s = W: s − W = 0"
    );
    assert!(!exp(transfer_at(12).as_bytes(), 10), "a future anchor");
    assert!(!exp(utxo_at(12).as_bytes(), 10), "a future UTXO reference");
    let reg = registration_tx(3, 0, 1, 0x40);
    assert!(
        exp(reg.as_bytes(), 10),
        "a registration by its anchor (DEC-356)"
    );
    let balance = utxo_tx(4, &[], Some((0, 10)), &[Err((0, 9))]); // anchored 3
    assert!(exp(balance.as_bytes(), 10), "a balance input by its anchor");
}

/// DEC-363 / DEC-365 — a head extension on a full `W = 6` window expires
/// the entries the next block cannot include, and keeps the rest.
#[test]
fn a_head_extension_expires_what_the_next_block_cannot_include() {
    let (mut bc, b5) = full_w6_genesis();
    let tr = |anchor| transfer_by(0, 1, 0, 5, anchor, 1, 0, 0);
    let reg = |anchor, pk| registration_tx(anchor, 0, 1, pk);
    let bal = |seq| utxo_tx(seq, &[], Some((0, 10)), &[Err((0, 9))]);
    let utxo = |bs| utxo_tx(bs + 1, &[(bs, 0, 10)], None, &[Ok(10)]);
    let gone = [
        tr(0).as_bytes().to_vec(),
        reg(0, 0x40).as_bytes().to_vec(),
        bal(1).as_bytes().to_vec(),
        utxo(1).as_bytes().to_vec(),
    ];
    let kept = [
        tr(1).as_bytes().to_vec(),
        reg(1, 0x41).as_bytes().to_vec(),
        bal(2).as_bytes().to_vec(),
        utxo(2).as_bytes().to_vec(),
    ];
    // The expiring ones are Deferred: step (3) removes them before the FR15
    // pass of the same call could judge them (DEC-371).
    for bytes in &gone {
        put(&mut bc, bytes, true, false);
    }
    for bytes in &kept {
        put(&mut bc, bytes, false, false);
    }
    let passes = crate::approval::test_seams::counted(&crate::approval::test_seams::FR15_PASSES);
    // The extension drops the tail #0, node #0's seed source: a snapshot.
    let b6 = snapshot_block(&bc, 6, b5.view().hash());
    assert_eq!(receive(&mut bc, &b6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc).0, 6);
    for bytes in &gone {
        assert!(!in_pool(&bc, bytes), "below the next block's window");
    }
    assert_eq!(
        crate::approval::test_seams::counted(&crate::approval::test_seams::FR15_PASSES) - passes,
        1,
        "FR15 ran after step (3)"
    );
    for bytes in &kept {
        assert!(in_pool(&bc, bytes), "the next block can include it");
    }
}

// --- The verified-entry skip ------------------------------------------------------

/// DEC-364 — a block whose transactions are all verified entries (a
/// transfer, a registration, a balance-input spend, a UTXO spend) derives
/// without one transaction-signature verification, to the same state as a
/// node that verified all four.
#[test]
fn a_block_of_verified_entries_is_derived_without_verifying_them() {
    use crate::approval::test_seams::counted;
    let (mut bc, mint) = faulty_utxo_genesis();
    let (mut replica, _) = faulty_utxo_genesis();
    let t = zero_transfer(4, TEST_TRANSFER_FEE);
    let reg = registration_tx(4, 0, 2, 0x32);
    let cx = utxo_tx_vote(1, 5, &[], Some((0, 5 + CX_FEE)), &[Err((1, 5))]);
    let spend = utxo_tx(5, &[(4, 0, 60 + CX_FEE)], None, &[Err((1, 60))]);
    for bytes in [
        t.as_bytes(),
        reg.as_bytes(),
        cx.as_bytes(),
        spend.as_bytes(),
    ] {
        assert_eq!(submit(&mut bc, bytes), O::AcceptedToMempool);
        assert!(is_verified(&bc, bytes));
    }
    // A registration and a complex transaction never share a block (Tier 1).
    let b5 = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_node_transfer(&t).ok().expect("transfer");
            b.add_registration(&reg).ok().expect("registration");
        }),
    );
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
    let b6 = by_top(
        &bc,
        &tx_block(6, b5.view().hash(), 0, |b| {
            b.add_complex_transaction(&cx).ok().expect("balance spend");
            b.add_complex_transaction(&spend).ok().expect("utxo spend");
        }),
    );
    assert_eq!(receive(&mut bc, &b6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc).0, 6);
    assert_eq!(
        counted(&TX_SIGNATURE_VERIFICATIONS) - before,
        0,
        "all skipped"
    );
    assert_eq!(bc.mempool.entry_count(), 0);

    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    for blk in [&b5, &b6] {
        assert_eq!(
            receive(&mut replica, blk),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(counted(&TX_SIGNATURE_VERIFICATIONS) - before, 4, "one each");
    assert!(
        bc.node_info == replica.node_info
            && bc.vote_engine == replica.vote_engine
            && bc.blocks == replica.blocks,
        "the same derived state (FR63)"
    );
}

/// DEC-364 — the skip needs the exact bytes: a same-key transfer with a
/// forged signature is verified and refused. A Deferred entry put in without
/// a verification is verified at derivation. An entry capped to Deferred by
/// its future anchor was verified at intake (DEC-374), so its block skips it.
#[test]
fn only_verified_exact_bytes_skip_verification() {
    use crate::approval::test_seams::counted;
    let (mut bc, mint) = faulty_utxo_genesis();
    let t = zero_transfer(4, TEST_TRANSFER_FEE);
    assert_eq!(submit(&mut bc, t.as_bytes()), O::AcceptedToMempool);
    let forged = NodeTransfer::new(1, 4, 0, 0, 5, TEST_TRANSFER_FEE, 0, &[0xAA; SIGNATURE_SIZE]);
    let bad = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_node_transfer(&forged).ok().expect("forged transfer");
        }),
    );
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    let _ = receive(&mut bc, &bad);
    assert_eq!(counted(&TX_SIGNATURE_VERIFICATIONS) - before, 1, "verified");
    assert_eq!(head_of(&bc).0, 4, "and refused");

    let (mut bc, mint) = faulty_utxo_genesis();
    put(&mut bc, t.as_bytes(), true, false);
    let good = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_node_transfer(&t).ok().expect("transfer");
        }),
    );
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert_eq!(
        receive(&mut bc, &good),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(
        counted(&TX_SIGNATURE_VERIFICATIONS) - before,
        1,
        "a Deferred entry"
    );

    let future = zero_transfer(6, TEST_TRANSFER_FEE);
    assert_eq!(submit(&mut bc, future.as_bytes()), O::Deferred);
    assert!(
        is_verified(&bc, future.as_bytes()),
        "DEC-374: Deferred by its future anchor, its signature verified"
    );
    // When the chain reaches its anchor, its block skips it.
    let b6 = by_top(
        &bc,
        &tx_block(6, good.view().hash(), 0, |b| {
            let t2 = transfer_by(0, 1, 1, 7, 5, TEST_TRANSFER_FEE, 1, 0);
            b.add_node_transfer(&t2).ok().expect("transfer");
        }),
    );
    assert_eq!(receive(&mut bc, &b6), ReceiveBlockOutcome::AcceptedSilently);
    let b7 = by_top(
        &bc,
        &tx_block(7, b6.view().hash(), 0, |b| {
            b.add_node_transfer(&future).ok().expect("future transfer");
        }),
    );
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert_eq!(receive(&mut bc, &b7), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        counted(&TX_SIGNATURE_VERIFICATIONS) - before,
        0,
        "verified at intake, skipped when its block arrives (DEC-374)"
    );
}

// --- DEC-315 and determinism ------------------------------------------------------

/// DEC-315 — a Ready → Collecting re-entry clears the mempool, and the FR3
/// pass back to Ready adds nothing.
#[test]
fn a_reentry_clears_the_mempool() {
    let (mut bc, _) = faulty_utxo_genesis();
    let t = zero_transfer(4, TEST_TRANSFER_FEE);
    assert_eq!(submit(&mut bc, t.as_bytes()), O::AcceptedToMempool);
    let _ = bc.reenter_collecting();
    assert!(bc.is_ready(), "the spine returned to Ready");
    assert_eq!(bc.mempool.entry_count(), 0);
    assert_eq!(bc.mempool.byte_usage(), 0);
}

/// Every ordinary entry with its stored fee, in priority order.
fn fees_of<S: StorageTrait>(bc: &Chain16<S>) -> std::vec::Vec<(std::vec::Vec<u8>, u64)> {
    let mut cursor = None;
    core::iter::from_fn(|| {
        let (slot, tx) = bc.mempool.top_after(cursor)?;
        cursor = Some(slot);
        let crc = bc.mempool.hash_crc32_at(slot);
        let (fee, _) = bc
            .mempool
            .lowest_fee_per_byte_where(|value| Some(value) == crc)
            .expect("the entry itself");
        Some((tx.as_bytes().to_vec(), fee))
    })
    .collect()
}

/// FR63 / NFR18 / NFR25 — the same calls give the same mempool, entry by
/// entry, flags and fees included: a switch, and a failed switch whose
/// re-adds draw against a full pool (FR33) followed by a DEC-205 re-entry.
#[test]
fn the_drive_is_deterministic() {
    let run = || {
        let (mut bc, mint) = faulty_utxo_genesis();
        let o5 = o5_of(&bc, &mint);
        assert_eq!(receive(&mut bc, &o5), ReceiveBlockOutcome::AcceptedSilently);
        for tx in [
            zero_transfer(4, TEST_TRANSFER_FEE).as_bytes().to_vec(),
            utxo_tx(5, &[(4, 1, 40 + CX_FEE)], None, &[Ok(40)])
                .as_bytes()
                .to_vec(),
        ] {
            assert_eq!(submit(&mut bc, &tx), O::AcceptedToMempool);
        }
        let outcome = receive(&mut bc, &n5_of(&mint));
        assert!(accepted(&outcome));
        (
            outcome,
            pool_snapshot(&bc),
            fees_of(&bc),
            bc.mempool.byte_usage(),
        )
    };
    assert_eq!(run(), run());

    let restore = || {
        let (mut bc, _, [x3, x4, x5]) = failed_switch_world();
        // Deferred fillers, so `x3`'s non-own re-add draws (DEC-383).
        let _ = fill_pool(&mut bc, TEST_MEMPOOL_ENTRIES / 2);
        for blk in [&x5, &x4, &x3] {
            assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
        }
        let after_restore = (pool_snapshot(&bc), fees_of(&bc), bc.mempool.byte_usage());
        let _ = bc.reenter_collecting();
        (after_restore, bc.mempool.entry_count())
    };
    assert_eq!(restore(), restore());
}

// --- Story 7.5: FR15 re-evaluation (DEC-371..375) --------------------------------

/// Whether `bytes` is a Deferred entry whose duplicate scan is pending
/// (DEC-373).
fn scan_pending<S: StorageTrait>(bc: &Chain16<S>, bytes: &[u8]) -> bool {
    let mut slot = 0;
    while let Some((at, tx, pending)) = bc.mempool.deferred_from(slot) {
        if tx.as_bytes() == bytes {
            return pending;
        }
        slot = at + 1;
    }
    false
}

/// Node #1's transfer to node #0 of `amount`, anchored at `anchor`, voting
/// for `vote`, at `fee`.
pub(super) fn one_transfer(
    amount: u64,
    anchor: u32,
    fee: u32,
    vote: u32,
    comment: u64,
) -> NodeTransfer {
    transfer_by(1, NODE_ONE_KEY, 0, amount, anchor, fee, vote, comment)
}

/// The block of `bc`'s top at `seq` on `prev`, `bc`'s active head, carrying
/// `txs` (I-10).
pub(super) fn transfers_block<S: StorageTrait>(
    bc: &Chain16<S>,
    seq: u32,
    prev: &Block,
    txs: &[&NodeTransfer],
) -> Block {
    let template = tx_block(seq, prev.view().hash(), 0, |b| {
        for tx in txs {
            b.add_node_transfer(tx).ok().expect("transfer");
        }
    });
    by_top(bc, &template)
}

/// DEC-371..374 — a transfer Deferred for its vote target is admitted with
/// its signature verified, stays Deferred while the target is missing, and
/// is promoted, without another verification and without a window scan
/// (DEC-372), by the head extension that registers the target. An ordinary
/// entry is left as it is.
#[test]
fn a_vote_target_registration_promotes_the_waiting_transfer() {
    use crate::approval::test_seams::{DUPLICATE_SCAN_READS, counted};
    let (mut bc, mint) = faulty_utxo_genesis();
    let waiting = one_transfer(10, 4, TEST_TRANSFER_FEE, 2, 1);
    assert_eq!(submit(&mut bc, waiting.as_bytes()), O::Deferred);
    assert!(is_deferred(&bc, waiting.as_bytes()));
    assert!(is_verified(&bc, waiting.as_bytes()), "DEC-374");
    // A registration for a later slot waits too, its signature verified.
    let later_slot = registration_tx(4, 0, 3, 0x33);
    assert_eq!(submit(&mut bc, later_slot.as_bytes()), O::Deferred);
    assert!(
        is_verified(&bc, later_slot.as_bytes()),
        "DEC-374, registration"
    );
    let ordinary = one_transfer(11, 4, TEST_TRANSFER_FEE, 0, 2);
    put(&mut bc, ordinary.as_bytes(), false, false);

    let other = zero_transfer(4, TEST_TRANSFER_FEE);
    let b5 = transfers_block(&bc, 5, &mint, &[&other]);
    assert!(accepted(&receive(&mut bc, &b5)));
    assert!(
        is_deferred(&bc, waiting.as_bytes()),
        "node 2 is still missing"
    );

    let reg = registration_tx(5, 0, 2, 0x32);
    let b6 = tx_block(6, b5.view().hash(), 0, |b| {
        b.add_registration(&reg).ok().expect("registration");
    });
    let (signatures, scans) = (
        counted(&TX_SIGNATURE_VERIFICATIONS),
        counted(&DUPLICATE_SCAN_READS),
    );
    assert!(accepted(&receive(&mut bc, &b6)));
    assert!(
        in_pool(&bc, waiting.as_bytes()) && !is_deferred(&bc, waiting.as_bytes()),
        "promoted"
    );
    assert_eq!(
        counted(&TX_SIGNATURE_VERIFICATIONS) - signatures,
        1,
        "the registration's own; the promoted transfer skips"
    );
    assert_eq!(counted(&DUPLICATE_SCAN_READS) - scans, 0, "no window scan");
    assert!(
        !is_deferred(&bc, ordinary.as_bytes()) && !is_verified(&bc, ordinary.as_bytes()),
        "an ordinary entry is untouched"
    );
    assert!(
        in_pool(&bc, later_slot.as_bytes()) && !is_deferred(&bc, later_slot.as_bytes()),
        "node 2 registered: node 3's registration has its slot now"
    );
}

/// FR15 — a debit the balance does not cover stays Deferred, never removed,
/// and is promoted once a credit covers it.
#[test]
fn a_credit_promotes_a_balance_short_transfer() {
    let (mut bc, mint) = faulty_utxo_genesis();
    // Node #1 earns #5's fee as its creator (I-10), so the debit exceeds its
    // funds by more than that; #6's credit of 1 000 covers it.
    let short = one_transfer(NODE_ONE_FUNDS + 500, 4, TEST_TRANSFER_FEE, 0, 1);
    assert_eq!(submit(&mut bc, short.as_bytes()), O::Deferred);
    let unrelated = zero_transfer(4, TEST_TRANSFER_FEE);
    let b5 = transfers_block(&bc, 5, &mint, &[&unrelated]);
    assert!(accepted(&receive(&mut bc, &b5)));
    assert!(is_deferred(&bc, short.as_bytes()), "Remains-Deferred, kept");
    let credit = transfer_by(0, 1, 1, 1_000, 5, TEST_TRANSFER_FEE, 1, 0);
    let b6 = transfers_block(&bc, 6, &b5, &[&credit]);
    assert!(accepted(&receive(&mut bc, &b6)));
    assert!(in_pool(&bc, short.as_bytes()) && !is_deferred(&bc, short.as_bytes()));
}

/// DEC-374 — an unseeded initializer's transfer is unverified; once its
/// key is registered FR15 verifies it once (Remains-Deferred: no balance),
/// and the credit that promotes it costs no further verification.
#[test]
fn an_unseeded_initializer_is_verified_once_its_key_arrives() {
    use crate::approval::test_seams::counted;
    let (mut bc, mint) = faulty_utxo_genesis();
    let two = transfer_by(2, 0x32, 0, 10, 4, TEST_TRANSFER_FEE, 0, 0);
    assert_eq!(submit(&mut bc, two.as_bytes()), O::Deferred);
    assert!(
        !is_verified(&bc, two.as_bytes()),
        "no key to verify against"
    );

    let reg = registration_tx(4, 0, 2, 0x32);
    let b5 = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_registration(&reg).ok().expect("registration");
        }),
    );
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert!(accepted(&receive(&mut bc, &b5)));
    assert_eq!(
        counted(&TX_SIGNATURE_VERIFICATIONS) - before,
        2,
        "the registration and FR15"
    );
    assert!(is_deferred(&bc, two.as_bytes()) && is_verified(&bc, two.as_bytes()));

    let credit = transfer_by(0, 1, 2, 1_000, 5, TEST_TRANSFER_FEE, 1, 0);
    let b6 = transfers_block(&bc, 6, &b5, &[&credit]);
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert!(accepted(&receive(&mut bc, &b6)));
    assert_eq!(
        counted(&TX_SIGNATURE_VERIFICATIONS) - before,
        1,
        "the credit's own"
    );
    assert!(!is_deferred(&bc, two.as_bytes()), "promoted");
}

/// FR15 — an entry referencing a later block waits, verified, and is
/// promoted once the next block may include it.
#[test]
fn a_future_anchor_is_promoted_when_the_chain_reaches_it() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let later = one_transfer(10, 6, TEST_TRANSFER_FEE, 0, 1);
    assert_eq!(submit(&mut bc, later.as_bytes()), O::Deferred);
    assert!(is_verified(&bc, later.as_bytes()));
    let b5 = transfers_block(&bc, 5, &mint, &[&zero_transfer(4, TEST_TRANSFER_FEE)]);
    assert!(accepted(&receive(&mut bc, &b5)));
    assert!(
        is_deferred(&bc, later.as_bytes()),
        "block 6 cannot include it"
    );
    let b6 = transfers_block(
        &bc,
        6,
        &b5,
        &[&transfer_by(0, 1, 1, 7, 5, TEST_TRANSFER_FEE, 1, 0)],
    );
    assert!(accepted(&receive(&mut bc, &b6)));
    assert!(!is_deferred(&bc, later.as_bytes()), "block 7 can");
}

/// DEC-366 → FR15 (7.4 code-review deferral) — a competing UTXO variant
/// marked Deferred when its input was spent is promoted, with the re-added
/// spend itself, when a switch undoes the spending block.
#[test]
fn a_switch_promotes_the_variants_its_undo_revives() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let variant = spend_of_mint(&[Ok(59)]);
    assert_eq!(submit(&mut bc, variant.as_bytes()), O::AcceptedToMempool);
    let o5 = o5_of(&bc, &mint);
    assert!(accepted(&receive(&mut bc, &o5)));
    assert!(is_deferred(&bc, variant.as_bytes()), "its input is spent");

    // Node #1's heavier block at 5 spends nothing: the switch revives (4, 0).
    let n5 = resign(
        &transfers_block(
            &bc,
            5,
            &mint,
            &[&one_transfer(10, 4, TEST_TRANSFER_FEE, 0, 9)],
        ),
        1,
        vote_snapshot(1000),
        NODE_ONE_KEY,
    );
    assert!(accepted(&receive(&mut bc, &n5)));
    assert_eq!(head_of(&bc), (5, n5.view().hash()), "switched");
    let o5_tx = spend_of_mint(&[Ok(60)]);
    for bytes in [variant.as_bytes(), o5_tx.as_bytes()] {
        assert!(in_pool(&bc, bytes) && !is_deferred(&bc, bytes), "promoted");
    }
}

/// DEC-371 — one FR15 pass per call, however many blocks Trigger A
/// promotes; none outside Ready, and a re-entry clears a due pass.
#[test]
fn one_pass_per_call() {
    use crate::approval::test_seams::{FR15_PASSES, counted};
    let (mut bc, mint) = faulty_utxo_genesis();
    // Built on a node that follows the chain, so each is by the top of its
    // parent (I-10).
    let (mut follower, _) = faulty_utxo_genesis();
    let b5 = transfers_block(&follower, 5, &mint, &[&zero_transfer(4, TEST_TRANSFER_FEE)]);
    assert!(accepted(&receive(&mut follower, &b5)));
    let b6 = transfers_block(
        &follower,
        6,
        &b5,
        &[&transfer_by(0, 1, 1, 7, 5, TEST_TRANSFER_FEE, 1, 0)],
    );
    assert!(accepted(&receive(&mut follower, &b6)));
    let b7 = transfers_block(
        &follower,
        7,
        &b6,
        &[&transfer_by(0, 1, 1, 8, 6, TEST_TRANSFER_FEE, 1, 0)],
    );
    let before = counted(&FR15_PASSES);
    for orphan in [&b7, &b6] {
        assert!(accepted(&receive(&mut bc, orphan)));
    }
    assert_eq!(counted(&FR15_PASSES), before, "orphans change no chain");
    assert!(accepted(&receive(&mut bc, &b5)));
    // Code review RD1: b6 has a stored child, so the continuation promotes
    // it with b5 in this one root; only the last, b7, waits for the FR9
    // release.
    assert_eq!(head_of(&bc).0, 6, "two blocks promoted");
    assert_eq!(counted(&FR15_PASSES) - before, 1, "one pass");
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::DuplicateKnown);
    assert_eq!(counted(&FR15_PASSES) - before, 1, "the flag was consumed");
    // The release tick is a root of its own: one pass.
    assert_eq!(release_held(&mut bc), 1);
    assert_eq!(head_of(&bc).0, 7, "released");
    assert_eq!(counted(&FR15_PASSES) - before, 2, "one pass per root");

    bc.reevaluation_due = true;
    let _ = bc.reenter_collecting();
    assert!(!bc.reevaluation_due, "a re-entry has nothing to re-judge");
}

/// DEC-373 — a transaction admitted through a scan read fault is rescanned
/// by the next pass: removed if it is on the chain, judged if it is not, and
/// left pending (and Deferred) when the read fails again.
#[test]
fn a_scan_fault_admission_is_rescanned() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let included = one_transfer(10, 4, TEST_TRANSFER_FEE, 0, 1);
    let b5 = transfers_block(&bc, 5, &mint, &[&included]);
    assert!(accepted(&receive(&mut bc, &b5)));
    let b5_slot = bc.blocks.find(5, &b5.view().hash()).expect("b5");

    // The scan of either reads #5, which fails.
    let fresh = one_transfer(11, 4, TEST_TRANSFER_FEE, 0, 2);
    bc.storage.failing_read_slot = b5_slot;
    for bytes in [included.as_bytes(), fresh.as_bytes()] {
        assert_eq!(submit(&mut bc, bytes), O::Deferred);
        assert!(scan_pending(&bc, bytes));
    }
    // A pass that cannot read again leaves both as they are. Block #6's own
    // references lie above #5, so its admission reads nothing below.
    let b6 = transfers_block(
        &bc,
        6,
        &b5,
        &[&transfer_by(0, 1, 1, 7, 5, TEST_TRANSFER_FEE, 1, 0)],
    );
    let reads =
        crate::approval::test_seams::counted(&crate::approval::test_seams::DUPLICATE_SCAN_READS);
    assert!(accepted(&receive(&mut bc, &b6)));
    assert_eq!(head_of(&bc).0, 6);
    assert_eq!(
        crate::approval::test_seams::counted(&crate::approval::test_seams::DUPLICATE_SCAN_READS)
            - reads,
        4,
        "each rescan reads #6, then fails at #5: never deeper"
    );
    for bytes in [included.as_bytes(), fresh.as_bytes()] {
        assert!(
            scan_pending(&bc, bytes) && is_deferred(&bc, bytes),
            "untouched"
        );
    }

    bc.storage.failing_read_slot = NONE_REF;
    let b7 = transfers_block(
        &bc,
        7,
        &b6,
        &[&transfer_by(0, 1, 1, 8, 6, TEST_TRANSFER_FEE, 1, 0)],
    );
    assert!(accepted(&receive(&mut bc, &b7)));
    assert!(!in_pool(&bc, included.as_bytes()), "on the chain: removed");
    assert!(
        in_pool(&bc, fresh.as_bytes())
            && !is_deferred(&bc, fresh.as_bytes())
            && !scan_pending(&bc, fresh.as_bytes()),
        "not on the chain: judged and promoted"
    );
}

/// DEC-609 — the FR15 rescan finds its transaction below a block it cannot
/// read, and removes the entry; one it does not find stays pending.
#[test]
fn a_rescan_past_an_unreadable_block_removes_a_confirmed_entry() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let included = one_transfer(10, 4, TEST_TRANSFER_FEE, 0, 1);
    let b5 = transfers_block(&bc, 5, &mint, &[&included]);
    assert!(accepted(&receive(&mut bc, &b5)));
    let fresh = one_transfer(11, 4, TEST_TRANSFER_FEE, 0, 2);
    bc.storage.failing_read_slot = slot(&bc, &b5);
    for bytes in [included.as_bytes(), fresh.as_bytes()] {
        assert_eq!(submit(&mut bc, bytes), O::Deferred);
    }
    let carrier = |seq: u32| transfer_by(0, 1, 1, u64::from(seq), seq - 1, TEST_TRANSFER_FEE, 1, 0);
    let b6 = transfers_block(&bc, 6, &b5, &[&carrier(6)]);
    assert!(accepted(&receive(&mut bc, &b6)));
    assert!(scan_pending(&bc, included.as_bytes()));
    bc.storage.failing_read_slot = slot(&bc, &b6);
    let b7 = transfers_block(&bc, 7, &b6, &[&carrier(7)]);
    super::logging::listen();
    assert!(accepted(&receive(&mut bc, &b7)));
    assert!(super::logging::heard_of(
        " change=in-block cause=on-chain block=none"
    ));
    assert!(!in_pool(&bc, included.as_bytes()), "found in #5");
    assert!(scan_pending(&bc, fresh.as_bytes()) && is_deferred(&bc, fresh.as_bytes()));
}

/// DEC-374 — complex Deferred entries whose keys are known (a balance input;
/// a UTXO input beside one — the vote target is checked under a balance
/// input) are verified once, at intake; FR15 promotes them, when their vote
/// target registers, without verifying them again.
#[test]
fn complex_deferred_entries_are_rejudged_without_verifying() {
    use crate::approval::test_seams::counted;
    let (mut bc, mint) = faulty_utxo_genesis();
    let balance = utxo_tx_vote(2, 5, &[], Some((0, 5 + CX_FEE)), &[Err((1, 5))]);
    let spend = utxo_tx_vote(
        2,
        5,
        &[(4, 1, 40 + CX_FEE)],
        Some((0, 5 + CX_FEE)),
        &[Ok(40), Err((1, 5))],
    );
    for (bytes, inputs) in [(balance.as_bytes(), 1), (spend.as_bytes(), 2)] {
        let before = counted(&TX_SIGNATURE_VERIFICATIONS);
        assert_eq!(submit(&mut bc, bytes), O::Deferred, "node 2 is unknown");
        assert_eq!(
            counted(&TX_SIGNATURE_VERIFICATIONS) - before,
            inputs,
            "intake still verifies a new transaction"
        );
        assert!(is_verified(&bc, bytes));
    }
    let reg = registration_tx(4, 0, 2, 0x32);
    let b5 = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_registration(&reg).ok().expect("registration");
        }),
    );
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert!(accepted(&receive(&mut bc, &b5)));
    assert_eq!(
        counted(&TX_SIGNATURE_VERIFICATIONS) - before,
        1,
        "the registration's own; FR15 verifies neither complex entry"
    );
    for bytes in [balance.as_bytes(), spend.as_bytes()] {
        assert!(in_pool(&bc, bytes) && !is_deferred(&bc, bytes), "promoted");
    }
}

/// DEC-374 — an entry spending an output that does not exist yet has no key
/// to verify against: unverified at intake, verified once by FR15 when the
/// block holding the output arrives, and skipped by the block including it.
#[test]
fn an_unresolved_utxo_is_verified_once_its_output_exists() {
    use crate::approval::test_seams::counted;
    let (mut bc, mint) = faulty_utxo_genesis();
    let maker = utxo_tx_vote(
        1,
        5,
        &[],
        Some((0, 2_000 + 2 * CX_FEE)),
        &[Ok(2_000 + CX_FEE)],
    );
    let waiting = utxo_tx(6, &[(5, 0, 2_000 + CX_FEE)], None, &[Ok(2_000)]);
    assert_eq!(submit(&mut bc, waiting.as_bytes()), O::Deferred);
    assert!(
        !is_verified(&bc, waiting.as_bytes()),
        "no output, no address"
    );

    let b5 = by_top(
        &bc,
        &complex_tx_block(5, mint.view().hash(), 0, 0, &[&maker]),
    );
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert!(accepted(&receive(&mut bc, &b5)));
    assert_eq!(
        counted(&TX_SIGNATURE_VERIFICATIONS) - before,
        2,
        "the maker's own input, and FR15's one verification"
    );
    assert!(!is_deferred(&bc, waiting.as_bytes()) && is_verified(&bc, waiting.as_bytes()));

    let b6 = by_top(
        &bc,
        &complex_tx_block(6, b5.view().hash(), 0, 0, &[&waiting]),
    );
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert!(accepted(&receive(&mut bc, &b6)));
    assert_eq!(counted(&TX_SIGNATURE_VERIFICATIONS) - before, 0, "skipped");
}

/// AC6 (FR63) — a pool of Deferred, verified-Deferred and scan-pending
/// entries changes no derivation: two nodes, one with the pool, derive the
/// same state from the same blocks, FR15 passes included.
#[test]
fn a_deferred_pool_changes_no_derivation() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let (mut replica, _) = faulty_utxo_genesis();
    let waiting = one_transfer(10, 4, TEST_TRANSFER_FEE, 2, 1);
    let unseeded = transfer_by(2, 0x32, 0, 10, 4, TEST_TRANSFER_FEE, 0, 0);
    assert_eq!(submit(&mut bc, waiting.as_bytes()), O::Deferred);
    assert_eq!(submit(&mut bc, unseeded.as_bytes()), O::Deferred);
    let pending = one_transfer(11, 4, TEST_TRANSFER_FEE, 0, 2);
    let view = TransactionView::from_bytes(pending.as_bytes()).expect("a transaction");
    assert!(matches!(
        bc.mempool.try_add(view, 1, true, true, true),
        AddResult::Admitted
    ));
    assert!(is_verified(&bc, waiting.as_bytes()) && scan_pending(&bc, pending.as_bytes()));

    let reg = registration_tx(4, 0, 2, 0x32);
    let b5 = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_registration(&reg).ok().expect("registration");
        }),
    );
    for chain in [&mut bc, &mut replica] {
        assert!(accepted(&receive(chain, &b5)));
    }
    let b6 = transfers_block(
        &bc,
        6,
        &b5,
        &[&transfer_by(0, 1, 2, 1_000, 5, TEST_TRANSFER_FEE, 1, 0)],
    );
    for chain in [&mut bc, &mut replica] {
        assert!(accepted(&receive(chain, &b6)));
    }
    assert!(
        bc.node_info == replica.node_info
            && bc.vote_engine == replica.vote_engine
            && bc.blocks == replica.blocks,
        "the same derived state (FR63)"
    );
}

/// FR37 — a complex transaction spending UTXO inputs only must name an
/// existing vote target too: at intake it waits as Deferred (its signature
/// verified first, DEC-350 / DEC-374) and FR15 promotes it once the target
/// registers; in a block it is invalid while the target is missing, and a
/// known target (node #1) is valid.
#[test]
fn a_utxo_only_transaction_needs_an_existing_vote_target() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let unknown = utxo_tx_vote(2, 5, &[(4, 1, 40 + CX_FEE)], None, &[Ok(40)]);
    assert_eq!(
        submit(&mut bc, unknown.as_bytes()),
        O::Deferred,
        "node 2 is unknown"
    );
    assert!(is_verified(&bc, unknown.as_bytes()));

    let in_block = by_top(
        &bc,
        &complex_tx_block(5, mint.view().hash(), 0, 0, &[&unknown]),
    );
    let _ = receive(&mut bc, &in_block);
    assert_eq!(head_of(&bc).0, 4, "refused: the vote target does not exist");

    let reg = registration_tx(4, 0, 2, 0x32);
    let b5 = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_registration(&reg).ok().expect("registration");
        }),
    );
    assert!(accepted(&receive(&mut bc, &b5)));
    assert!(
        in_pool(&bc, unknown.as_bytes()) && !is_deferred(&bc, unknown.as_bytes()),
        "node 2 registered: promoted"
    );

    let (mut bc, mint) = faulty_utxo_genesis();
    let known = utxo_tx_vote(1, 5, &[(4, 1, 40 + CX_FEE)], None, &[Ok(40)]);
    assert_eq!(submit(&mut bc, known.as_bytes()), O::AcceptedToMempool);
    let b5 = by_top(
        &bc,
        &complex_tx_block(5, mint.view().hash(), 0, 0, &[&known]),
    );
    assert!(accepted(&receive(&mut bc, &b5)));
    assert_eq!(head_of(&bc).0, 5, "a known target is valid");
}

/// FR37 — the UTXO-only vote check reads the watermark only where it is
/// authoritative: a window-anchored projection with no balance block
/// (`roster_bounded` false) trusts the target; one with a floor judges it,
/// before its first balance block too, since the floor seeded the full count
/// before the walk (D5, DEC-441; it was `saw_balance_block` before).
#[test]
fn the_utxo_only_vote_check_waits_for_an_authoritative_watermark() {
    let (mut bc, _) = faulty_utxo_genesis();
    let tx_bytes = utxo_tx_vote(2, 5, &[(4, 1, 40 + CX_FEE)], None, &[Ok(40)]);
    let tx = TransactionView::from_bytes(tx_bytes.as_bytes()).expect("a transaction");
    let head = bc.active_chain_head_idx;
    let mut derivation = BlockDerivation {
        chain_info: bc.chain_info_snapshot(true),
        currency_drop: None,
        total_fees: 0,
        replay_reward: 0,
        utxo_outputs: 0,
        liveness: None,
        hold_exit: None,
        failed_utxo_ref: 0,
        signatures_verified: false,
    };
    let early = Projection {
        complete: false,
        roster_bounded: false,
        saw_balance_block: false,
        ..Projection::COMPLETE
    };
    assert!(
        bc.apply_transaction(&tx, NONE_REF, head, 5, &early, &mut derivation)
            .is_ok(),
        "not yet authoritative: trusted"
    );
    bc.invert_transaction(&tx, head, false);
    let later = Projection {
        complete: false,
        saw_balance_block: false,
        ..Projection::COMPLETE
    };
    assert!(matches!(
        bc.apply_transaction(&tx, NONE_REF, head, 5, &later, &mut derivation),
        Err(ProcessingError::Invalid {
            reason: ValidationReason::VoteTargetUnknown,
            ..
        })
    ));
}
