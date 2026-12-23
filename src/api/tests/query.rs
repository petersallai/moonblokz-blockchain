//! Tests of `api/query.rs` (Story 10.1, FR40), of the twin check intake makes
//! for its disputed flag (DEC-598) and of the shared chain walk (DEC-606).
//!
//! Most run on [`long_chain`]: `W = 16`, `H = 8`, node #0 makes the even
//! blocks and node #1 the odd ones, and the first transaction of block `s` is
//! anchored at `s − 1`, so only the blocks from the head down to `s` are read.

use super::fact::*;
use super::intake::transfer_by;
use super::switch::{seeding_balance_block, w6_node_one_prefix};
use super::*;
use crate::approval::test_seams::{DUPLICATE_SCAN_READS, counted};
use TransactionState::{InMempool, Unknown};
use TxStateQueryError::{NotReady, Unreadable};
use std::vec::Vec;

type Answer = Result<TransactionState, TxStateQueryError>;

fn view_of(bytes: &[u8]) -> TransactionView<'_> {
    TransactionView::from_bytes(bytes).expect("a transaction")
}

fn ask<S: StorageTrait>(bc: &Chain16<S>, bytes: &[u8]) -> Answer {
    bc.query_transaction_state(&view_of(bytes))
}

/// [`ask`] with the number of blocks the chain walk read.
fn ask_counted<S: StorageTrait>(bc: &Chain16<S>, bytes: &[u8]) -> (Answer, u32) {
    let before = counted(&DUPLICATE_SCAN_READS);
    let answer = ask(bc, bytes);
    (answer, counted(&DUPLICATE_SCAN_READS) - before)
}

fn confirmed(depth: u32, is_disputed: bool, is_final: bool) -> Answer {
    Ok(TransactionState::Confirmed {
        depth,
        is_disputed,
        is_final,
    })
}

fn first_tx(block: &Block) -> Vec<u8> {
    let view = block.view();
    let txs = view.transactions().expect("a transaction block");
    txs.iter().next().expect("one").as_bytes().to_vec()
}

fn active_at<S: StorageTrait>(bc: &Chain16<S>, seq: u32) -> u32 {
    bc.ancestor_at(bc.active_chain_head_idx, seq)
        .ok()
        .flatten()
        .expect("an active block")
}

fn active_block<S: StorageTrait>(bc: &Chain16<S>, seq: u32) -> Block {
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = bc.view_retained(active_at(bc, seq), &mut buf);
    let view = view.expect("readable");
    Block::from_bytes(view.serialized_bytes())
        .ok()
        .expect("a block")
}

/// The first transaction of the active block at `seq`.
fn tx_at<S: StorageTrait>(bc: &Chain16<S>, seq: u32) -> Vec<u8> {
    first_tx(&active_block(bc, seq))
}

/// A transfer of node #0 that is on no chain, anchored at `anchor`.
fn absent(anchor: u32) -> NodeTransfer {
    transfer_tx(anchor + 1, 1, 987)
}

/// A sibling of the active block at `seq` by `creator`, planted beside it.
fn plant_sibling<S: StorageTrait>(
    bc: &mut Chain16<S>,
    seq: u32,
    creator: u32,
    verified: bool,
) -> Block {
    let parent = active_at(bc, seq - 1);
    let prev = *bc.blocks.get(parent).expect("held").hash();
    let sibling = valued_by(seq, prev, 0, 900 + u64::from(seq), creator, key_of(creator));
    plant_child(bc, &sibling, parent, verified, true);
    sibling
}

fn creator_at(seq: u32) -> u32 {
    seq % 2
}

fn failing_chain(last: u32) -> Chain16<FailingLongStorage> {
    long_chain_on(failing_long_storage(0), last).0
}

fn put<S: StorageTrait>(bc: &mut Chain16<S>, bytes: &[u8], deferred: bool, scan_pending: bool) {
    let tx = view_of(bytes);
    let _ = bc.mempool.try_add(tx, 1, deferred, true, scan_pending);
    assert!(
        bc.mempool
            .entries_iter()
            .any(|entry| entry.as_bytes() == bytes)
    );
}

// --- AC1: the contract ------------------------------------------------------------------

/// AC1.2 — no state outside Ready, whatever the chain or the pool holds.
#[test]
fn the_query_answers_only_in_ready() {
    let (mut bc, _, _) = long_chain(5);
    let (on_chain, waiting) = (tx_at(&bc, 5), absent(4));
    put(&mut bc, waiting.as_bytes(), false, false);
    assert_eq!(ask(&bc, &on_chain), confirmed(0, false, false));
    for phase in [LifecyclePhase::Collecting, LifecyclePhase::Processing] {
        bc.lifecycle_phase = phase;
        assert_eq!(ask(&bc, &on_chain), Err(NotReady));
        assert_eq!(ask(&bc, waiting.as_bytes()), Err(NotReady));
    }
}

// --- AC2: which state -------------------------------------------------------------------

/// AC2.6, AC3.1 — the depth of every block, and `final` from depth `H` on a
/// chain `W` long; one block short of `W` nothing is final.
#[test]
fn depth_and_finality_follow_the_head() {
    for (last, long_enough) in [(TEST_W - 1, true), (TEST_W - 2, false)] {
        let (bc, _, _) = long_chain(last);
        for seq in (0..=last).filter(|seq| *seq != 1) {
            let depth = last - seq;
            assert_eq!(
                ask(&bc, &tx_at(&bc, seq)),
                confirmed(depth, false, long_enough && depth >= TEST_H),
                "#{seq} below #{last}"
            );
        }
    }
}

/// AC2.2, AC2.3 — the walk ends at the transaction's own floor, stops at the
/// match, and reads nothing for a reference above the head. The bytes decide:
/// the same payment at another fee is not on the chain.
#[test]
fn the_walk_reads_down_to_the_floor() {
    let (bc, _, _) = long_chain(11);
    for (anchor, reads) in [(12, 0), (11, 0), (10, 1), (7, 4)] {
        assert_eq!(
            ask_counted(&bc, absent(anchor).as_bytes()),
            (Ok(Unknown), reads),
            "anchor {anchor}"
        );
    }
    // Anchored at 0: every block but the configuration, #0 included.
    assert_eq!(ask_counted(&bc, absent(0).as_bytes()), (Ok(Unknown), 11));
    assert_eq!(
        ask_counted(&bc, &tx_at(&bc, 9)),
        (confirmed(2, false, false), 3)
    );
}

/// AC2.3 — the walk goes down from the head and ends at the match, though the
/// transaction's reference lies far below; its re-signing at another fee has
/// the same key and is not on the chain.
#[test]
fn an_old_reference_is_found_near_the_head() {
    let (mut bc, _, b1) = ready_genesis(16);
    let old = |fee| transfer_by(0, 1, 0, 5, 0, fee, 0, 0);
    let (paid, bumped) = (old(TEST_TRANSFER_FEE), old(TEST_TRANSFER_FEE + 1));
    let b2 = transfer(2, b1.view().hash(), 0, 7);
    let b3 = tx_block(3, b2.view().hash(), 0, |b| {
        b.add_node_transfer(&paid).ok().expect("transfer");
    });
    for block in [&b2, &b3] {
        assert_eq!(
            receive(&mut bc, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(
        ask_counted(&bc, paid.as_bytes()),
        (confirmed(0, false, false), 1)
    );
    assert_eq!(ask_counted(&bc, bumped.as_bytes()), (Ok(Unknown), 3));
}

/// AC2.1, AC2.4 — a mempool entry answers from RAM, a Deferred one too; one
/// whose duplicate scan is pending is looked up on the chain first.
#[test]
fn a_mempool_entry_answers_unless_its_scan_is_pending() {
    let mut bc = failing_chain(9);
    let on_chain = tx_at(&bc, 7);
    for (salt, deferred) in [(3, false), (4, true)] {
        let waiting = transfer_tx(salt, 1, 987);
        put(&mut bc, waiting.as_bytes(), deferred, false);
        assert_eq!(ask_counted(&bc, waiting.as_bytes()), (Ok(InMempool), 0));
    }
    let pending = transfer_tx(5, 1, 987);
    put(&mut bc, pending.as_bytes(), true, true);
    put(&mut bc, &on_chain, true, true);
    assert_eq!(ask_counted(&bc, pending.as_bytes()), (Ok(InMempool), 5));
    assert_eq!(ask(&bc, &on_chain), confirmed(2, false, false));
    bc.storage.failing_slot = active_at(&bc, 8);
    assert_eq!(ask(&bc, pending.as_bytes()), Err(Unreadable));
    assert_eq!(ask(&bc, &on_chain), confirmed(2, false, false));
}

/// AC2.4 — a block that cannot be read hides nothing below it; only without a
/// match it leaves the answer open, and a block outside the walk never does.
#[test]
fn an_unreadable_block_matters_only_without_a_match() {
    let mut bc = failing_chain(9);
    let below = tx_at(&bc, 6);
    bc.storage.failing_slot = active_at(&bc, 7);
    assert_eq!(ask(&bc, &below), confirmed(3, false, false));
    assert_eq!(ask(&bc, absent(5).as_bytes()), Err(Unreadable));
    assert_eq!(ask(&bc, absent(7).as_bytes()), Ok(Unknown));
}

/// AC2.5 — the active chain is the window: a transaction in `S_tail` is
/// confirmed, one in a block of the horizon below it is not, though the node
/// holds that block with its active flag.
#[test]
fn a_transaction_below_the_tail_is_unknown() {
    let (mut bc, _, b1) = ready_genesis_w6();
    let mut blocks = Vec::new();
    let mut prev = b1.view().hash();
    for seq in 2..=8 {
        let block = match seq {
            6 => balance_snapshot(&bc, seq, prev),
            7 => w6_config_anchor_block(seq, prev),
            _ => w6_clean_block(seq, prev, 0),
        };
        assert_eq!(
            receive(&mut bc, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        prev = block.view().hash();
        blocks.push(block);
    }
    assert_eq!(bc.active_snake_chain_window(), Ok((3, 8)));
    let (two, three) = (&blocks[0], &blocks[1]);
    let entry = bc.blocks.get(slot(&bc, two)).expect("in the horizon");
    assert!(entry.is_on_active_chain());
    assert_eq!(ask(&bc, &first_tx(two)), Ok(Unknown));
    assert_eq!(ask(&bc, &first_tx(three)), confirmed(5, false, true));
}

/// AC2.5 — a transaction only on a side branch is unknown.
#[test]
fn a_side_branch_confirms_nothing() {
    let (mut bc, _, _) = long_chain(9);
    let side = plant_sibling(&mut bc, 8, creator_at(8), true);
    assert_eq!(ask(&bc, &first_tx(&side)), Ok(Unknown));
}

// --- AC3: the disputed flag -------------------------------------------------------------

/// AC3.2, AC3.4 — a twin disputes its sibling's block and every block above
/// it, not the ones below; the flag goes when the twin is `H` deep or leaves.
#[test]
fn a_twin_disputes_the_blocks_from_its_own_up() {
    let (mut bc, _, _) = long_chain(11);
    // `S_head − H + 1 = 4`: the lowest position that still counts.
    let y4 = plant_sibling(&mut bc, 4, creator_at(4), true);
    for seq in 2..=11 {
        assert_eq!(
            ask(&bc, &tx_at(&bc, seq)),
            confirmed(11 - seq, seq >= 4, false),
            "#{seq}"
        );
    }
    let y9 = plant_sibling(&mut bc, 9, creator_at(9), true);
    grow_long_chain(&mut bc, 12);
    // FR58's reclamation took `y4` with the extension; held again, it lies one
    // below the lowest position that counts.
    assert!(bc.blocks.find(4, &y4.view().hash()).is_none());
    plant_sibling(&mut bc, 4, creator_at(4), true);
    for seq in 2..=12 {
        assert_eq!(
            ask(&bc, &tx_at(&bc, seq)),
            confirmed(12 - seq, seq >= 9, false),
            "#{seq}: y4 is H deep"
        );
    }
    let gone = slot(&bc, &y9);
    bc.delete_offender(gone, None);
    assert_eq!(ask(&bc, &tx_at(&bc, 10)), confirmed(2, false, false));
}

/// AC3.5 — an honest fork and an unverified sibling do not dispute a block.
#[test]
fn only_a_verified_twin_disputes() {
    let (mut bc, _, _) = long_chain(9);
    plant_sibling(&mut bc, 7, 1 - creator_at(7), true);
    let y8 = plant_sibling(&mut bc, 8, creator_at(8), false);
    let tx = tx_at(&bc, 9);
    assert_eq!(ask(&bc, &tx), confirmed(0, false, false));
    let y8 = slot(&bc, &y8);
    bc.blocks.mark_signature_verified(y8);
    assert_eq!(ask(&bc, &tx), confirmed(0, true, false));
}

/// AC3.2 — two blocks of one creator at one sequence are twins only on one
/// parent: the second block of an honest side branch disputes nothing.
#[test]
fn a_block_on_another_parent_is_no_twin() {
    let (mut bc, _, _) = long_chain(9);
    let fork = plant_sibling(&mut bc, 7, 1 - creator_at(7), true);
    let child = valued_by(
        8,
        fork.view().hash(),
        0,
        908,
        creator_at(8),
        key_of(creator_at(8)),
    );
    let parent = slot(&bc, &fork);
    plant_child(&mut bc, &child, parent, true, true);
    assert_eq!(ask(&bc, &tx_at(&bc, 9)), confirmed(0, false, false));
}

/// AC3.3, AC3.6 (DEC-607) — with no twin found, a candidate or its active
/// sibling that cannot be read leaves the answer open; a twin found decides;
/// what is not a candidate, or lies `H` deep, does not matter.
#[test]
fn an_unreadable_twin_leaves_the_answer_open() {
    let mut bc = failing_chain(11);
    let honest = plant_sibling(&mut bc, 5, 1 - creator_at(5), true);
    let tx = tx_at(&bc, 7);
    let deep = tx_at(&bc, 3);
    let faults = [slot(&bc, &honest), active_at(&bc, 5)];
    for failing in faults {
        bc.storage.failing_slot = failing;
        assert_eq!(ask(&bc, &tx), Err(Unreadable));
        assert_eq!(ask(&bc, &deep), confirmed(8, false, false));
    }
    let unverified = plant_sibling(&mut bc, 6, creator_at(6), false);
    bc.storage.failing_slot = slot(&bc, &unverified);
    assert_eq!(ask(&bc, &tx), confirmed(4, false, false));
    plant_sibling(&mut bc, 7, creator_at(7), true);
    for failing in faults {
        bc.storage.failing_slot = failing;
        assert_eq!(ask(&bc, &tx), confirmed(4, true, false));
    }
}

// --- DEC-606: the walk's other two callers ----------------------------------------------

/// FR14 and the FR6 duplicate check find a duplicate below a block that cannot
/// be read; without one the fault stays a fault, never evidence.
#[test]
fn a_duplicate_below_an_unreadable_block_is_found() {
    let mut bc = failing_chain(9);
    let (included, head) = (tx_at(&bc, 6), bc.active_chain_head_idx);
    let carries = |bc: &Chain16<FailingLongStorage>, bytes: &[u8]| {
        let block = tx_block(10, [0; 32], 0, |b| {
            b.add_transaction_bytes(bytes).ok().expect("transaction");
        });
        bc.block_carries_duplicate(&block.view(), head, 0)
    };
    let fresh = absent(5);
    for (failing, without) in [(NONE_REF, Ok(false)), (active_at(&bc, 8), Err(()))] {
        bc.storage.failing_slot = failing;
        assert_eq!(
            bc.already_confirmed(&view_of(&included), head, 10),
            Ok(true)
        );
        assert_eq!(carries(&bc, &included), Ok(true));
        assert_eq!(
            bc.already_confirmed(&view_of(fresh.as_bytes()), head, 10),
            without
        );
        assert_eq!(carries(&bc, fresh.as_bytes()), without);
    }
}

// --- AC4: intake verifies the twin of an active block -----------------------------------

type Faulty = FailingReadStorage<{ 14 * MAX_BLOCK_SIZE + 8000 }>;

/// `W = 6`, `H = 3`: node #1 registers in #3 and makes #4, the balance block
/// #6 seeds it again, so its key counts as branch-independent only from #6 up.
/// The local node is #5. Returns the active chain #0..=#6 too.
fn reseeded() -> (Chain16<Faulty>, Vec<Block>) {
    let (mut g, _, b3) = w6_node_one_prefix();
    let tx =
        |seq, prev, creator, voter| tx_block(seq, prev, 0, votes_by(seq, voter, 0, 1, creator));
    let b4 = real_on(&g, &tx(4, b3.view().hash(), 54, 1), 1, NODE_ONE_KEY);
    assert_eq!(receive(&mut g, &b4), ReceiveBlockOutcome::AcceptedSilently);
    let b5 = real_on(&g, &tx(5, b4.view().hash(), 55, 1), 0, 1);
    assert_eq!(receive(&mut g, &b5), ReceiveBlockOutcome::AcceptedSilently);
    let b6 = seeding_balance_block(&g, 6, b5.view().hash());
    assert_eq!(receive(&mut g, &b6), ReceiveBlockOutcome::AcceptedSilently);
    let blocks: Vec<Block> = (0..=6).map(|seq| active_block(&g, seq)).collect();
    let mut bc = local_node(
        5,
        FailingReadStorage {
            inner: w6_storage(),
            failing_slot: NONE_REF,
            reads_left: core::cell::Cell::new(0),
            failures_left: core::cell::Cell::new(u32::MAX),
            attempts: core::cell::Cell::new(0),
            reads: core::cell::Cell::new(0),
        },
    );
    for block in &blocks {
        assert_eq!(
            receive(&mut bc, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert!(bc.is_ready());
    let source = bc.node_info.seed_source_of(1).expect("seeded");
    assert_eq!(bc.blocks.get(source).expect("held").sequence(), 6);
    (bc, blocks)
}

/// A block by node #1 beside the active `blocks[seq]`, signed with `key`.
fn beside(blocks: &[Block], seq: u32, key: u8) -> Block {
    let prev = blocks[seq as usize - 1].view().hash();
    valued_by(seq, prev, 0, 70, 1, key)
}

fn is_verified<S: StorageTrait>(bc: &Chain16<S>, block: &Block) -> bool {
    let entry = bc.blocks.get(slot(bc, block)).expect("held");
    entry.is_signature_verified()
}

/// AC4.1, AC4.5 — a twin that arrives after its creator was seeded again is
/// verified at intake: a genuine one is marked and disputes the block, a
/// forged one is refused before anything is written.
#[test]
fn a_late_twin_is_verified_at_intake() {
    let (mut bc, blocks) = reseeded();
    let free = bc.blocks.next_free_index();
    assert_eq!(
        receive(&mut bc, &beside(&blocks, 4, 0x66)),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(bc.blocks.next_free_index(), free, "nothing stored");
    assert_eq!(ask(&bc, &first_tx(&blocks[5])), confirmed(1, false, false));
    let twin = beside(&blocks, 4, NODE_ONE_KEY);
    receive(&mut bc, &twin);
    assert_eq!(head_of(&bc).0, 6, "a side branch");
    assert!(is_verified(&bc, &twin));
    assert_eq!(ask(&bc, &first_tx(&blocks[5])), confirmed(1, true, false));
}

/// AC4.2 — beside another creator's block the same node is not judged: its key
/// there is not known to be this branch's.
#[test]
fn a_late_fork_by_another_creator_is_not_judged() {
    let (mut bc, blocks) = reseeded();
    let fork = beside(&blocks, 5, 0x66);
    assert_eq!(
        receive(&mut bc, &fork),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert!(!is_verified(&bc, &fork));
}

/// AC4.3 — with the active block unreadable nothing is judged.
#[test]
fn a_late_twin_of_an_unreadable_block_is_not_judged() {
    let (mut bc, blocks) = reseeded();
    bc.storage.failing_slot = slot(&bc, &blocks[4]);
    let twin = beside(&blocks, 4, 0x66);
    assert_eq!(
        receive(&mut bc, &twin),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert!(!is_verified(&bc, &twin));
}

/// AC4.4 — a key DEC-214's bound covers costs no read of the active block.
#[test]
fn a_covered_key_costs_no_read() {
    let (mut bc, blocks) = reseeded();
    bc.storage.failing_slot = slot(&bc, &blocks[5]);
    bc.storage.attempts.set(0);
    let forged = valued_by(5, blocks[4].view().hash(), 0, 70, 0, 0x66);
    assert_eq!(
        receive(&mut bc, &forged),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(bc.storage.attempts.get(), 0);
}
