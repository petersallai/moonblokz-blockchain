//! Tests of `api/query.rs` (Story 10.1, FR40; Story 10.2, FR41; Story 10.3,
//! FR42), of the twin
//! check intake makes for its disputed flag (DEC-598) and of the shared chain
//! walk (DEC-606).
//!
//! Most run on [`long_chain`]: `W = 16`, `H = 8`, node #0 makes the even
//! blocks and node #1 the odd ones, and the first transaction of block `s` is
//! anchored at `s − 1`, so only the blocks from the head down to `s` are read.

use super::carry_forward::{address, carry_tx, world};
use super::fact::*;
use super::intake::transfer_by;
use super::switch::{seeding_balance_block, w6_node_one_deviation, w6_node_one_prefix};
use super::*;
use crate::approval::test_seams::{BLOCK_SIGNATURE_VERIFICATIONS, DUPLICATE_SCAN_READS, counted};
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

/// AC2.6 — the same bytes in two blocks (a carry-forward can repeat them): the
/// higher block counts.
#[test]
fn the_higher_of_two_copies_counts() {
    let (mut bc, _, prev) = long_chain(9);
    let copied = tx_at(&bc, 6);
    let ten = tx_block(10, prev, 0, |b| {
        b.add_transaction_bytes(&copied).ok().expect("transaction");
    });
    assert_eq!(ask(&bc, &copied), confirmed(3, false, false));
    let head = bc.active_chain_head_idx;
    plant_child(&mut bc, &ten, head, true, true);
    let idx = slot(&bc, &ten);
    bc.blocks.set_on_active_chain(idx, true);
    bc.active_chain_head_idx = idx;
    assert_eq!(ask(&bc, &copied), confirmed(0, false, false));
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
    bc.delete_offender(gone, None, crate::logging::cause("forged"));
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
    reseeded_on(FailingReadStorage {
        inner: w6_storage(),
        failing_slot: NONE_REF,
        reads_left: core::cell::Cell::new(0),
        failures_left: core::cell::Cell::new(u32::MAX),
        attempts: core::cell::Cell::new(0),
        reads: core::cell::Cell::new(0),
    })
}

/// [`reseeded`] over `storage`.
fn reseeded_on<S: StorageTrait>(storage: S) -> (Chain16<S>, Vec<Block>) {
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
    let mut bc = local_node(5, storage);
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

/// AC4.1, AC4.5 — a forged twin that arrives after its creator was seeded
/// again is refused at intake, before anything is written.
#[test]
fn a_late_forged_twin_is_refused_before_the_write() {
    let (mut bc, blocks) = reseeded();
    let slots = slots_of(&bc.storage);
    super::logging::listen();
    assert_eq!(
        receive(&mut bc, &beside(&blocks, 4, 0x66)),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert!(slots_of(&bc.storage) == slots, "nothing written");
    super::logging::tells_twin("forged", &beside(&blocks, 4, 0x66), &blocks[4]);
    assert_eq!(ask(&bc, &first_tx(&blocks[5])), confirmed(1, false, false));
}

/// AC4.1 — the genuine one is stored, marked, and disputes the block.
#[test]
fn a_late_twin_is_verified() {
    let (mut bc, blocks) = reseeded();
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

/// AC4.3 — with the active block's slot corrupt nothing is judged either, and
/// the call releases the slot it met (DEC-584): the node acquires again.
#[test]
fn a_late_twin_of_a_corrupt_block_releases_the_slot() {
    let (mut bc, blocks) = reseeded_on(FaultyStorage {
        inner: w6_storage(),
        failing_read_slot: NONE_REF,
        corrupt: true,
        fail_saves: false,
    });
    bc.storage.failing_read_slot = slot(&bc, &blocks[4]);
    receive(&mut bc, &beside(&blocks, 4, NODE_ONE_KEY));
    assert_eq!(verified(&bc, &blocks[4]), None, "released");
    assert!(!bc.is_ready());
    consistent(&bc);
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

// --- DEC-608: the end of a call settles a twin intake could not judge ---------------------

/// The key of the late sibling, and whether it is then held verified (`true`)
/// or gone.
const GENUINE_OR_FORGED: [(u8, Option<bool>); 2] = [(NODE_ONE_KEY, Some(true)), (0x66, None)];

/// Node #1's sibling of `x`, #5 on the head of `at`, ranked below it.
fn lighter_five(at: &Chain16<LongStorage>, x: &Block, key: u8) -> Block {
    let prev = head_of(at).1;
    lighter_twin(x, 500, |salt| {
        real_on(at, &alt(5, prev, 1, 1, 1, salt, false), 1, key)
    })
}

/// Both twins arrive before their parent; the tick that releases one settles
/// the other.
#[test]
fn a_twin_pair_ahead_of_its_parent_is_settled() {
    for (key, settled) in GENUINE_OR_FORGED {
        let (at4, _, _) = long_chain(4);
        let (a4, x) = (active_block(&at4, 4), active_block(&long_chain(5).0, 5));
        let y = lighter_five(&at4, &x, key);
        let (mut bc, _, _) = long_chain(3);
        for block in [&x, &y] {
            receive(&mut bc, block);
            assert_eq!(verified(&bc, block), Some(false), "not judged yet");
        }
        receive(&mut bc, &a4);
        logging::listen();
        assert_eq!(release_held(&mut bc), 1, "the pacing release (FR9)");
        assert_eq!(head_of(&bc), (5, x.view().hash()));
        assert_eq!(verified(&bc, &y), settled);
        if settled.is_none() {
            logging::deletes(&y, "forged");
        }
        assert_eq!(
            ask(&bc, &first_tx(&x)),
            confirmed(0, settled.is_some(), false)
        );
        consistent(&bc);
    }
}

/// Both twins arrive on a side branch, which a later block makes the active
/// one.
#[test]
fn a_twin_pair_on_a_side_branch_is_settled_by_the_switch() {
    for (key, settled) in GENUINE_OR_FORGED {
        let (mut side, _, prev) = long_chain(3);
        let (mut bc, _, _) = long_chain(5);
        let (a4, a5) = (active_block(&bc, 4), active_block(&bc, 5));
        let b4 = lighter_twin(&a4, 600, |salt| {
            real_on(&side, &alt(4, prev, 0, 0, 1, salt, false), 0, 1)
        });
        receive(&mut side, &b4);
        let x = lighter_five(&side, &a5, NODE_ONE_KEY);
        let y = lighter_five(&side, &x, key);
        for block in [&b4, &x, &y] {
            receive(&mut bc, block);
        }
        assert_eq!(head_of(&bc), (5, a5.view().hash()), "still a side branch");
        assert_eq!(verified(&bc, &x), Some(false), "not judged yet");
        assert_eq!(verified(&bc, &y), Some(false), "not judged yet");
        receive(&mut side, &x);
        let six = alt(6, x.view().hash(), 0, 1, 1, 700, false);
        let six = real_on(&side, &six, 0, 1);
        receive(&mut bc, &six);
        assert_eq!(head_of(&bc), (6, six.view().hash()), "switched");
        assert_eq!(verified(&bc, &y), settled);
        consistent(&bc);
    }
}

/// A twin stored in Collecting, and one held across a restart.
#[test]
fn a_twin_from_before_ready_is_settled() {
    for (key, settled) in GENUINE_OR_FORGED {
        let (g, _, a2, a3) = two_creator_chain();
        let y = lighter_twin(&a3, 40, |salt| {
            let twin = alt(3, a2.view().hash(), 1, 1, 1, salt, false);
            resign(&twin, 1, twin.view().consumed_votes(), key)
        });
        let (b0, b1) = (active_block(&g, 0), active_block(&g, 1));
        let mut bc = new_unconfigured_test_chain();
        for block in [&y, &a3, &a2, &b1, &b0] {
            receive(&mut bc, block);
        }
        assert!(bc.is_ready());
        assert_eq!(verified(&bc, &y), settled, "stored in Collecting");

        let (mut bc, _, a2, _) = two_creator_chain();
        let parent = slot(&bc, &a2);
        plant_child(&mut bc, &y, parent, false, true);
        let mut bc = restart(bc);
        assert_eq!(bc.initialize_from_storage(0).0, InitOutcome::ResumedReady);
        assert_eq!(verified(&bc, &y), settled, "held across a restart");
        consistent(&bc);
    }
}

/// Receives the head again, a call that changes nothing by itself: whether it
/// asks for the next one at once, and the block signatures it verified.
fn quiet_call<S: StorageTrait>(bc: &mut Chain16<S>, now: u64) -> (bool, u32) {
    let head = active_block(bc, head_of(bc).0);
    let before = counted(&BLOCK_SIGNATURE_VERIFICATIONS);
    let (outcome, next) = bc.receive_block(head.view(), now);
    assert_eq!(outcome, ReceiveBlockOutcome::DuplicateKnown);
    let at_once = matches!(next, NextCall::At(at) if at <= now);
    (at_once, counted(&BLOCK_SIGNATURE_VERIFICATIONS) - before)
}

/// One signature a call; while another twin waits, the next call is due at
/// once. Node #1 makes #9, so the local node #0 has no fact block due.
#[test]
fn one_twin_is_settled_per_call() {
    let (mut bc, _, _) = long_chain(8);
    let y5 = plant_sibling(&mut bc, 5, 1, false);
    let y7 = plant_sibling(&mut bc, 7, 1, false);
    assert_eq!(quiet_call(&mut bc, 5), (true, 1));
    assert_eq!(verified(&bc, &y5), Some(true));
    assert_eq!(verified(&bc, &y7), Some(false));
    assert_eq!(quiet_call(&mut bc, 5), (false, 1));
    assert_eq!(verified(&bc, &y7), Some(true));
    assert_eq!(quiet_call(&mut bc, 5).1, 0, "nothing is verified again");
}

/// What cannot be judged asks for no call: another creator's block, a twin
/// that cannot be read, one `H` deep; and nothing is judged before a pending
/// re-entry. Behind them a twin is still found.
#[test]
fn an_unjudged_sibling_asks_for_no_call() {
    let mut bc = failing_chain(8);
    let honest = plant_sibling(&mut bc, 5, 0, false);
    let y6 = plant_sibling(&mut bc, 6, 0, false);
    bc.storage.failing_slot = slot(&bc, &y6);
    assert_eq!(quiet_call(&mut bc, 5), (false, 0));
    let y7 = plant_sibling(&mut bc, 7, 1, false);
    assert_eq!(quiet_call(&mut bc, 5), (false, 1));
    assert_eq!(verified(&bc, &y7), Some(true));
    assert_eq!(verified(&bc, &y6), Some(false));
    assert_eq!(verified(&bc, &honest), Some(false));

    bc.storage.failing_slot = NONE_REF;
    bc.reentry_due = true;
    assert!(!bc.settle_twin());
    assert_eq!(verified(&bc, &y6), Some(false));
    bc.reentry_due = false;
    assert!(!bc.settle_twin());
    assert_eq!(verified(&bc, &y6), Some(true));

    let (mut bc, _, _) = long_chain(11);
    let deep = plant_sibling(&mut bc, 3, 1, false);
    let lowest = plant_sibling(&mut bc, 4, 0, false);
    assert!(!bc.settle_twin());
    assert_eq!(verified(&bc, &deep), Some(false));
    assert_eq!(verified(&bc, &lowest), Some(true));
}

/// AC7 — two nodes fed one stream answer alike, and asking changes neither
/// the answers nor what the next block does.
#[test]
fn the_answers_are_deterministic() {
    let (mut asked, _, _) = long_chain(9);
    let (mut silent, _, _) = long_chain(9);
    for bc in [&mut asked, &mut silent] {
        plant_sibling(bc, 7, 1, false);
    }
    let all = |bc: &Chain16<LongStorage>| -> Vec<Answer> {
        let last = head_of(bc).0;
        (2..=last).map(|seq| ask(bc, &tx_at(bc, seq))).collect()
    };
    assert_eq!(all(&asked), all(&asked));
    for bc in [&mut asked, &mut silent] {
        grow_long_chain(bc, 11);
    }
    assert_eq!(head_of(&asked), head_of(&silent));
    let answers = all(&asked);
    assert_eq!(answers, all(&silent));
    assert_eq!(answers[9], confirmed(0, true, false));
    assert_eq!(answers[4], confirmed(5, false, false));
}

// --- Story 10.2 (FR41): value state ---------------------------------------------------

type Entry = (u32, u16, u64);

/// The entries the address query delivers, in order, and how it ends.
fn utxos<
    C: CryptoTrait,
    S: StorageTrait,
    G: ChainConfigTrait,
    const N: usize,
    const L: u32,
    const B: usize,
    const H: usize,
    const U: usize,
    const MB: usize,
    const ME: usize,
>(
    bc: &Blockchain<C, S, G, N, L, B, H, U, MB, ME>,
    address: &[u8; PUBLIC_KEY_SIZE],
) -> (Vec<Entry>, Result<(), UtxoQueryError>) {
    let mut entries = Vec::new();
    let end = bc.query_address_utxos(address, |utxo| {
        entries.push((utxo.block_sequence, utxo.output_index, utxo.amount));
    });
    (entries, end)
}

fn other_address() -> [u8; PUBLIC_KEY_SIZE] {
    *other_key().public_key().serialize()
}

/// Node #0's block at `seq` on the head with the complex transactions `txs`,
/// which must vote for node #1 as the blocks of [`long_chain`] do.
fn extend_with<S: StorageTrait>(bc: &mut Chain16<S>, seq: u32, txs: &[&ComplexTransaction]) {
    let (head, prev) = head_of(bc);
    assert_eq!(head + 1, seq);
    let block = real_on(bc, &complex_tx_block(seq, prev, 0, 0, txs), 0, 1);
    assert_eq!(receive(bc, &block), ReceiveBlockOutcome::AcceptedSilently);
}

/// A transaction of node #0 paying the outputs: a UTXO output to an address
/// or, without one, a balance output to node #1.
fn minting(seq: u32, outputs: &[(Option<[u8; PUBLIC_KEY_SIZE]>, u64)]) -> ComplexTransaction {
    let mut tx = ComplexTransaction::new(1);
    let paid: u64 = outputs.iter().map(|(_, amount)| amount).sum();
    tx.add_balance_input(seq - 1, 0, paid + CX_FEE, 0, &[0u8; SIGNATURE_SIZE])
        .ok()
        .expect("an input");
    for (address, amount) in outputs {
        match address {
            Some(address) => tx.add_utxo_output(address, *amount),
            None => tx.add_balance_output(1, *amount),
        }
        .ok()
        .expect("an output");
    }
    sign_inputs(
        &mut tx,
        &Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("key"),
    );
    tx
}

/// A [`long_chain`] to `last` whose blocks #4, #6 and #8 mint. #4 holds two
/// transactions: the outputs 0 and 2 are [`address`]'s, 1 is
/// [`other_address`]'s, and a balance output stands between them.
fn minted_on<S: StorageTrait>(storage: S, last: u32) -> Chain16<S> {
    let (mut bc, _, _) = long_chain_on(storage, 3);
    let (own, other) = (Some(address()), Some(other_address()));
    let first = minting(4, &[(own, 2_000), (None, 10), (other, 2_100)]);
    let second = minting(4, &[(own, 2_200)]);
    extend_with(&mut bc, 4, &[&first, &second]);
    grow_long_chain(&mut bc, 5);
    extend_with(&mut bc, 6, &[&minting(6, &[(own, 2_300)])]);
    grow_long_chain(&mut bc, 7);
    extend_with(&mut bc, 8, &[&minting(8, &[(own, 2_400), (own, 2_500)])]);
    grow_long_chain(&mut bc, last);
    bc
}

const AT_8: [Entry; 2] = [(8, 0, 2_400), (8, 1, 2_500)];
const AT_6: [Entry; 1] = [(6, 0, 2_300)];
const AT_4: [Entry; 2] = [(4, 0, 2_000), (4, 2, 2_200)];

/// AC1.3 — neither query answers outside Ready, and no entry is delivered.
#[test]
fn value_state_is_answered_only_in_ready() {
    let mut bc = minted_on(long_storage(0), 8);
    assert!(bc.query_balance(0).is_ok());
    for phase in [LifecyclePhase::Collecting, LifecyclePhase::Processing] {
        bc.lifecycle_phase = phase;
        assert_eq!(bc.query_balance(0), Err(BalanceQueryError::NotReady));
        assert_eq!(
            utxos(&bc, &address()),
            (Vec::new(), Err(UtxoQueryError::NotReady))
        );
    }
}

/// AC2.1, AC2.2 — the balance and the vote of the node asked for; an id above
/// the highest registered one is unknown.
#[test]
fn a_registered_node_has_a_balance_and_a_vote() {
    let (bc, _, _) = w6_node_one_prefix();
    // `b3` funded node #1.
    let one = bc.query_balance(1).expect("registered");
    assert_eq!(one.balance, NODE_ONE_FUNDS);
    let zero = bc.query_balance(0).expect("registered");
    assert_eq!(zero.balance, bc.node_info.balance_of(0));
    assert_ne!(zero.balance, one.balance);
    let votes = votes_of(&bc);
    assert_ne!(votes[0], votes[1]);
    assert_eq!([zero.accumulated_vote, one.accumulated_vote], votes[..2]);
    for id in [2, 16, u32::MAX] {
        assert_eq!(bc.query_balance(id), Err(BalanceQueryError::UnknownNode));
    }
}

/// AC2.3 — a node that owns nothing is registered all the same.
#[test]
fn an_empty_account_is_not_an_unknown_node() {
    let (mut bc, _, prev) = long_chain(5);
    assert_eq!(bc.query_balance(2), Err(BalanceQueryError::UnknownNode));
    let block = tx_block(6, prev, 0, |b| {
        b.add_registration(&registration_tx(5, 0, 2, 0x32))
            .ok()
            .expect("fits");
        votes_by(6, 0, 1, 1, 6)(b);
    });
    let block = real_on(&bc, &block, 0, 1);
    assert_eq!(
        receive(&mut bc, &block),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(
        bc.query_balance(2),
        Ok(NodeBalance {
            balance: 0,
            accumulated_vote: 0
        })
    );
}

/// AC2.4 — node #1's #4, which pays node #1 and mints, beside node #0's
/// transfer: once it is active both answers show it, whichever came first.
#[test]
fn value_state_follows_the_active_branch() {
    let (mut bc, b3, b4) = w6_node_one_deviation();
    let (mut fresh, _, _) = w6_node_one_prefix();
    let mint = minting(4, &[(Some(address()), 5_000), (None, 70)]);
    let rival = complex_tx_block(4, b3.view().hash(), 0, 0, &[&mint]);
    let rival = real_on(&fresh, &rival, 1, NODE_ONE_KEY);
    let before = bc.query_balance(1).expect("registered");
    assert_eq!(utxos(&bc, &address()), (Vec::new(), Ok(())));

    assert_eq!(
        receive(&mut bc, &rival),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&bc), (4, rival.view().hash()), "switched");
    let after = bc.query_balance(1).expect("registered");
    assert_ne!(after, before);
    let listed = (std::vec![(4, 0, 5_000)], Ok(()));
    assert_eq!(utxos(&bc, &address()), listed);

    // The other order: the rival first, node #0's block a side branch.
    for block in [&rival, &b4] {
        assert_eq!(
            receive(&mut fresh, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(fresh.query_balance(1).as_ref(), Ok(&after));
        assert_eq!(utxos(&fresh, &address()), listed);
    }
    assert!(status_of(&fresh, &b4).is_some(), "held beside the chain");
}

/// AC3.3 — a side block's output is not listed, nor is the output it spends
/// gone, although its block is held beside the chain.
#[test]
fn an_output_of_a_side_branch_is_not_listed() {
    let (mut bc, mint, _) = utxo_side_fixture();
    let on_the_chain = (std::vec![(4, 0, 60 + CX_FEE), (4, 1, 40 + CX_FEE)], Ok(()));
    assert_eq!(utxos(&bc, &address()), on_the_chain);
    let head = head_of(&bc);
    let side = side_spend(5, mint.view().hash(), 0, 60);
    assert_eq!(
        receive(&mut bc, &side),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&bc), head, "no switch");
    assert!(status_of(&bc, &side).is_some(), "held");
    assert_eq!(utxos(&bc, &address()), on_the_chain);
}

/// AC3.1, AC3.2 — every unspent output of the address and no other, from the
/// head down, by its position among all UTXO outputs of its block; also from
/// the head block itself.
#[test]
fn the_outputs_of_an_address_are_listed_from_the_head_down() {
    for last in [8, 10] {
        let bc = minted_on(long_storage(0), last);
        let own = [&AT_8[..], &AT_6, &AT_4].concat();
        assert_eq!(utxos(&bc, &address()), (own, Ok(())));
        assert_eq!(
            utxos(&bc, &other_address()),
            (std::vec![(4, 1, 2_100)], Ok(()))
        );
    }
}

/// AC3.1, AC3.3 — an entry is the reference that spends it: the transaction
/// is accepted, and once it is on the chain the output is gone.
#[test]
fn an_entry_can_be_spent_and_is_then_gone() {
    let mut bc = minted_on(long_storage(0), 9);
    let (block, index, amount) = AT_4[1];
    let input = [(block, index, amount)];
    let spend = utxo_tx_vote(1, 10, &input, None, &[Err((1, amount - CX_FEE))]);
    let view = view_of(spend.as_bytes());
    let now = unpaced_now(&mut bc);
    assert_eq!(
        bc.receive_transaction(view, now).0,
        ReceiveTransactionOutcome::AcceptedToMempool
    );
    let all = [&AT_8[..], &AT_6, &AT_4].concat();
    assert_eq!(utxos(&bc, &address()), (all, Ok(())), "still waiting");
    extend_with(&mut bc, 10, &[&spend]);
    let left = [&AT_8[..], &AT_6, &AT_4[..1]].concat();
    assert_eq!(utxos(&bc, &address()), (left, Ok(())));
}

/// AC3.3–AC3.5 (DEC-206, DEC-610) — the outputs of the block at `S_tail` are
/// listed, although the next block can no longer spend them; once it carried
/// them forward they are listed there, less the fee, one of the fee's size is
/// gone, and none is listed in the horizon block, whose bits stay set.
#[test]
fn an_output_leaving_the_window_is_listed_once() {
    let carry = carry_tx(0, &[(address(), 4_999), (address(), 2_999)]);
    let (mut bc, _, nine) = world(&[5_000, 1, 3_000], None, &[&carry]);
    assert_eq!(bc.active_snake_chain_window(), Ok((3, 8)));
    let at_the_tail = std::vec![(3, 0, 5_000), (3, 1, 1), (3, 2, 3_000)];
    assert_eq!(utxos(&bc, &address()), (at_the_tail, Ok(())));
    let spend = utxo_tx(9, &[(3, 0, 5_000)], None, &[Ok(5_000 - CX_FEE)]);
    assert_eq!(
        bc.receive_transaction(view_of(spend.as_bytes()), 0).0,
        ReceiveTransactionOutcome::Rejected
    );

    assert_eq!(
        receive(&mut bc, &nine),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let mint = bc.ancestor_at(bc.active_chain_head_idx, 3).ok().flatten();
    let mint = mint.expect("in the horizon");
    assert_eq!(bc.blocks.has_available_utxo(mint), Some(true));
    assert_eq!(
        utxos(&bc, &address()),
        (std::vec![(9, 0, 4_999), (9, 1, 2_999)], Ok(()))
    );
}

/// AC2.1, AC3.6, AC4.1, AC4.2 — the balance costs no read, the list one for
/// each block with a set bit and none for another; an unreadable one is passed
/// over and reported, and a fault in a block without a bit does not matter.
#[test]
fn an_unreadable_block_leaves_the_list_incomplete() {
    let mut bc = minted_on(failing_long_storage(0), 9);
    let all = [&AT_8[..], &AT_6, &AT_4].concat();
    let before = bc.storage.reads.get();
    assert!(bc.query_balance(1).is_ok());
    assert_eq!(bc.storage.reads.get(), before, "from RAM");
    for (who, entries) in [
        (address(), all.clone()),
        ([7u8; PUBLIC_KEY_SIZE], Vec::new()),
    ] {
        let before = bc.storage.reads.get();
        assert_eq!(utxos(&bc, &who), (entries, Ok(())));
        assert_eq!(bc.storage.reads.get() - before, 3);
    }
    for (seq, entries) in [
        (8, [&AT_6[..], &AT_4].concat()),
        (6, [&AT_8[..], &AT_4].concat()),
        (4, [&AT_8[..], &AT_6].concat()),
    ] {
        bc.storage.failing_slot = active_at(&bc, seq);
        assert_eq!(
            utxos(&bc, &address()),
            (entries, Err(UtxoQueryError::Unreadable)),
            "#{seq}"
        );
    }
    bc.storage.failing_slot = active_at(&bc, 7);
    assert_eq!(utxos(&bc, &address()), (all, Ok(())));
}

/// AC4.1, AC4.3 — the same with a failed integrity check: the query notes the
/// slot and the next state-changing call releases it.
#[test]
fn a_corrupt_block_is_released_after_the_query() {
    let storage = FaultyStorage {
        inner: long_storage(0),
        failing_read_slot: NONE_REF,
        corrupt: true,
        fail_saves: false,
    };
    let mut bc = minted_on(storage, 9);
    let six = active_at(&bc, 6);
    bc.storage.failing_read_slot = six;
    let entries = [&AT_8[..], &AT_4].concat();
    assert_eq!(
        utxos(&bc, &address()),
        (entries, Err(UtxoQueryError::Unreadable))
    );
    assert_eq!(bc.slot_faults.corrupt.get(), six);
    assert!(bc.blocks.get(six).is_some(), "not released by the query");
    let now = unpaced_now(&mut bc);
    bc.on_tick(now);
    assert!(bc.blocks.get(six).is_none(), "released");
    assert_eq!(
        utxos(&bc, &address()),
        (Vec::new(), Err(UtxoQueryError::NotReady))
    );
}

/// AC7 — two nodes fed one stream answer alike, and asking changes neither
/// the answers nor what the next block does.
#[test]
fn the_value_answers_are_deterministic() {
    let mut asked = minted_on(long_storage(0), 8);
    let mut silent = minted_on(long_storage(0), 8);
    let all = |bc: &Chain16<LongStorage>| {
        let balances = [0, 1, 2].map(|id| bc.query_balance(id));
        (balances, utxos(bc, &address()))
    };
    assert_eq!(all(&asked), all(&asked));
    for bc in [&mut asked, &mut silent] {
        grow_long_chain(bc, 9);
    }
    // #10 is the local node's own: both create the same block from one entry.
    let spend = utxo_tx_vote(1, 10, &[(8, 0, 2_400)], None, &[Ok(2_400 - CX_FEE)]);
    let [ours, theirs] = [&mut asked, &mut silent].map(|bc| {
        let now = unpaced_now(bc);
        let entered = bc.receive_transaction(view_of(spend.as_bytes()), now).0;
        assert_eq!(entered, ReceiveTransactionOutcome::AcceptedToMempool);
        now
    });
    assert_eq!(ours, theirs);
    let _ = all(&asked);
    let [ours, theirs] = [&mut asked, &mut silent].map(|bc| {
        let at = ours + insertion_delay(bc);
        let (outcome, _) = bc.on_tick(at);
        created(bc, outcome)
    });
    assert_eq!(
        ours.view().serialized_bytes(),
        theirs.view().serialized_bytes()
    );
    assert_eq!(head_of(&asked), (10, ours.view().hash()));
    assert_eq!(head_of(&asked), head_of(&silent));
    assert_eq!(all(&asked), all(&silent));
}

// --- Story 10.3: block retrieval (FR42) -------------------------------------------------

/// The bytes a block query returns.
type Served = Result<Vec<u8>, BlockQueryError>;

fn by_sequence<S: StorageTrait>(bc: &Chain16<S>, sequence: u32) -> Served {
    let mut buf = [0xAA; MAX_BLOCK_SIZE];
    let view = bc.query_block_by_sequence(sequence, &mut buf)?;
    Ok(view.serialized_bytes().to_vec())
}

fn by_hash<S: StorageTrait>(bc: &Chain16<S>, hash: &[u8; 32]) -> Served {
    let mut buf = [0xAA; MAX_BLOCK_SIZE];
    let view = bc.query_block_by_hash(hash, &mut buf)?;
    assert_eq!(&view.hash(), hash);
    Ok(view.serialized_bytes().to_vec())
}

fn bytes_of(block: &Block) -> Vec<u8> {
    block.view().serialized_bytes().to_vec()
}

/// The lowest block a node at the top of [`joiner_world`] holds.
const JOINER_ROOT: u32 = JOINER_TOP + 1 - TEST_W - TEST_H;

/// AC1.3 — no block outside Ready, and no read for one.
#[test]
fn a_block_is_served_only_in_ready() {
    let mut bc = failing_chain(8);
    let head = head_of(&bc).1;
    assert!(by_sequence(&bc, 8).is_ok() && by_hash(&bc, &head).is_ok());
    let before = bc.storage.reads.get();
    for phase in [LifecyclePhase::Collecting, LifecyclePhase::Processing] {
        bc.lifecycle_phase = phase;
        assert_eq!(by_sequence(&bc, 8), Err(BlockQueryError::NotReady));
        assert_eq!(by_hash(&bc, &head), Err(BlockQueryError::NotReady));
    }
    assert_eq!(bc.storage.reads.get(), before);
}

/// AC2.1, AC2.2, AC2.3, AC3.1, AC3.3 (DEC-611) — every block of the window and
/// of the horizon, as it was received, for one read; what lies above the head,
/// below the horizon or nowhere is not available and costs none.
#[test]
fn the_window_and_the_horizon_are_served() {
    roomy(|| {
        let (_, blocks, _, _) = joiner_world();
        let bc = peer_on(3, failing_long_storage(3), &blocks);
        let tail = JOINER_TOP + 1 - TEST_W;
        assert_eq!(bc.active_snake_chain_window(), Ok((tail, JOINER_TOP)));
        let reads = || bc.storage.reads.get();
        let mut lengths = Vec::new();
        for (block, sequence) in blocks.iter().zip(0..) {
            let hash = block.view().hash();
            let before = reads();
            let answers = [by_sequence(&bc, sequence), by_hash(&bc, &hash)];
            if sequence < JOINER_ROOT {
                assert_eq!(answers, [const { Err(BlockQueryError::NotAvailable) }; 2]);
                assert_eq!(reads(), before, "#{sequence}");
            } else {
                let bytes = bytes_of(block);
                lengths.push(bytes.len());
                assert_eq!(answers, [Ok(bytes.clone()), Ok(bytes)], "#{sequence}");
                assert_eq!(reads() - before, 2, "#{sequence}");
            }
        }
        lengths.sort_unstable();
        lengths.dedup();
        assert!(lengths.len() > 2, "blocks of several lengths");
        let before = reads();
        for sequence in [JOINER_TOP + 1, NONE_REF] {
            let answer = by_sequence(&bc, sequence);
            assert_eq!(answer, Err(BlockQueryError::NotAvailable));
        }
        for unknown in [[0; 32], [7; 32]] {
            let answer = by_hash(&bc, &unknown);
            assert_eq!(answer, Err(BlockQueryError::NotAvailable));
        }
        assert_eq!(reads(), before);
    });
}

/// AC2.3 — a side block the node holds is not available by its hash, and it
/// costs no read. Which of two blocks a sequence names is decided by the switch
/// test below: here the active block lies in the lower slot.
#[test]
fn a_side_block_is_not_served() {
    let mut bc = failing_chain(9);
    let active = bytes_of(&active_block(&bc, 8));
    let side = plant_sibling(&mut bc, 8, creator_at(8), true);
    assert!(status_of(&bc, &side).is_some(), "held");
    let before = bc.storage.reads.get();
    assert_eq!(
        by_hash(&bc, &side.view().hash()),
        Err(BlockQueryError::NotAvailable)
    );
    assert_eq!(bc.storage.reads.get(), before);
    assert_eq!(by_sequence(&bc, 8), Ok(active));
}

/// AC2.4, AC2.5 — after a switch the sequence names the new block, although
/// the abandoned one is still held, in a lower slot.
#[test]
fn the_blocks_served_follow_a_switch() {
    let (mut bc, b3, b4) = w6_node_one_deviation();
    let (fresh, _, _) = w6_node_one_prefix();
    let mint = minting(4, &[(Some(address()), 5_000), (None, 70)]);
    let rival = complex_tx_block(4, b3.view().hash(), 0, 0, &[&mint]);
    let rival = real_on(&fresh, &rival, 1, NODE_ONE_KEY);
    let (old, new) = (b4.view().hash(), rival.view().hash());
    assert_eq!(by_sequence(&bc, 4), Ok(bytes_of(&b4)));
    assert_eq!(by_hash(&bc, &old), Ok(bytes_of(&b4)));

    assert_eq!(
        receive(&mut bc, &rival),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&bc), (4, new), "switched");
    assert!(slot(&bc, &b4) < slot(&bc, &rival), "held, and found first");
    assert_eq!(by_sequence(&bc, 4), Ok(bytes_of(&rival)));
    assert_eq!(by_hash(&bc, &new), Ok(bytes_of(&rival)));
    assert_eq!(by_hash(&bc, &old), Err(BlockQueryError::NotAvailable));
    assert_eq!(by_sequence(&bc, 3), Ok(bytes_of(&b3)));
}

/// AC3.2 — the same bytes after a restart from storage.
#[test]
fn the_blocks_keep_their_bytes_over_a_restart() {
    roomy(|| {
        let (founder, blocks, _, _) = joiner_world();
        let mut bc = local_node(3, founder.storage);
        bc.initialize_from_storage(500);
        assert!(bc.is_ready());
        for sequence in JOINER_ROOT..=JOINER_TOP {
            let block = &blocks[sequence as usize];
            let bytes = Ok(bytes_of(block));
            assert_eq!(by_sequence(&bc, sequence), bytes, "#{sequence}");
            assert_eq!(by_hash(&bc, &block.view().hash()), bytes);
        }
    });
}

/// AC1.4, AC4.1, AC4.2 — a read error on the block asked for is its own
/// answer; one on another block does not matter. The slot is not noted as
/// corrupt, and once the error has passed the block is served.
#[test]
fn a_block_that_cannot_be_read_is_unreadable() {
    let mut bc = failing_chain(9);
    let (six, seven) = (active_block(&bc, 6), active_block(&bc, 7));
    bc.storage.failing_slot = active_at(&bc, 6);
    assert_eq!(by_sequence(&bc, 6), Err(BlockQueryError::Unreadable));
    assert_eq!(
        by_hash(&bc, &six.view().hash()),
        Err(BlockQueryError::Unreadable)
    );
    assert_eq!(by_sequence(&bc, 7), Ok(bytes_of(&seven)));
    assert_eq!(by_hash(&bc, &seven.view().hash()), Ok(bytes_of(&seven)));
    assert_eq!(bc.slot_faults.corrupt.get(), NONE_REF);
    bc.storage.failing_slot = NONE_REF;
    assert_eq!(by_sequence(&bc, 6), Ok(bytes_of(&six)));
}

/// AC1.4, AC4.1, AC4.3 — the same with a failed integrity check: the query
/// notes the slot and the next state-changing call releases it.
#[test]
fn a_corrupt_block_is_unreadable_until_it_is_released() {
    let six = active_block(&long_chain(9).0, 6).view().hash();
    let asks: [fn(&Chain16<_>, &[u8; 32]) -> Served; 2] = [|bc, _| by_sequence(bc, 6), by_hash];
    for ask in asks {
        let storage = FaultyStorage {
            inner: long_storage(0),
            failing_read_slot: NONE_REF,
            corrupt: true,
            fail_saves: false,
        };
        let (mut bc, _, _) = long_chain_on(storage, 9);
        let idx = active_at(&bc, 6);
        bc.storage.failing_read_slot = idx;
        assert_eq!(ask(&bc, &six), Err(BlockQueryError::Unreadable));
        assert_eq!(bc.slot_faults.corrupt.get(), idx);
        assert!(bc.blocks.get(idx).is_some(), "not released by the query");
        assert!(bc.is_ready());
        let now = unpaced_now(&mut bc);
        bc.on_tick(now);
        assert!(bc.blocks.get(idx).is_none(), "released");
        assert_eq!(ask(&bc, &six), Err(BlockQueryError::NotReady));
    }
}

/// AC2.2, AC4.3 — a corrupt block of the horizon ends the same way as one of
/// the window: released by the next call, and the node leaves Ready.
#[test]
fn a_corrupt_horizon_block_is_released_too() {
    roomy(|| {
        let (_, blocks, _, _) = joiner_world();
        let storage = FaultyStorage {
            inner: long_storage(3),
            failing_read_slot: NONE_REF,
            corrupt: true,
            fail_saves: false,
        };
        let mut bc = peer_on(3, storage, &blocks);
        let sequence = JOINER_ROOT + 1;
        assert!(sequence < bc.active_snake_chain_window().expect("Ready").0);
        let idx = active_at(&bc, sequence);
        bc.storage.failing_read_slot = idx;
        let answer = by_sequence(&bc, sequence);
        assert_eq!(answer, Err(BlockQueryError::Unreadable));
        assert!(bc.is_ready() && bc.blocks.get(idx).is_some());
        let now = unpaced_now(&mut bc);
        bc.on_tick(now);
        assert!(bc.blocks.get(idx).is_none(), "released");
        let answer = by_sequence(&bc, sequence);
        assert_eq!(answer, Err(BlockQueryError::NotReady));
    });
}

/// AC5 (DEC-611) — a joiner that holds the peer's head and a chain-config
/// block (it asks for nothing without a configuration, DEC-105) fetches the
/// rest from this one peer and is Ready at its head, with no new block.
#[test]
fn a_joiner_completes_from_one_peer() {
    roomy(|| {
        let (peer, blocks, _, _) = joiner_world();
        let mut joiner = local_node(5, long_storage(5));
        for given in [33, JOINER_TOP] {
            joiner.receive_block(blocks[given as usize].view(), 0);
        }
        let mut fetched = 0;
        for round in 1..=100 {
            if joiner.is_ready() {
                break;
            }
            // Past the retry interval of every head.
            let now = round * 10_000_000;
            if let TickOutcome::SendParentRecoveryRequest(request) = joiner.on_tick(now).0
                && let Ok(bytes) = by_hash(&peer, request.missing_parent_hash())
            {
                let block = Block::from_bytes(&bytes).ok().expect("a block");
                let outcome = joiner.receive_block(block.view(), now).0;
                assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
                fetched += 1;
            }
        }
        assert!(joiner.is_ready());
        assert_eq!(head_of(&joiner), head_of(&peer));
        assert_eq!(fetched, TEST_W + TEST_H - 2, "each block once");
    });
}

/// AC7 — two nodes fed one stream serve the same blocks by both keys, and
/// asking one of them on the way changes neither its answers nor its head.
#[test]
fn the_blocks_served_are_deterministic() {
    let (mut asked, _, _) = long_chain(8);
    let (mut silent, _, _) = long_chain(8);
    let all = |bc: &Chain16<LongStorage>| {
        let by_sequence = (0..12).map(|s| by_sequence(bc, s));
        let hashes = (0..=head_of(bc).0).map(|s| active_block(bc, s).view().hash());
        let by_hash = hashes.map(|hash| by_hash(bc, &hash));
        by_sequence.chain(by_hash).collect::<Vec<_>>()
    };
    assert_eq!(all(&asked), all(&asked));
    for bc in [&mut asked, &mut silent] {
        grow_long_chain(bc, 10);
    }
    let served = all(&asked);
    assert_eq!(served, all(&silent));
    assert_eq!(served.iter().filter(|block| block.is_ok()).count(), 22);
    assert_eq!(head_of(&asked), head_of(&silent));
    assert_eq!(asked.slot_faults.corrupt.get(), NONE_REF);
}
