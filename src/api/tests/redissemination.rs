//! Story 7.5 — the FR13 re-dissemination addendum (DEC-376, DEC-378) and its
//! seeded stream (DEC-310, DEC-377).

use super::super::redissemination::Bound;
use super::super::step::transaction_fee;
use super::intake::transfer_by;
use super::mempool_drive::{accepted, hash_of, in_pool, n5_of, o5_of, submit};
use super::switch::seeding_balance_block;
use super::*;

type O = ReceiveTransactionOutcome;
const F: u32 = TEST_TRANSFER_FEE;

/// Node #1's transfer to node #0 at `fee` (non-own on a node-#0 chain).
pub(super) fn one(fee: u32, anchor: u32, comment: u64) -> NodeTransfer {
    transfer_by(1, NODE_ONE_KEY, 0, 10, anchor, fee, 0, comment)
}

/// Node #0's own transfer to node #1 at `fee`.
pub(super) fn own(fee: u32, anchor: u32, comment: u64) -> NodeTransfer {
    transfer_by(0, 1, 1, 10, anchor, fee, 1, comment)
}

fn view(tx: &NodeTransfer) -> TransactionView<'_> {
    TransactionView::from_bytes(tx.as_bytes()).expect("a transaction")
}

/// A node-#0 block at `seq` on `prev` with the given transfers.
fn block_of(seq: u32, prev: [u8; 32], txs: &[&NodeTransfer]) -> Block {
    tx_block(seq, prev, 0, |b| {
        for tx in txs {
            b.add_node_transfer(tx).ok().expect("transfer");
        }
    })
}

/// [`block_of`] by the top of `bc`'s creator order (I-10, Story 8.2), `bc`
/// at `prev`: after the fixtures' #4 mint, node #1.
fn top_block_of<S: StorageTrait>(
    bc: &Chain16<S>,
    seq: u32,
    prev: [u8; 32],
    txs: &[&NodeTransfer],
) -> Block {
    by_top(bc, &block_of(seq, prev, txs))
}

/// Adds `tx` to the pool as an ordinary entry with its real fee.
fn add_ordinary<S: StorageTrait>(bc: &mut Chain16<S>, tx: &NodeTransfer) {
    let v = view(tx);
    let fee = transaction_fee(&v, false);
    assert!(matches!(
        bc.mempool.try_add(v, fee, false, true, false),
        AddResult::Admitted
    ));
}

fn addendum(outcome: ReceiveBlockOutcome) -> Option<[u8; 32]> {
    match outcome {
        ReceiveBlockOutcome::AcceptedAndSendReDisseminatedTx(hash) => Some(hash),
        _ => None,
    }
}

// --- The qualification (Bound) -----------------------------------------------

/// DEC-376 (2) — the greedy turn: only the block's transactions of at least
/// the candidate's fee-per-byte are ahead of it (an equal ratio counts
/// ahead), and the limit is the whole block's. A full block still qualifies
/// a transaction that would displace its cheaper ones, which the additive
/// test never does.
#[test]
fn the_size_test_is_the_greedy_turn() {
    let (hi, lo) = (one(3 * F, 3, 1), one(F, 3, 2));
    let block = block_of(4, [0; 32], &[&hi, &lo]);
    let bound = Bound::of(&block.view(), None).expect("a trigger");
    let len = hi.as_bytes().len();
    let fixed = block.view().serialized_bytes().len() - 2 * len;
    assert_eq!(fixed, HEADER_SIZE + 2);

    // Ratio 2: `hi` (3) is ahead, `lo` (1) is not.
    let mid = one(2 * F, 3, 3);
    let at = fixed + len + len;
    assert!(
        bound.qualifies(&view(&mid), u64::from(2 * F), at, usize::MAX),
        "== limit"
    );
    assert!(
        !bound.qualifies(&view(&mid), u64::from(2 * F), at - 1, usize::MAX),
        "+1 over"
    );
    let full = block.view().serialized_bytes().len();
    assert!(
        full + len > at,
        "the additive test would refuse it at this limit"
    );
    // An equal ratio counts ahead; a higher one does not.
    let equal = one(3 * F, 3, 4);
    let top = one(4 * F, 3, 5);
    assert!(!bound.qualifies(&view(&equal), u64::from(3 * F), fixed + len, usize::MAX));
    assert!(bound.qualifies(&view(&top), u64::from(4 * F), fixed + len, usize::MAX));
}

/// DEC-376 (1), (3) — strictly higher than the cheapest, and every
/// reference below the block.
#[test]
fn the_fee_and_reference_tests() {
    let lo = one(F, 3, 1);
    let block = block_of(4, [0; 32], &[&lo]);
    let bound = Bound::of(&block.view(), None).expect("a trigger");
    let same = one(F, 3, 2);
    assert!(
        !bound.qualifies(&view(&same), u64::from(F), usize::MAX, usize::MAX),
        "equal"
    );
    let better = one(F + 1, 3, 3);
    assert!(bound.qualifies(&view(&better), u64::from(F + 1), usize::MAX, usize::MAX));
    let at_block = one(F + 1, 4, 4);
    assert!(
        !bound.qualifies(&view(&at_block), u64::from(F + 1), usize::MAX, usize::MAX),
        "anchored at the block itself"
    );
}

/// DEC-376 (4) and the replay exclusion — the content class follows FR6 /
/// FR45, a carry-forward is fixed space outside the fee bound (and makes the
/// block complex-class), a block of carry-forwards only or a non-transaction
/// block never triggers.
#[test]
fn content_class_and_replay() {
    let lo = one(F, 3, 1);
    let reg = registration_tx(3, 0, 2, 0x32);
    let spend = utxo_tx(4, &[(3, 1, 40 + CX_FEE)], None, &[Ok(40)]);
    let reg_view = TransactionView::from_bytes(reg.as_bytes()).expect("reg");
    let spend_view = TransactionView::from_bytes(spend.as_bytes()).expect("cx");

    let with_complex = tx_block(4, [0; 32], 0, |b| {
        b.add_node_transfer(&lo).ok().expect("transfer");
        b.add_complex_transaction(&spend).ok().expect("complex");
    });
    let bound = Bound::of(&with_complex.view(), None).expect("a trigger");
    assert!(
        !bound.qualifies(&reg_view, 10_000, usize::MAX, usize::MAX),
        "no registration"
    );
    assert!(bound.qualifies(
        &view(&one(F + 1, 3, 2)),
        u64::from(F + 1),
        usize::MAX,
        usize::MAX
    ));

    let with_registration = tx_block(4, [0; 32], 0, |b| {
        b.add_node_transfer(&lo).ok().expect("transfer");
        b.add_registration(&reg).ok().expect("registration");
    });
    let bound = Bound::of(&with_registration.view(), None).expect("a trigger");
    assert!(
        !bound.qualifies(&spend_view, 10_000, usize::MAX, usize::MAX),
        "no complex"
    );

    let carry = utxo_tx(4, &[], None, &[Ok(10)]);
    let with_carry = tx_block(4, [0; 32], 0, |b| {
        b.add_complex_transaction(&carry)
            .ok()
            .expect("carry-forward");
        b.add_node_transfer(&lo).ok().expect("transfer");
    });
    let bound = Bound::of(&with_carry.view(), None).expect("a trigger");
    let len = lo.as_bytes().len();
    let fixed = HEADER_SIZE + 2 + carry.as_bytes().len();
    let better = one(F + 1, 3, 3);
    assert!(
        bound.qualifies(&view(&better), u64::from(F + 1), fixed + len, usize::MAX),
        "the carry-forward is fixed space; its fee never sets the bound"
    );
    assert!(!bound.qualifies(
        &view(&better),
        u64::from(F + 1),
        fixed + len - 1,
        usize::MAX
    ));
    assert!(
        !bound.qualifies(&reg_view, 10_000, usize::MAX, usize::MAX),
        "complex-class"
    );
    // The bound is the transfer's, not the carry-forward's zero fee: an
    // equal-fee candidate does not qualify.
    assert!(!bound.qualifies(&view(&one(F, 3, 5)), u64::from(F), usize::MAX, usize::MAX));

    let only_carry = tx_block(4, [0; 32], 0, |b| {
        b.add_complex_transaction(&carry)
            .ok()
            .expect("carry-forward");
    });
    assert!(Bound::of(&only_carry.view(), None).is_none(), "replay only");
    let (_, _, blocks) = support_chain(3);
    let config_block = blocks[1].view();
    assert_ne!(config_block.payload_type(), PAYLOAD_TYPE_TRANSACTION);
    assert!(
        Bound::of(&config_block, None).is_none(),
        "not a transaction block"
    );
}

// --- The addendum ----------------------------------------------------------

/// FR13 — a delivered block that joins the active chain returns the hash of
/// the strictly higher-paying transaction it left behind; the bridge reads
/// its bytes; once a block includes it, the read is `None`.
#[test]
fn a_higher_fee_transaction_left_behind_is_returned() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let (same, better) = (one(F, 4, 1), one(F + 1, 4, 2));
    for tx in [&same, &better] {
        assert_eq!(submit(&mut bc, tx.as_bytes()), O::AcceptedToMempool);
    }
    let b5 = top_block_of(&bc, 5, mint.view().hash(), &[&own(F, 4, 9)]);
    let hash = addendum(receive(&mut bc, &b5)).expect("an addendum");
    assert_eq!(hash, hash_of(better.as_bytes()));
    assert_eq!(
        bc.mempool_transaction(&hash)
            .map(|tx| tx.as_bytes().to_vec()),
        Some(better.as_bytes().to_vec())
    );
    let b6 = top_block_of(&bc, 6, b5.view().hash(), &[&better]);
    assert!(accepted(&receive(&mut bc, &b6)));
    assert!(bc.mempool_transaction(&hash).is_none(), "confirmed: gone");
}

/// DEC-376 — the own qualifying transaction is chosen over a higher-paying
/// other one.
#[test]
fn an_own_candidate_comes_first() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let mine = own(F + 1, 4, 1);
    let theirs = one(F + 50, 4, 2);
    for tx in [&theirs, &mine] {
        assert_eq!(submit(&mut bc, tx.as_bytes()), O::AcceptedToMempool);
    }
    let b5 = top_block_of(&bc, 5, mint.view().hash(), &[&own(F, 4, 9)]);
    assert_eq!(
        addendum(receive(&mut bc, &b5)),
        Some(hash_of(mine.as_bytes()))
    );
}

/// FR13's subject is the delivered block, judged at the end of its call: a
/// stored orphan returns nothing; the parent that promotes it is judged
/// itself; a side block returns nothing; a block whose arrival switches the
/// chain to it does.
#[test]
fn only_a_delivered_block_on_the_active_chain_triggers() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let better = one(10 * F, 4, 2);
    assert_eq!(submit(&mut bc, better.as_bytes()), O::AcceptedToMempool);
    let b5 = top_block_of(&bc, 5, mint.view().hash(), &[&own(F, 4, 9)]);
    let mut follower = faulty_utxo_genesis().0;
    assert_eq!(
        receive(&mut follower, &b5),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let b6 = top_block_of(&follower, 6, b5.view().hash(), &[&own(F, 5, 8)]);
    assert_eq!(
        receive(&mut bc, &b6),
        ReceiveBlockOutcome::AcceptedSilently,
        "an orphan"
    );
    assert_eq!(
        addendum(receive(&mut bc, &b5)),
        Some(hash_of(better.as_bytes())),
        "b5 delivered, b6 promoted with it"
    );

    let (mut bc, mint) = faulty_utxo_genesis();
    assert_eq!(submit(&mut bc, better.as_bytes()), O::AcceptedToMempool);
    let o5 = o5_of(&bc, &mint);
    let n5 = n5_of(&mint);
    assert_eq!(
        addendum(receive(&mut bc, &n5)),
        Some(hash_of(better.as_bytes())),
        "n5 joins the active chain"
    );
    assert_eq!(
        receive(&mut bc, &o5),
        ReceiveBlockOutcome::AcceptedSilently,
        "the lighter o5 stays a side block"
    );

    let (mut bc, mint) = faulty_utxo_genesis();
    let o5 = o5_of(&bc, &mint);
    assert_eq!(receive(&mut bc, &o5), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(submit(&mut bc, better.as_bytes()), O::AcceptedToMempool);
    assert_eq!(
        addendum(receive(&mut bc, &n5_of(&mint))),
        Some(hash_of(better.as_bytes())),
        "the switch to n5 brings it onto the active chain"
    );
    assert!(in_pool(&bc, better.as_bytes()), "FR13 removes nothing");
}

/// DEC-378 — support takes the call's one component: no addendum and no
/// draw. Without support the same delivery returns the addendum.
#[test]
fn support_wins_and_the_stream_is_not_drawn() {
    let extra = one(F + 5, 5, 77);
    let (g, mut l, blocks) = support_chain(3);
    let x = deviation_after(&g, &blocks[5], 4, 1);
    add_ordinary(&mut l, &extra);
    set_grace_admits(true);
    let stream = l.redissemination.clone();
    let outcome = receive(&mut l, &x);
    set_grace_admits(false);
    assert!(matches!(
        outcome,
        ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert!(l.redissemination == stream, "not drawn");

    let (g, mut l, blocks) = support_chain(3);
    let x = deviation_after(&g, &blocks[5], 4, 1);
    add_ordinary(&mut l, &extra);
    assert_eq!(
        addendum(receive(&mut l, &x)),
        Some(hash_of(extra.as_bytes())),
        "no support: the addendum"
    );
}

/// DEC-310 / DEC-377 — the choice replays from the node's seed, differs
/// across seeds, and the stream moves only for an actual choice.
#[test]
fn the_choice_is_seeded_per_node() {
    let pool: std::vec::Vec<NodeTransfer> =
        (0..6).map(|i| one(F + 1 + i, 4, u64::from(i))).collect();
    let run = |seed: u64| {
        let (mut bc, mint) = faulty_utxo_genesis_seeded(seed);
        for tx in &pool {
            assert_eq!(submit(&mut bc, tx.as_bytes()), O::AcceptedToMempool);
        }
        let b5 = top_block_of(&bc, 5, mint.view().hash(), &[&own(F, 4, 9)]);
        addendum(receive(&mut bc, &b5)).expect("an addendum")
    };
    assert_eq!(run(1), run(1), "replayable from the seed");
    let mut picks: std::vec::Vec<[u8; 32]> = (0..8).map(run).collect();
    picks.sort_unstable();
    picks.dedup();
    assert!(picks.len() > 1, "nodes diverge");

    let (mut bc, mint) = faulty_utxo_genesis();
    let stream = bc.redissemination.clone();
    let b5 = top_block_of(&bc, 5, mint.view().hash(), &[&own(F, 4, 9)]);
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
    assert!(bc.redissemination == stream, "no candidate, no draw");
}

/// A registration of node `id` by node #0 at `fee` (the fixtures' carry the
/// minimum): signed with node #0's key, its proof by `pk_byte`'s key.
pub(super) fn registration_at_fee(anchor: u32, id: u32, pk_byte: u8, fee: u64) -> Registration {
    let init_signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("init key");
    let new_signer = Crypto::new([pk_byte; PRIVATE_KEY_SIZE])
        .ok()
        .expect("new key");
    let new_pk = *new_signer.public_key().serialize();
    let mut pop = [0u8; SIGNATURE_SIZE];
    pop.copy_from_slice(&new_signer.prove_possession().serialize()[..SIGNATURE_SIZE]);
    let vote = 1;
    let unsigned = Registration::new(
        vote,
        anchor,
        0,
        id,
        TEST_REGISTRATION_PRICE,
        fee,
        &new_pk,
        &pop,
        &[0u8; SIGNATURE_SIZE],
    );
    let mut sig = [0u8; SIGNATURE_SIZE];
    sig.copy_from_slice(&init_signer.sign(unsigned.as_bytes()).serialize()[..SIGNATURE_SIZE]);
    Registration::new(
        vote,
        anchor,
        0,
        id,
        TEST_REGISTRATION_PRICE,
        fee,
        &new_pk,
        &pop,
        &sig,
    )
}

/// DEC-379 — a candidate the delivered block made invalid is not sent, and
/// is marked Deferred: here the block registered node 2 under another key,
/// so the pool's higher-paying registration of node 2 lost its slot.
#[test]
fn a_candidate_the_block_invalidated_is_not_sent() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let mine = registration_at_fee(4, 2, 0x32, 2 * TEST_REGISTRATION_FEE);
    assert_eq!(submit(&mut bc, mine.as_bytes()), O::AcceptedToMempool);
    let theirs = registration_tx(4, 0, 2, 0x52);
    let b5 = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_registration(&theirs).ok().expect("registration");
        }),
    );
    assert_eq!(
        receive(&mut bc, &b5),
        ReceiveBlockOutcome::AcceptedSilently,
        "chosen, dry-run, refused: no addendum"
    );
    assert!(
        in_pool(&bc, mine.as_bytes())
            && !bc
                .mempool
                .eligible_iter()
                .any(|tx| tx.as_bytes() == mine.as_bytes()),
        "kept, marked Deferred"
    );
}

/// DEC-380 — the per-block UTXO-output cap on the greedy turn: the
/// carry-forwards' outputs and those of the block's transactions ranked
/// ahead count with the candidate's own.
#[test]
fn the_output_cap_is_the_greedy_turn() {
    let lo = one(F, 3, 1);
    let spend = utxo_tx(4, &[(3, 1, 40 + CX_FEE)], None, &[Ok(40)]);
    let block = tx_block(4, [0; 32], 0, |b| {
        b.add_node_transfer(&lo).ok().expect("transfer");
        b.add_complex_transaction(&spend).ok().expect("complex");
    });
    let bound = Bound::of(&block.view(), None).expect("a trigger");
    let candidate = utxo_tx(4, &[(3, 0, 60 + CX_FEE)], None, &[Ok(30), Ok(30)]);
    let cv = TransactionView::from_bytes(candidate.as_bytes()).expect("cx");
    // A fee-per-byte of 2: `spend` (about 6) is ahead with its one output.
    let fee = 2 * cv.len() as u64;
    assert!(bound.qualifies(&cv, fee, usize::MAX, 3), "1 + 2 == cap");
    assert!(!bound.qualifies(&cv, fee, usize::MAX, 2), "one over");
    // Ranked above `spend`, nothing is ahead of it.
    let top = 100 * cv.len() as u64;
    assert!(bound.qualifies(&cv, top, usize::MAX, 2));

    let carry = utxo_tx(4, &[], None, &[Ok(10), Ok(10)]);
    let with_carry = tx_block(4, [0; 32], 0, |b| {
        b.add_complex_transaction(&carry)
            .ok()
            .expect("carry-forward");
        b.add_node_transfer(&lo).ok().expect("transfer");
    });
    let bound = Bound::of(&with_carry.view(), None).expect("a trigger");
    assert!(
        bound.qualifies(&cv, top, usize::MAX, 4),
        "the carry-forward's 2 are fixed"
    );
    assert!(!bound.qualifies(&cv, top, usize::MAX, 3));
}

/// FR13 — the block's own transactions are gone (FR32 step (2)) and never
/// chosen; a balance block never triggers.
#[test]
fn the_blocks_own_and_replay_blocks() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let better = one(F + 5, 4, 1);
    assert_eq!(submit(&mut bc, better.as_bytes()), O::AcceptedToMempool);
    let b5 = top_block_of(&bc, 5, mint.view().hash(), &[&better, &own(F, 4, 9)]);
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
    assert!(!in_pool(&bc, better.as_bytes()));

    let balance = seeding_balance_block(&bc, 6, b5.view().hash());
    assert!(Bound::of(&balance.view(), None).is_none(), "replay content");
}

/// DEC-376 — the node's own qualifying transaction goes before three others
/// that qualify, whatever the seed (FR43 shares the loop but not this
/// preference, DEC-603).
#[test]
fn an_own_candidate_goes_first() {
    for seed in 0..6 {
        let (mut bc, mint) = faulty_utxo_genesis_seeded(seed);
        let mine = own(2 * F, 4, 1);
        for tx in [
            &one(2 * F, 4, 2),
            &one(3 * F, 4, 3),
            &mine,
            &one(4 * F, 4, 4),
        ] {
            assert_eq!(submit(&mut bc, tx.as_bytes()), O::AcceptedToMempool);
        }
        let b5 = top_block_of(&bc, 5, mint.view().hash(), &[&own(F, 4, 9)]);
        assert_eq!(
            addendum(receive(&mut bc, &b5)),
            Some(hash_of(mine.as_bytes())),
            "seed {seed}"
        );
    }
}

/// DEC-382 — refused candidates are marked Deferred and the choice is drawn
/// again: higher-paying registrations of a slot the block filled (the
/// node's own, so own-first picks them first) neither silence FR13 nor
/// shadow the valid other transaction, which is returned in the same call;
/// each refused one is dry-run once and leaves the candidates.
#[test]
fn refused_candidates_give_way_in_the_same_call() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let copies: std::vec::Vec<Registration> = (0..3u8)
        .map(|k| registration_at_fee(4, 2, 0x60 + k, (3 + u64::from(k)) * TEST_REGISTRATION_FEE))
        .collect();
    for reg in &copies {
        assert_eq!(submit(&mut bc, reg.as_bytes()), O::AcceptedToMempool);
    }
    let valid = one(F + 5, 4, 1);
    assert_eq!(submit(&mut bc, valid.as_bytes()), O::AcceptedToMempool);
    let theirs = registration_tx(4, 0, 2, 0x52);
    let b5 = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_registration(&theirs).ok().expect("registration");
        }),
    );
    assert_eq!(
        addendum(receive(&mut bc, &b5)),
        Some(hash_of(valid.as_bytes())),
        "the valid one, in this call"
    );
    for reg in &copies {
        assert!(
            in_pool(&bc, reg.as_bytes())
                && !bc
                    .mempool
                    .eligible_iter()
                    .any(|tx| tx.as_bytes() == reg.as_bytes()),
            "every refused copy kept, Deferred"
        );
    }
}

/// DEC-374 — after a switch clears every verified bit, an ordinary entry FR13
/// chooses is verified by its dry-run once, and that report is kept: the
/// block that includes it verifies nothing more.
#[test]
fn the_chosen_candidates_verification_is_kept() {
    use crate::approval::test_seams::counted;
    let (mut bc, mint) = faulty_utxo_genesis();
    let o5 = o5_of(&bc, &mint);
    assert_eq!(receive(&mut bc, &o5), ReceiveBlockOutcome::AcceptedSilently);
    let better = one(10 * F, 4, 2);
    assert_eq!(submit(&mut bc, better.as_bytes()), O::AcceptedToMempool);
    assert!(bc.mempool.verified_by_hash(&hash_of(better.as_bytes())));

    let n5 = n5_of(&mint);
    assert_eq!(
        addendum(receive(&mut bc, &n5)),
        Some(hash_of(better.as_bytes())),
        "the switch to n5 cleared its bit; FR13 chose it"
    );
    assert!(
        bc.mempool.verified_by_hash(&hash_of(better.as_bytes())),
        "the dry-run's verification is kept"
    );

    let n6 = real_on(
        &bc,
        &tx_block(6, n5.view().hash(), 0, |b| {
            b.add_node_transfer(&better).ok().expect("transfer");
        }),
        0,
        1,
    );
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert!(accepted(&receive(&mut bc, &n6)));
    assert_eq!(head_of(&bc).0, 6);
    assert_eq!(
        counted(&TX_SIGNATURE_VERIFICATIONS) - before,
        0,
        "verified once on this ancestry"
    );
}
