//! Story 10.5 — the FR55 local transaction-creation surface: the answers of
//! [`Blockchain::submit_local_transaction`] beside FR14's for the same bytes
//! and state (DEC-604), and what each says about the mempool. The answer of a
//! node that leaves Ready inside the call (DEC-619) is tested in
//! `head_mark.rs`, beside the other releases of a corrupt slot.

use super::creation::{INTERVAL, at, creator_chain, pay, tick, two_transfer_percent};
use super::intake::transfer_by;
use super::mempool_drive::{is_deferred, is_verified};
use super::schedule::ID22;
use super::*;
use LocalRejectReason as R;
use LocalTransactionOutcome::{Created, Held, Rejected};
use ReceiveTransactionOutcome as O;
use moonblokz_chain_types::NODE_TRANSFER_SIZE;
use rand_xoshiro::rand_core::RngCore;
use std::vec::Vec;

fn view_of(bytes: &[u8]) -> TransactionView<'_> {
    TransactionView::from_bytes(bytes).expect("a transaction")
}

fn local<S: StorageTrait>(bc: &mut Chain16<S>, bytes: &[u8]) -> LocalTransactionOutcome {
    bc.submit_local_transaction(view_of(bytes), 0).0
}

/// Every mempool entry in order, with its Deferred and its verified mark.
fn pool<S: StorageTrait>(bc: &Chain16<S>) -> Vec<(Vec<u8>, bool, bool)> {
    bc.mempool
        .entries_iter()
        .map(|entry| {
            let bytes = entry.as_bytes();
            let marks = (is_deferred(bc, bytes), is_verified(bc, bytes));
            (bytes.to_vec(), marks.0, marks.1)
        })
        .collect()
}

/// Node #1's transfer to node #0, not the local node's own.
fn foreign(comment: u64) -> NodeTransfer {
    transfer_by(1, NODE_ONE_KEY, 0, 1, 4, TEST_TRANSFER_FEE, 0, comment)
}

/// Node #0's transfer to node #1: the local node's own.
fn own(comment: u64) -> NodeTransfer {
    transfer_by(0, 1, 1, 1, 4, TEST_TRANSFER_FEE, 1, comment)
}

/// AC1.3 — outside Ready nothing is judged and nothing is added.
#[test]
fn outside_ready_nothing_is_added() {
    let (mut bc, _) = faulty_utxo_genesis();
    let tx = own(1);
    for phase in [LifecyclePhase::Collecting, LifecyclePhase::Processing] {
        bc.lifecycle_phase = phase;
        assert_eq!(local(&mut bc, tx.as_bytes()), Rejected(R::NotReady));
        assert_eq!(bc.mempool.entry_count(), 0);
    }
    bc.lifecycle_phase = LifecyclePhase::Ready;
    assert_eq!(local(&mut bc, tx.as_bytes()), Created);
}

/// AC2 — both entrances judge alike: for the same bytes on the same state the
/// outcomes correspond, and the mempool and the pending deadline are the same.
/// Blocks #5 and #6 confirmed one transaction of each type.
#[test]
fn each_answer_corresponds_to_the_radio_one() {
    let confirmed = (
        own(1),
        registration_tx(4, 0, 2, 0x32),
        utxo_tx(5, &[(4, 0, 60 + CX_FEE)], None, &[Err((1, 60))]),
    );
    let node = || {
        let (mut bc, mint) = faulty_utxo_genesis();
        let b5 = tx_block(5, mint.view().hash(), 0, |b| {
            b.add_node_transfer(&confirmed.0).ok().expect("transfer");
            b.add_complex_transaction(&confirmed.2).ok().expect("spend");
        });
        let b5 = by_top(&bc, &b5);
        assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
        let b6 = tx_block(6, b5.view().hash(), 0, |b| {
            b.add_registration(&confirmed.1).ok().expect("registration");
        });
        let b6 = by_top(&bc, &b6);
        assert_eq!(receive(&mut bc, &b6), ReceiveBlockOutcome::AcceptedSilently);
        bc
    };
    let (mut radio, mut app) = (node(), node());

    let transfer = |fee, vote, comment| transfer_by(0, 1, 1, 5, 5, fee, vote, comment);
    let good = transfer(TEST_TRANSFER_FEE, 1, 2);
    let registration = registration_tx(5, 0, 3, 0x33);
    let spend = utxo_tx_vote(1, 6, &[], Some((0, 5 + CX_FEE)), &[Err((1, 5))]);
    let unknown_vote = transfer(TEST_TRANSFER_FEE, 7, 3);
    let later_slot = registration_tx(5, 0, 5, 0x35);
    let future_spend = utxo_tx(8, &[(7, 0, 60 + CX_FEE)], None, &[Err((1, 60))]);
    let self_vote = transfer(TEST_TRANSFER_FEE, 0, 4);
    let cheap = transfer(TEST_TRANSFER_FEE - 1, 1, 5);
    let mispriced = registration_tx_priced(5, 0, 3, 0x36, 99, 1);
    let overspend = utxo_tx_vote(1, 6, &[], Some((0, 5)), &[Err((1, 6))]);

    let invalid = || Rejected(R::Invalid);
    let confirmed_already = || Rejected(R::AlreadyConfirmed);
    let duplicate = || Rejected(R::DuplicateInMempool);
    let cases: Vec<(&str, &[u8], O, LocalTransactionOutcome)> = std::vec![
        ("transfer", good.as_bytes(), O::AcceptedToMempool, Created),
        (
            "registration",
            registration.as_bytes(),
            O::AcceptedToMempool,
            Created
        ),
        ("complex", spend.as_bytes(), O::AcceptedToMempool, Created),
        ("unknown vote", unknown_vote.as_bytes(), O::Deferred, Held),
        ("later slot", later_slot.as_bytes(), O::Deferred, Held),
        ("future output", future_spend.as_bytes(), O::Deferred, Held),
        (
            "transfer again",
            good.as_bytes(),
            O::DuplicateInMempool,
            duplicate()
        ),
        (
            "registration again",
            registration.as_bytes(),
            O::DuplicateInMempool,
            duplicate()
        ),
        (
            "complex again",
            spend.as_bytes(),
            O::DuplicateInMempool,
            duplicate()
        ),
        (
            "held again",
            later_slot.as_bytes(),
            O::DuplicateInMempool,
            duplicate()
        ),
        (
            "confirmed transfer",
            confirmed.0.as_bytes(),
            O::AlreadyConfirmed,
            confirmed_already()
        ),
        (
            "confirmed registration",
            confirmed.1.as_bytes(),
            O::AlreadyConfirmed,
            confirmed_already()
        ),
        (
            "confirmed complex",
            confirmed.2.as_bytes(),
            O::AlreadyConfirmed,
            confirmed_already()
        ),
        ("self-vote", self_vote.as_bytes(), O::Rejected, invalid()),
        ("fee too low", cheap.as_bytes(), O::Rejected, invalid()),
        ("wrong price", mispriced.as_bytes(), O::Rejected, invalid()),
        ("overspend", overspend.as_bytes(), O::Rejected, invalid()),
    ];
    for (case, bytes, on_radio, on_app) in cases {
        let added = matches!(on_app, Created | Held);
        let before = app.mempool.entry_count();
        let (heard, after_radio) = radio.receive_transaction(view_of(bytes), 7);
        let (told, after_app) = app.submit_local_transaction(view_of(bytes), 7);
        assert_eq!((heard, told), (on_radio, on_app), "{case}");
        assert_eq!(at(after_radio), at(after_app), "{case}: the deadline");
        assert_eq!(pool(&radio), pool(&app), "{case}");
        assert_eq!(app.mempool.entry_count() - before, u16::from(added));
    }
}

/// AC1.4, AC3.1 — a created transaction moves the creation instant as one from
/// the radio does, every later answer carries that instant, and the exact
/// bytes, the vote included, are in the next block.
#[test]
fn a_created_transaction_is_in_the_next_block() {
    let (_, mut bc, _) = creator_chain(1, two_transfer_percent());
    let (first, second) = (pay(10, TEST_TRANSFER_FEE, 1), pay(11, TEST_TRANSFER_FEE, 2));
    let forged = transfer_by(0, 2, 1, 5, 5, TEST_TRANSFER_FEE, 1, 0);
    for (tx, told, due) in [
        (&first, Created, INTERVAL),
        (&first, Rejected(R::DuplicateInMempool), INTERVAL),
        (&forged, Rejected(R::Invalid), INTERVAL),
        (&second, Created, 9),
    ] {
        let (outcome, next) = bc.submit_local_transaction(view_of(tx.as_bytes()), 9);
        assert_eq!((outcome, at(next)), (told, Some(due)));
    }
    let block = tick(&mut bc, 9).0.expect("due at the fill threshold");
    let view = block.view();
    let mut included: Vec<_> = view
        .transactions()
        .expect("a transaction block")
        .iter()
        .map(|tx| tx.as_bytes().to_vec())
        .collect();
    let mut sent = std::vec![first.as_bytes().to_vec(), second.as_bytes().to_vec()];
    included.sort();
    sent.sort();
    assert_eq!(included, sent);
}

/// AC3.2 — a held transaction waits in the mempool under its Deferred mark,
/// becomes ordinary when the missing node is registered, without another call,
/// and the state query says `InMempool` before and after.
#[test]
fn a_held_transaction_becomes_ordinary_by_itself() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let waiting = transfer_by(0, 1, 1, 5, 4, TEST_TRANSFER_FEE, 2, 0);
    let bytes = waiting.as_bytes();
    assert_eq!(local(&mut bc, bytes), Held);
    assert_eq!(pool(&bc), [(bytes.to_vec(), true, true)]);
    let state = bc.query_transaction_state(&view_of(bytes));
    assert_eq!(state, Ok(TransactionState::InMempool));

    let registration = registration_tx(4, 0, 2, 0x32);
    let b5 = tx_block(5, mint.view().hash(), 0, |b| {
        b.add_registration(&registration)
            .ok()
            .expect("registration");
    });
    let b5 = by_top(&bc, &b5);
    receive(&mut bc, &b5);
    assert_eq!(head_of(&bc).0, 5);
    assert_eq!(pool(&bc), [(bytes.to_vec(), false, true)]);
    let state = bc.query_transaction_state(&view_of(bytes));
    assert_eq!(state, Ok(TransactionState::InMempool));
}

/// A node whose mempool is full of node #1's transfers.
fn full_node(seed: u64) -> Chain16<UtxoStorage> {
    let (mut bc, _) = faulty_utxo_genesis_seeded(seed);
    for comment in 0.. {
        let before = bc.mempool.entry_count();
        let outcome = local(&mut bc, foreign(1_000 + comment).as_bytes());
        if bc.mempool.entry_count() == before {
            assert!(matches!(outcome, Created | Rejected(R::MempoolFull)));
            return bc;
        }
        assert_eq!(outcome, Created);
    }
    unreachable!()
}

/// AC3.4 — at a full mempool a transaction that is not the local node's own
/// can be refused, with a reason of its own, and is taken once there is room;
/// the radio calls the same refusal `Rejected`. An own one is always admitted.
#[test]
fn only_a_foreign_transaction_meets_a_full_mempool() {
    let (tx, mine) = (foreign(1), own(1));
    let mut refused = 0;
    for seed in 0..60 {
        let (mut app, mut radio) = (full_node(seed), full_node(seed));
        assert_eq!(pool(&app), pool(&radio), "the same node twice");
        let told = local(&mut app, tx.as_bytes());
        let heard = radio.receive_transaction(view_of(tx.as_bytes()), 0).0;
        assert_eq!(pool(&app), pool(&radio));
        if told == Rejected(R::MempoolFull) {
            refused += 1;
            assert_eq!(heard, O::Rejected);
            let first = pool(&app)[0].0.clone();
            app.mempool.remove_where(|entry| entry.as_bytes() == first);
            assert_eq!(local(&mut app, tx.as_bytes()), Created);
        } else {
            assert_eq!((told, heard), (Created, O::AcceptedToMempool));
        }
        assert_eq!(local(&mut full_node(seed), mine.as_bytes()), Created);
    }
    assert!(refused > 0, "no seed drew the arrival");
}

/// AC1.4 — the call is a root: a held transaction of the local node's own
/// takes an ordinary entry's place, which brings the content below the fill
/// threshold; an elapsed request instant is cancelled at the start and a new
/// one drawn, instead of a request at once.
#[test]
fn a_call_that_takes_the_content_below_the_threshold_schedules_a_request() {
    let full = 16.min(MAX_BLOCK_SIZE / NODE_TRANSFER_SIZE);
    let percent = ((2 + full * NODE_TRANSFER_SIZE) * 100 / 2015) as u8;
    let mut builder = window_config_builder(16);
    builder
        .add_literal(parameter::BLOCK_FILL_THRESHOLD_PERCENT, &[percent])
        .ok()
        .expect("ID 20");
    let (mut bc, _) = faulty_utxo_genesis_with(0, builder);
    for comment in 0..full as u64 {
        assert_eq!(local(&mut bc, foreign(comment).as_bytes()), Created);
    }
    assert!(!bc.replenishment_below(), "precondition: filled");
    let now = 10 * ID22;
    bc.replenishment_at = ID22;
    let drawn = bc.replenishment_jitter.clone().next_u64() % (ID22 + 1);
    let waiting = transfer_by(0, 1, 1, 1, 4, TEST_TRANSFER_FEE, 7, 0);
    let outcome = bc
        .submit_local_transaction(view_of(waiting.as_bytes()), now)
        .0;
    assert_eq!(outcome, Held);
    assert!(bc.replenishment_below(), "one ordinary entry less");
    assert_eq!(bc.replenishment_at, now + drawn);
}

/// AC5 — the same seed and calls give the same answers and the same mempool,
/// whatever the clock reads; another seed evicts others.
#[test]
fn the_answers_replay_from_the_seed() {
    let run = |seed, now| {
        let mut bc = full_node(seed);
        let told: Vec<_> = (0..12)
            .map(|k| {
                bc.submit_local_transaction(view_of(foreign(k).as_bytes()), now)
                    .0
            })
            .collect();
        (told, pool(&bc))
    };
    assert_eq!(run(3, 0), run(3, 9_999_999));
    assert_ne!(run(3, 0).1, run(4, 0).1);
}
