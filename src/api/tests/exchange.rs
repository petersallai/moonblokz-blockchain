//! Story 10.4 — the FR43 responder (DEC-189, DEC-602, DEC-603) and the two
//! sides of the exchange together (DEC-617).

use super::super::exchange::ANSWER_SLOTS;
use super::intake::transfer_by;
use super::mempool_drive::{hash_of, in_pool, is_deferred, is_verified, submit};
use super::redissemination::{one, own, registration_at_fee};
use super::schedule::crc32_ieee;
use super::*;
use ReplenishmentRequestOutcome::{NotReady, Nothing, SendTransaction};
use rand_xoshiro::rand_core::RngCore;
use std::vec::Vec;

type O = ReceiveTransactionOutcome;
const F: u32 = TEST_TRANSFER_FEE;
const ID22: u64 = 500_000;
/// Enough draws that a candidate with a chance of a third is missed with a
/// probability below 1e-7; the draws are seeded, so a run never varies.
const DRAWS: u32 = 40;

fn crc(bytes: &[u8]) -> u32 {
    crc32_ieee(&hash_of(bytes))
}

fn instant(next: NextCall) -> Option<u64> {
    match next {
        NextCall::At(at) => Some(at),
        NextCall::Idle => None,
    }
}

/// The earliest pending deadline at `now`, settled again (the end of a root is
/// idempotent).
fn pending<S: StorageTrait>(bc: &mut Chain16<S>, now: u64) -> Option<u64> {
    let before = bc.begin_call(now);
    instant(bc.settle_call(
        before,
        now,
        super::super::creation::Creation::Open,
        false,
        None,
    ))
}

/// One request of `requester` naming `known`, at `now`.
pub(super) fn ask<S: StorageTrait>(
    bc: &mut Chain16<S>,
    requester: u32,
    known: &[u32],
    now: u64,
) -> ReplenishmentRequestOutcome {
    bc.receive_replenishment_request(requester, known, now).0
}

/// The answers to [`DRAWS`] requests naming `known`, each by a requester of
/// its own (so the limit never applies), every one an answer.
fn draws<S: StorageTrait>(bc: &mut Chain16<S>, known: &[u32]) -> Vec<[u8; 32]> {
    (0..DRAWS)
        .map(|k| match ask(bc, 1_000 + k, known, 0) {
            SendTransaction(hash) => hash,
            other => panic!("request {k}: {other:?}"),
        })
        .collect()
}

/// Asserts that `answers` hold every one of `expected`, and nothing else.
fn exactly(answers: &[[u8; 32]], expected: &[&[u8]]) {
    let expected: Vec<[u8; 32]> = expected.iter().map(|bytes| hash_of(bytes)).collect();
    for (k, hash) in expected.iter().enumerate() {
        assert!(answers.contains(hash), "candidate {k} is never drawn");
    }
    for hash in answers {
        assert!(expected.contains(hash), "another transaction was drawn");
    }
}

/// The chain at #4 whose pool holds `txs`, admitted by FR14.
fn node_with(txs: &[&[u8]]) -> Chain16<UtxoStorage> {
    let (mut bc, _) = faulty_utxo_genesis();
    submit_all(&mut bc, txs);
    bc
}

fn submit_all<S: StorageTrait>(bc: &mut Chain16<S>, txs: &[&[u8]]) {
    for (k, bytes) in txs.iter().enumerate() {
        assert_eq!(submit(bc, bytes), O::AcceptedToMempool, "transaction {k}");
    }
}

/// Puts `bytes` into the pool with the fee `fee`.
fn put_paid<S: StorageTrait>(bc: &mut Chain16<S>, bytes: &[u8], fee: u64, deferred: bool) {
    let tx = TransactionView::from_bytes(bytes).expect("a transaction");
    assert!(matches!(
        bc.mempool.try_add(tx, fee, deferred, false, false),
        AddResult::Admitted
    ));
}

/// A node whose pool holds two registrations of node id 2 at three times the
/// minimum rate, ordinary and invalid: the block #5 filled that slot, and at
/// four times the rate it was no FR13 trigger for them.
fn with_invalidated(
    builder: ChainConfigPayloadBuilder,
) -> (Chain16<UtxoStorage>, [Registration; 2]) {
    let (mut bc, mint) = faulty_utxo_genesis_with(0, builder);
    let copies = [0x60, 0x61].map(|key| registration_at_fee(4, 2, key, 3 * TEST_REGISTRATION_FEE));
    submit_all(&mut bc, &[copies[0].as_bytes(), copies[1].as_bytes()]);
    let theirs = registration_at_fee(4, 2, 0x52, 4 * TEST_REGISTRATION_FEE);
    let b5 = by_top(
        &bc,
        &tx_block(5, mint.view().hash(), 0, |b| {
            b.add_registration(&theirs).ok().expect("registration");
        }),
    );
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
    for copy in &copies {
        assert!(in_pool(&bc, copy.as_bytes()) && !is_deferred(&bc, copy.as_bytes()));
    }
    (bc, copies)
}

// --- AC1: the contract -------------------------------------------------------------

/// AC1.3 — outside Ready there is no answer, no draw and no record: the same
/// requester is served at the same instant once the node is Ready.
#[test]
fn nothing_is_answered_outside_ready() {
    let tx = one(2 * F, 4, 1);
    let mut bc = node_with(&[tx.as_bytes()]);
    let stream = bc.exchange.clone();
    for phase in [LifecyclePhase::Collecting, LifecyclePhase::Processing] {
        bc.lifecycle_phase = phase;
        assert_eq!(ask(&mut bc, 3, &[], 0), NotReady);
    }
    assert!(bc.exchange == stream);
    bc.lifecycle_phase = LifecyclePhase::Ready;
    assert_eq!(
        ask(&mut bc, 3, &[], 0),
        SendTransaction(hash_of(tx.as_bytes()))
    );
}

/// AC1.2 — the bytes of the answer are read by its hash.
#[test]
fn the_answer_is_read_by_its_hash() {
    let tx = one(2 * F, 4, 1);
    let mut bc = node_with(&[tx.as_bytes()]);
    let SendTransaction(hash) = ask(&mut bc, 3, &[], 0) else {
        panic!("an answer");
    };
    let read = bc.mempool_transaction(&hash).expect("held");
    assert_eq!(read.as_bytes(), tx.as_bytes());
}

/// AC1.4 — the call is a root: when its dry-runs take the content below the
/// threshold, it schedules the node's own request and returns the instant.
#[test]
fn a_call_that_empties_the_content_schedules_a_request() {
    let mut builder = window_config_builder(16);
    builder
        .add_literal(parameter::BLOCK_FILL_THRESHOLD_PERCENT, &[5])
        .ok()
        .expect("ID 20");
    let (mut bc, copies) = with_invalidated(builder);
    assert!(!bc.replenishment_below(), "precondition: filled");
    // An instant kept through the excursion above the threshold, elapsed by
    // now: the root's start cancels it, so a new jitter is drawn.
    bc.replenishment_at = ID22;
    let now = 10 * ID22;
    let mut jitter = bc.replenishment_jitter.clone();
    let drawn = jitter.next_u64() % (ID22 + 1);
    let (outcome, next) = bc.receive_replenishment_request(3, &[], now);
    assert_eq!(outcome, Nothing);
    for copy in &copies {
        assert!(is_deferred(&bc, copy.as_bytes()));
    }
    assert_eq!(bc.replenishment_at, now + drawn);
    let next = instant(next);
    assert_eq!(next, pending(&mut bc, now));
    assert!(next.is_some_and(|at| at <= now + drawn));
}

/// AC1.4 — the pending deadlines come back with an answer and with `NotReady`
/// too: with an answer the node's own request, in Collecting the parent
/// recovery.
#[test]
fn every_outcome_carries_the_pending_deadlines() {
    let tx = one(2 * F, 4, 1);
    let mut bc = node_with(&[tx.as_bytes()]);
    let (outcome, next) = bc.receive_replenishment_request(3, &[], 0);
    assert!(matches!(outcome, SendTransaction(_)));
    let next = instant(next);
    assert!(next.is_some());
    assert_eq!(next, pending(&mut bc, 0));

    let mut collecting = new_test_chain();
    let orphan = node_transfer_block(5, 3, 4, 7);
    let _ = collecting.receive_block(orphan.view(), 0);
    let (outcome, next) = collecting.receive_replenishment_request(3, &[], 0);
    assert_eq!(outcome, NotReady);
    let next = instant(next);
    assert!(next.is_some());
    assert_eq!(next, instant(collecting.next_parent_recovery_call()));
}

// --- AC2: the candidates -----------------------------------------------------------

/// AC2.3 — an empty pool has nothing; with an empty snapshot every candidate
/// is open; a snapshot that names them all leaves nothing.
#[test]
fn the_snapshot_decides_what_is_open() {
    let mut empty = node_with(&[]);
    assert_eq!(ask(&mut empty, 3, &[], 0), Nothing);
    let (a, b) = (one(2 * F, 4, 1), one(3 * F, 4, 2));
    let mut bc = node_with(&[a.as_bytes(), b.as_bytes()]);
    exactly(&draws(&mut bc, &[]), &[a.as_bytes(), b.as_bytes()]);
    let all = [crc(a.as_bytes()), crc(b.as_bytes())];
    assert_eq!(ask(&mut bc, 3, &all, 0), Nothing);
}

/// AC2.2, AC2.4 — a named entry is never returned; values this node does not
/// hold, repeated ones and the order change nothing.
#[test]
fn a_named_transaction_is_never_returned() {
    let (a, b, c) = (one(2 * F, 4, 1), one(3 * F, 4, 2), one(4 * F, 4, 3));
    let (ka, kb) = (crc(a.as_bytes()), crc(b.as_bytes()));
    for known in [
        &[ka, kb][..],
        &[kb, ka],
        &[ka, 1, kb, u32::MAX, 0],
        &[kb, kb, ka, ka],
    ] {
        let mut bc = node_with(&[a.as_bytes(), b.as_bytes(), c.as_bytes()]);
        exactly(&draws(&mut bc, known), &[c.as_bytes()]);
    }
}

/// AC2.1 — a Deferred entry is no candidate; the same transaction as an
/// ordinary entry is.
#[test]
fn a_deferred_entry_is_no_candidate() {
    let tx = one(2 * F, 4, 1);
    for (deferred, expected) in [
        (true, Nothing),
        (false, SendTransaction(hash_of(tx.as_bytes()))),
    ] {
        let mut bc = node_with(&[]);
        put_paid(&mut bc, tx.as_bytes(), u64::from(2 * F), deferred);
        assert_eq!(ask(&mut bc, 3, &[], 0), expected);
    }
}

/// AC2.1 — on the full `W = 6` window after #6, a transfer anchored at #0
/// has expired for #7 (`0 < 7 − 6`). It is not even judged: it stays an
/// ordinary entry. One anchored at #1 is drawn.
#[test]
fn an_expired_entry_is_no_candidate() {
    let (mut bc, b5) = full_w6_genesis();
    let b6 = snapshot_block(&bc, 6, b5.view().hash());
    assert_eq!(receive(&mut bc, &b6), ReceiveBlockOutcome::AcceptedSilently);
    let gone = transfer_by(0, 1, 0, 5, 0, F, 0, 0);
    put_paid(&mut bc, gone.as_bytes(), u64::from(F), false);
    assert_eq!(ask(&mut bc, 3, &[], 0), Nothing);
    assert!(!is_deferred(&bc, gone.as_bytes()), "not judged");
    let kept = transfer_by(0, 1, 0, 5, 1, F, 0, 0);
    put_paid(&mut bc, kept.as_bytes(), u64::from(F), false);
    exactly(&draws(&mut bc, &[]), &[kept.as_bytes()]);
}

/// AC2.1 — a transaction anchored at the next block's own sequence is not
/// even judged; the same one anchored at the head is drawn.
#[test]
fn a_reference_above_the_next_block_is_no_candidate() {
    let future = one(2 * F, 5, 1);
    let mut bc = node_with(&[]);
    assert_eq!(head_of(&bc).0, 4);
    put_paid(&mut bc, future.as_bytes(), u64::from(2 * F), false);
    assert_eq!(ask(&mut bc, 3, &[], 0), Nothing);
    assert!(!is_deferred(&bc, future.as_bytes()), "not judged");
    let present = one(2 * F, 4, 1);
    submit_all(&mut bc, &[present.as_bytes()]);
    exactly(&draws(&mut bc, &[]), &[present.as_bytes()]);
}

/// AC2.1 — before the clean slot #7 a registration FR14 admits is no
/// candidate, and is not judged; a clean transfer is one.
#[test]
fn an_unclean_entry_is_no_candidate_at_a_clean_slot() {
    let (mut g, mut l, blocks) = support_chain_on(1, local_storage(1), TEST_W, |_| {});
    support_to_clean_slot(&mut g, &mut l, &blocks[5]);
    let reg = super::creation::registration_by(0, 6, key_of(6), 3 * TEST_REGISTRATION_FEE);
    submit_all(&mut l, &[reg.as_bytes()]);
    assert_eq!(ask(&mut l, 3, &[], 0), Nothing);
    assert!(!is_deferred(&l, reg.as_bytes()));
    let clean = transfer_by(0, 1, 1, 10, 5, F, 1, 1);
    submit_all(&mut l, &[clean.as_bytes()]);
    exactly(&draws(&mut l, &[]), &[clean.as_bytes()]);
}

/// AC2.5 — no size test: the one candidate is returned although no block
/// holds it beside the transactions the snapshot names.
#[test]
fn a_candidate_that_would_not_fit_beside_the_snapshot_is_returned() {
    let mut known = Vec::new();
    let mut bc = node_with(&[]);
    let mut size = HEADER_SIZE + 2;
    for k in 0..7u8 {
        let reg = registration_at_fee(4, 2, 0x60 + k, TEST_REGISTRATION_FEE);
        if size - HEADER_SIZE + REGISTRATION_SIZE + NODE_TRANSFER_SIZE > MAX_BLOCK_SIZE {
            break;
        }
        submit_all(&mut bc, &[reg.as_bytes()]);
        size += REGISTRATION_SIZE;
        known.push(crc(reg.as_bytes()));
    }
    let mut last = None;
    for k in 0.. {
        if size - HEADER_SIZE + NODE_TRANSFER_SIZE > MAX_BLOCK_SIZE {
            break;
        }
        let tx = one(F, 4, k);
        submit_all(&mut bc, &[tx.as_bytes()]);
        size += NODE_TRANSFER_SIZE;
        known.push(crc(tx.as_bytes()));
        last = Some(tx);
    }
    assert!(size > MAX_BLOCK_SIZE, "precondition: more than one block");
    known.pop();
    let last = last.expect("a transfer");
    exactly(&draws(&mut bc, &known), &[last.as_bytes()]);
}

// --- AC3: the choice ---------------------------------------------------------------

/// AC3.2 — every candidate above the floor is drawn, and none at it or below.
#[test]
fn the_draw_is_among_those_above_the_floor() {
    let named = one(3 * F, 4, 1);
    let (below, equal) = (one(2 * F, 4, 2), one(3 * F, 4, 3));
    let (above, top) = (one(3 * F + 1, 4, 4), one(9 * F, 4, 5));
    let mut bc = node_with(&[
        named.as_bytes(),
        below.as_bytes(),
        equal.as_bytes(),
        above.as_bytes(),
        top.as_bytes(),
    ]);
    exactly(
        &draws(&mut bc, &[crc(named.as_bytes())]),
        &[above.as_bytes(), top.as_bytes()],
    );
}

/// AC3.1 — the floor is the lowest fee per byte, not the lowest fee: of the
/// named registration (rate 2) and transfer (one unit less, a higher rate)
/// the registration sets it, and a transfer just above rate 2 lies above it.
#[test]
fn the_floor_is_a_ratio_not_a_fee() {
    let fee = 2 * TEST_REGISTRATION_FEE;
    let reg = registration_at_fee(4, 2, 0x60, fee);
    let transfer = one(fee as u32 - 1, 4, 1);
    let (at, above) = (one(2 * F, 4, 2), one(2 * F + 1, 4, 3));
    assert!(
        fee - 1 > u64::from(2 * F + 1),
        "the transfer's rate is higher"
    );
    let mut bc = node_with(&[
        reg.as_bytes(),
        transfer.as_bytes(),
        at.as_bytes(),
        above.as_bytes(),
    ]);
    let known = [crc(transfer.as_bytes()), crc(reg.as_bytes())];
    exactly(&draws(&mut bc, &known), &[above.as_bytes()]);
}

/// AC3.1 (F4) — a named entry that is Deferred here counts for the floor: the
/// requester can include it.
#[test]
fn a_named_deferred_entry_sets_the_floor() {
    let named = one(4 * F, 4, 1);
    let (low, high) = (one(F, 4, 2), one(3 * F, 4, 3));
    let mut bc = node_with(&[named.as_bytes(), low.as_bytes(), high.as_bytes()]);
    let deferred = one(F, 4, 4);
    put_paid(&mut bc, deferred.as_bytes(), u64::from(F), true);
    let named = crc(named.as_bytes());
    exactly(
        &draws(&mut bc, &[named, crc(deferred.as_bytes())]),
        &[high.as_bytes()],
    );
    exactly(
        &draws(&mut bc, &[named]),
        &[low.as_bytes(), high.as_bytes()],
    );
}

/// AC3.3 — nothing lies above the floor (equal is not above): the draw is
/// among all candidates.
#[test]
fn without_one_above_the_floor_every_candidate_is_open() {
    let named = one(3 * F, 4, 1);
    let (low, equal) = (one(F, 4, 2), one(3 * F, 4, 3));
    let mut bc = node_with(&[named.as_bytes(), low.as_bytes(), equal.as_bytes()]);
    exactly(
        &draws(&mut bc, &[crc(named.as_bytes())]),
        &[low.as_bytes(), equal.as_bytes()],
    );
}

/// AC3.4 — the node's own transactions have no preference.
#[test]
fn own_transactions_are_not_preferred() {
    let (mine, theirs) = (own(2 * F, 4, 1), one(2 * F, 4, 2));
    let mut bc = node_with(&[mine.as_bytes(), theirs.as_bytes()]);
    exactly(&draws(&mut bc, &[]), &[mine.as_bytes(), theirs.as_bytes()]);
}

// --- AC4: the judgement before sending ---------------------------------------------

/// AC4.1, AC4.2 — an invalidated entry above the floor is marked Deferred and
/// gives way in the same call, to the valid one above the floor first, never
/// to the one at it.
#[test]
fn an_invalid_candidate_gives_way_to_a_valid_one_above_the_floor() {
    let (mut bc, copies) = with_invalidated(window_config_builder(16));
    let named = one(F, 4, 1);
    let (at, above) = (one(F, 4, 2), one(2 * F, 4, 3));
    submit_all(
        &mut bc,
        &[named.as_bytes(), at.as_bytes(), above.as_bytes()],
    );
    super::logging::listen();
    exactly(
        &draws(&mut bc, &[crc(named.as_bytes())]),
        &[above.as_bytes()],
    );
    assert!(super::logging::heard_of(" change=deferred cause="));
    for copy in &copies {
        assert!(in_pool(&bc, copy.as_bytes()), "kept");
        assert!(is_deferred(&bc, copy.as_bytes()), "drawn once, refused");
    }
}

/// AC4.2, AC5.2 — when every candidate is refused there is no answer, and no
/// wait: the requester is served as soon as a valid one arrives.
#[test]
fn only_invalid_candidates_give_nothing_and_start_no_wait() {
    let (mut bc, copies) = with_invalidated(window_config_builder(16));
    assert_eq!(ask(&mut bc, 3, &[], 0), Nothing);
    for copy in &copies {
        assert!(in_pool(&bc, copy.as_bytes()) && is_deferred(&bc, copy.as_bytes()));
    }
    let valid = one(F, 4, 1);
    submit_all(&mut bc, &[valid.as_bytes()]);
    assert_eq!(
        ask(&mut bc, 3, &[], 0),
        SendTransaction(hash_of(valid.as_bytes()))
    );
}

/// AC4.3 — the dry-run's verification of an entry whose bit a switch cleared
/// is kept: the next request verifies nothing.
#[test]
fn the_dry_runs_verification_is_kept() {
    let tx = one(2 * F, 4, 1);
    let mut bc = node_with(&[tx.as_bytes()]);
    bc.mempool.clear_verified();
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    let answer = SendTransaction(hash_of(tx.as_bytes()));
    assert_eq!(ask(&mut bc, 3, &[], 0), answer);
    assert!(is_verified(&bc, tx.as_bytes()));
    assert_eq!(counted(&TX_SIGNATURE_VERIFICATIONS) - before, 1);
    assert_eq!(ask(&mut bc, 4, &[], 0), answer);
    assert_eq!(counted(&TX_SIGNATURE_VERIFICATIONS) - before, 1);
}

// --- AC5: the rate limit -----------------------------------------------------------

/// AC5.1, AC5.3, AC5.7 — after an answer the same request waits exactly
/// ID 22, here a configured one; another requester's does not.
#[test]
fn a_requester_waits_the_interval_after_an_answer() {
    const WAIT: u64 = 7_000;
    let mut builder = window_config_builder(16);
    builder
        .add_literal(
            parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS,
            &(WAIT as u32).to_le_bytes(),
        )
        .ok()
        .expect("ID 22");
    let (mut bc, _) = faulty_utxo_genesis_with(0, builder);
    let tx = one(2 * F, 4, 1);
    submit_all(&mut bc, &[tx.as_bytes()]);
    let answer = || SendTransaction(hash_of(tx.as_bytes()));
    let t = 50;
    assert_eq!(ask(&mut bc, 3, &[], t), answer());
    assert_eq!(ask(&mut bc, 3, &[], t), Nothing);
    assert_eq!(ask(&mut bc, 4, &[], t), answer(), "another requester");
    assert_eq!(ask(&mut bc, 3, &[], t + WAIT - 1), Nothing);
    assert_eq!(ask(&mut bc, 3, &[], t + WAIT), answer(), "from then on");
    assert_eq!(ask(&mut bc, 3, &[], t + 2 * WAIT - 1), Nothing, "and again");
}

/// AC5.2 — a request with nothing to get starts no wait.
#[test]
fn nothing_to_get_starts_no_wait() {
    let mut bc = node_with(&[]);
    assert_eq!(ask(&mut bc, 3, &[], 0), Nothing);
    let tx = one(2 * F, 4, 1);
    submit_all(&mut bc, &[tx.as_bytes()]);
    assert_eq!(
        ask(&mut bc, 3, &[], 0),
        SendTransaction(hash_of(tx.as_bytes()))
    );
}

/// AC5.4 — 32 answers are remembered; the 33rd takes the oldest's place, and
/// the 34th the next one's.
#[test]
fn the_ring_forgets_the_oldest_answer_only() {
    assert_eq!(ANSWER_SLOTS, 32);
    let tx = one(2 * F, 4, 1);
    let mut bc = node_with(&[tx.as_bytes()]);
    let answer = || SendTransaction(hash_of(tx.as_bytes()));
    for id in 0..32 {
        assert_eq!(ask(&mut bc, id, &[], 0), answer(), "requester {id}");
    }
    for id in 0..32 {
        assert_eq!(ask(&mut bc, id, &[], 0), Nothing, "requester {id} waits");
    }
    assert_eq!(ask(&mut bc, 32, &[], 0), answer());
    for id in 1..=32 {
        assert_eq!(ask(&mut bc, id, &[], 0), Nothing, "requester {id} waits");
    }
    assert_eq!(ask(&mut bc, 0, &[], 0), answer(), "forgotten");
    for id in 2..=32 {
        assert_eq!(ask(&mut bc, id, &[], 0), Nothing, "requester {id} waits");
    }
    assert_eq!(ask(&mut bc, 1, &[], 0), answer(), "the next oldest");
}

/// AC5.5 — a request inside the wait draws nothing, so it judges nothing.
#[test]
fn a_refused_request_draws_nothing() {
    let (a, b) = (one(2 * F, 4, 1), one(3 * F, 4, 2));
    let mut bc = node_with(&[a.as_bytes(), b.as_bytes()]);
    assert!(matches!(ask(&mut bc, 3, &[], 0), SendTransaction(_)));
    let stream = bc.exchange.clone();
    assert_eq!(ask(&mut bc, 3, &[], 1), Nothing);
    assert!(bc.exchange == stream, "no draw");
}

/// DEC-618 — a request forged in node #7's name, asking for what node #7
/// holds, does not use up node #7's answer.
#[test]
fn a_forged_request_does_not_use_up_the_nodes_answer() {
    let (held, lacking) = (one(3 * F, 4, 1), one(2 * F, 4, 2));
    let mut bc = node_with(&[held.as_bytes(), lacking.as_bytes()]);
    let forged = [crc(lacking.as_bytes())];
    let real = [crc(held.as_bytes())];
    assert_eq!(
        ask(&mut bc, 7, &forged, 0),
        SendTransaction(hash_of(held.as_bytes())),
        "the forger's request sends what node #7 has"
    );
    assert_eq!(
        ask(&mut bc, 7, &real, 1),
        SendTransaction(hash_of(lacking.as_bytes())),
        "node #7 is served"
    );
    // The same request again waits, whoever sent it: what node #7 lacks has
    // just been sent.
    assert_eq!(ask(&mut bc, 7, &real, 2), Nothing);
    assert_eq!(ask(&mut bc, 7, &forged, 2), Nothing);
}

/// DEC-618 — the key covers the requester, every value of the snapshot, also
/// past the first hash, its length and its order; and the node's salt.
#[test]
fn the_request_key_covers_the_whole_request() {
    let bc = node_with(&[]);
    let key = |requester: u32, known: &[u32]| bc.recent_answers.key(requester, known);
    let long: Vec<u32> = (0..60).collect();
    let base = key(7, &long);
    assert_eq!(base, key(7, &long));
    assert_ne!(base, key(8, &long), "the requester");
    for k in [0, 23, 24, 47, 48, 59] {
        let mut other = long.clone();
        other[k] ^= 1 << 31;
        assert_ne!(base, key(7, &other), "value {k}");
    }
    for len in [0, 24, 48, 59] {
        assert_ne!(base, key(7, &long[..len]), "length {len}");
    }
    assert_ne!(key(7, &[]), key(7, &[0]), "none and a zero");
    assert_ne!(key(7, &[1]), key(7, &[1, 0]), "a zero at the end");
    assert_ne!(key(7, &[1, 2]), key(7, &[2, 1]), "the order");
    let (other, _) = faulty_utxo_genesis_seeded(1);
    assert_ne!(base, other.recent_answers.key(7, &long), "the salt");
}

/// AC5 (FR59) — the waits survive a re-entry to Collecting: they are instants,
/// not chain state.
#[test]
fn the_waits_survive_a_re_entry() {
    let tx = one(2 * F, 4, 1);
    let mut bc = node_with(&[tx.as_bytes()]);
    assert!(matches!(ask(&mut bc, 3, &[], 0), SendTransaction(_)));
    let _ = bc.reenter_collecting();
    assert!(bc.is_ready(), "precondition: Ready again");
    if !in_pool(&bc, tx.as_bytes()) {
        submit_all(&mut bc, &[tx.as_bytes()]);
    }
    assert_eq!(ask(&mut bc, 3, &[], 1), Nothing, "still waits");
    assert!(matches!(ask(&mut bc, 4, &[], 1), SendTransaction(_)));
}

/// DEC-617 — the real schedule of a requester against the real wait of a
/// responder: every request is answered although each one spends another time
/// on the radio, up to a tenth of ID 22, and the snapshot never changes.
#[test]
fn the_request_schedule_never_meets_the_wait() {
    let tx = one(2 * F, 4, 1);
    let mut responder = node_with(&[tx.as_bytes()]);
    let mut requester = node_with(&[]);
    let _ = requester.on_tick(0);
    for (k, delay) in [ID22 / 10, 0, ID22 / 20, 0, ID22 / 10, 0]
        .into_iter()
        .enumerate()
    {
        let at = requester.replenishment_at;
        assert_eq!(
            requester.on_tick(at).0,
            TickOutcome::SendMempoolReplenishmentRequest,
            "request {k}"
        );
        assert_eq!(
            ask(&mut responder, 1, &[], at + delay),
            SendTransaction(hash_of(tx.as_bytes())),
            "request {k}"
        );
    }
}

/// AC5.6 (DEC-617) — requests a full period apart, each delayed on its way by
/// up to a tenth of ID 22, are all answered: the latest one followed by the
/// earliest one included.
#[test]
fn an_honest_requester_is_always_answered() {
    let tx = one(2 * F, 4, 1);
    let mut bc = node_with(&[tx.as_bytes()]);
    for (k, delay) in [0, ID22 / 10, 0, 17, ID22 / 10, ID22 / 20]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            ask(&mut bc, 3, &[], k as u64 * 2 * ID22 + delay),
            SendTransaction(hash_of(tx.as_bytes())),
            "request {k}"
        );
    }
}

// --- AC6: the stream ---------------------------------------------------------------

/// AC6.2 (FR63) — the same seed gives the same answers, another seed others.
#[test]
fn the_choice_replays_from_the_seed() {
    let txs: Vec<NodeTransfer> = (0..4).map(|k| one(2 * F, 4, k)).collect();
    let answers = |seed: u64| {
        let (mut bc, _) = faulty_utxo_genesis_seeded(seed);
        for tx in &txs {
            submit_all(&mut bc, &[tx.as_bytes()]);
        }
        draws(&mut bc, &[])
    };
    assert_eq!(answers(0), answers(0));
    assert_ne!(answers(0), answers(1));
}

/// AC6.1, AC6.3 — the stream moves only when there is a candidate, once per
/// draw, and the other streams never do.
#[test]
fn the_stream_moves_alone_and_only_for_a_candidate() {
    let tx = one(2 * F, 4, 1);
    let mut bc = node_with(&[tx.as_bytes()]);
    let (mut expected, others) = (
        bc.exchange.clone(),
        (bc.redissemination.clone(), bc.replenishment_jitter.clone()),
    );
    assert_eq!(ask(&mut bc, 3, &[crc(tx.as_bytes())], 0), Nothing);
    assert!(bc.exchange == expected, "no candidate, no draw");
    assert!(matches!(ask(&mut bc, 3, &[], 0), SendTransaction(_)));
    let _ = expected.next_u64();
    assert!(bc.exchange == expected, "one draw");
    assert!(others == (bc.redissemination.clone(), bc.replenishment_jitter.clone()));
}

/// AC6.3 — one draw for each entry drawn: two refused ones are two draws; the
/// fallback below the floor is one draw, not two.
#[test]
fn every_choice_is_one_draw() {
    let (mut bc, _) = with_invalidated(window_config_builder(16));
    let mut expected = bc.exchange.clone();
    assert_eq!(ask(&mut bc, 3, &[], 0), Nothing);
    let _ = (expected.next_u64(), expected.next_u64());
    assert!(bc.exchange == expected, "two refused");

    let (named, low) = (one(3 * F, 4, 1), one(F, 4, 2));
    let mut bc = node_with(&[named.as_bytes(), low.as_bytes()]);
    let mut expected = bc.exchange.clone();
    assert!(matches!(
        ask(&mut bc, 3, &[crc(named.as_bytes())], 0),
        SendTransaction(_)
    ));
    let _ = expected.next_u64();
    assert!(bc.exchange == expected, "the fallback");
}

// --- The two sides together --------------------------------------------------------

/// One node's snapshot is the other's request: every answer brings the
/// requester a transaction it lacks, until it holds them all.
#[test]
fn a_requester_catches_up_answer_by_answer() {
    let txs: Vec<NodeTransfer> = (0..4u32)
        .map(|k| one((k + 1) * F, 4, u64::from(k)))
        .collect();
    let mut responder = node_with(&[]);
    for tx in &txs {
        submit_all(&mut responder, &[tx.as_bytes()]);
    }
    let mut requester = node_with(&[txs[1].as_bytes()]);
    let mut now = 0;
    for held in 1..=txs.len() {
        let mut out = [0u32; REPLENISHMENT_SNAPSHOT_MAX];
        let n = requester.replenishment_snapshot(&mut out);
        assert_eq!(n, held);
        match ask(&mut responder, 1, &out[..n], now) {
            SendTransaction(hash) => {
                let bytes = responder
                    .mempool_transaction(&hash)
                    .expect("held")
                    .as_bytes()
                    .to_vec();
                assert_eq!(submit(&mut requester, &bytes), O::AcceptedToMempool);
            }
            outcome => assert_eq!((outcome, held), (Nothing, txs.len())),
        }
        now += 2 * ID22;
    }
    for tx in &txs {
        assert!(in_pool(&requester, tx.as_bytes()));
    }
}
