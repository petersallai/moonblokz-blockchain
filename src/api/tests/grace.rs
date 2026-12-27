//! Story 8.5 — the FR47 grace origin, schedule, admission and expiry tick
//! (DEC-488..492). The support chain: at its head #5 node #1 is the top of
//! the creator order and node #5 the second; the awaited position is 6.

use super::creation::{PARKED, creator_chain, pay, two_transfer_percent};
use super::*;
use crate::creator::{admitted, rank_of};

/// ID 1, ID 2 and ID 31 at their defaults (DEC-411).
pub(super) const I: u64 = 900_000;
pub(super) const W2: u64 = 240_000;
const S31: u64 = 900_000;
const F: u32 = TEST_TRANSFER_FEE;

/// The grace tests' clock: the head #5 accepted at 0 — `t_accept = 0` and
/// the origin its restart left there, `0 + ID 1`, unarmed — with the
/// replenishment request parked.
fn accepted_at_zero<S: StorageTrait>(bc: &mut Chain16<S>) {
    bc.t_accept = 0;
    bc.replenishment_at = PARKED;
    bc.grace_base = I;
    bc.grace_state = GraceState::Unarmed;
    bc.grace_marker = 0;
}

/// The support chain on node `local`, ID 20 at its default, clocked.
pub(super) fn grace_chain(local: u32) -> (SupportChain, SupportChain, [Block; 6]) {
    grace_chain_at(local, 80)
}

/// [`grace_chain`] with ID 20 at `percent`.
fn grace_chain_at(local: u32, percent: u8) -> (SupportChain, SupportChain, [Block; 6]) {
    let (g, mut l, blocks) = creator_chain(local, percent);
    accepted_at_zero(&mut l);
    (g, l, blocks)
}

pub(super) fn submit_at<S: StorageTrait>(
    bc: &mut Chain16<S>,
    tx: &NodeTransfer,
    now: u64,
) -> NextCall {
    let view = TransactionView::from_bytes(tx.as_bytes()).expect("a transaction");
    let (outcome, next) = bc.receive_transaction(view, now);
    assert_eq!(outcome, ReceiveTransactionOutcome::AcceptedToMempool);
    next
}

fn origin<S: StorageTrait>(bc: &Chain16<S>) -> (GraceState, u64) {
    (bc.grace_state, bc.grace_base)
}

fn receive_at<S: StorageTrait>(
    bc: &mut Chain16<S>,
    block: &Block,
    now: u64,
) -> (ReceiveBlockOutcome, NextCall) {
    bc.receive_block(block.view(), now)
}

fn instant(next: NextCall) -> Option<u64> {
    match next {
        NextCall::At(at) => Some(at),
        NextCall::Idle => None,
    }
}

fn support_of(outcome: &TickOutcome) -> Option<&SupportMessage> {
    match outcome {
        TickOutcome::SendSupport(message) => Some(message),
        _ => None,
    }
}

/// The rank of `node` at the head of `bc`.
fn rank<S: StorageTrait>(bc: &Chain16<S>, node: u32) -> u32 {
    rank_of(&bc.vote_engine, node)
}

// --- AC1: the origin -----------------------------------------------------------

/// AC1 — a transaction before `t_accept + ID 1`: `t_exp = t_accept + ID 1`.
#[test]
fn an_early_transaction_arms_at_t_accept_plus_the_interval() {
    let (_, mut l, _) = grace_chain(2);
    assert_eq!(origin(&l), (GraceState::Unarmed, I));
    let next = submit_at(&mut l, &pay(10, F, 1), 10);
    assert_eq!(origin(&l), (GraceState::Armed, I));
    assert_eq!(l.rank_instant(1), Some(I + W2));
    assert_eq!(instant(next), Some(I + W2), "the registry's grace term");
}

/// AC1 — a transaction after `t_accept + ID 1`: `t_exp = t_first`.
#[test]
fn a_late_transaction_arms_at_its_arrival() {
    let (_, mut l, _) = grace_chain(2);
    submit_at(&mut l, &pay(10, F, 1), I + 500);
    assert_eq!(origin(&l), (GraceState::Armed, I + 500));
}

/// AC1 — the fill threshold reached before `t_accept + ID 1`: `t_exp =
/// t_fill`, the instant of the second transfer; M2.
#[test]
fn the_fill_threshold_reached_early_sets_t_exp() {
    let (_, mut l, _) = grace_chain_at(2, two_transfer_percent());
    submit_at(&mut l, &pay(10, F, 1), 10);
    assert_eq!(origin(&l), (GraceState::Armed, I), "one transfer: below");
    submit_at(&mut l, &pay(11, F, 2), 20);
    assert_eq!(origin(&l), (GraceState::Armed, 20), "t_fill");
}

/// AC1 / M1 — `max(t_accept + ID 1, t_first)`: an early transaction never
/// moves `t_exp` before `t_accept + ID 1`, and a later one never moves it.
#[test]
fn t_exp_is_the_later_of_the_interval_and_the_first_transaction() {
    let (_, mut l, _) = grace_chain(2);
    submit_at(&mut l, &pay(10, F, 1), I - 1);
    assert_eq!(origin(&l), (GraceState::Armed, I));
    submit_at(&mut l, &pay(11, F, 2), I + 7);
    assert_eq!(origin(&l), (GraceState::Armed, I), "armed once");
}

/// AC1 — an empty mempool schedules nothing: no origin, no grace term.
#[test]
fn an_empty_mempool_schedules_nothing() {
    let (_, mut l, _) = grace_chain(2);
    let (outcome, next) = l.on_tick(I + W2 + 10 * S31);
    assert_eq!(outcome, TickOutcome::Idle);
    assert_eq!(origin(&l).0, GraceState::Unarmed);
    assert_eq!(l.grace_term(), None);
    assert_eq!(instant(next), Some(PARKED));
    assert_eq!(l.grace_rank(u64::MAX), 0);
}

/// AC1 / AC2 — `d`'s acceptance moves `t_accept` and drains the mempool
/// (it includes the only transaction), but the anchor #5 holds: `t_exp`
/// is kept and the origin stays armed.
#[test]
fn a_mempool_drained_by_d_keeps_t_exp() {
    let (g, mut l, blocks) = grace_chain(3);
    let tx = pay(10, F, 1);
    submit_at(&mut l, &tx, 10);
    assert_eq!(origin(&l), (GraceState::Armed, I));
    let template = tx_block(6, blocks[5].view().hash(), 0, |b| {
        b.add_node_transfer(&tx).ok().expect("add");
    });
    let d = deviation_on(&g, &template, 5);
    let (outcome, _) = receive_at(&mut l, &d, I + 100);
    assert!(matches!(
        outcome,
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert_eq!(head_of(&l), (6, d.view().hash()));
    assert_eq!(l.mempool.entry_count(), 0, "drained by d");
    assert_eq!(l.t_accept, I + 100, "t_accept moved with the head");
    assert_eq!(origin(&l), (GraceState::Armed, I), "t_exp kept");
}

/// AC1 (D1, the withholding case) — a supporter that held no includable
/// transaction before `d` arrived stays unarmed and does not support `d`,
/// however late; the same node holding one supports it.
#[test]
fn a_supporter_without_an_includable_transaction_does_not_support() {
    let (g, mut l, blocks) = grace_chain(3);
    let x = deviation_after(&g, &blocks[5], 4, 1);
    let late = I + W2 + 100 * S31;
    let (outcome, _) = receive_at(&mut l, &x, late);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(origin(&l).0, GraceState::Unarmed);

    let (g, mut l, blocks) = grace_chain(3);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let x = deviation_after(&g, &blocks[5], 4, 1);
    let (outcome, _) = receive_at(&mut l, &x, late);
    assert!(matches!(
        outcome,
        ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
}

/// AC1 — the origin's state is one byte; with `grace_base` (`u64`) and the
/// marker (`u32`) the fields are 13 B, which AC14's pool delta measures.
#[test]
fn the_grace_state_is_one_byte() {
    assert_eq!(core::mem::size_of::<GraceState>(), 1);
}

// --- AC2: the schedule's lifetime --------------------------------------------

/// AC2 / M4 — `u`'s normal block at 6 moves the anchor to 6: the origin
/// restarts at its acceptance (`now + ID 1`, then the still-includable
/// transaction re-arms it at that instant).
#[test]
fn a_normal_block_at_p_restarts_the_origin() {
    let (g, mut l, blocks) = grace_chain(3);
    submit_at(&mut l, &pay(10, F, 1), 10);
    assert_eq!(origin(&l), (GraceState::Armed, I));
    let n = normal_after(&g, &blocks[5], 1, 3);
    let now = I + 50;
    let _ = receive_at(&mut l, &n, now);
    assert_eq!(head_of(&l), (6, n.view().hash()));
    assert_eq!(origin(&l), (GraceState::Armed, now + I));
    assert_eq!(l.grace_marker, 0);
}

/// AC2 / M3 — the head `p − 1` → `d` at `p` keeps the origin, and a
/// heavier sibling `d2` replacing `d1` (an FR22 switch at 6) keeps it too.
#[test]
fn d_and_a_sibling_switch_keep_the_origin() {
    let (g, mut l, blocks) = grace_chain(3);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let d1 = deviation_after(&g, &blocks[5], 2, 1);
    let _ = receive_at(&mut l, &d1, I + 10);
    assert_eq!(head_of(&l), (6, d1.view().hash()));
    assert_eq!(origin(&l), (GraceState::Armed, I));
    l.grace_marker = 3;
    let d2 = deviation_after(&g, &blocks[5], 5, 4);
    let _ = receive_at(&mut l, &d2, I + 20);
    assert_eq!(head_of(&l), (6, d2.view().hash()), "the heavier sibling");
    assert_eq!(origin(&l), (GraceState::Armed, I));
    assert_eq!(
        l.grace_marker, 0,
        "the head moved: the marker restarts (RD3)"
    );
}

/// Code review RD3 — a deviation held by FR9 pacing is a child of the head
/// the direct case cannot support: the tick at its rank's instant moves the
/// marker past it, reading nothing. Its release moves the head on the same
/// anchor, which restarts the marker, so the next tick supports it.
#[test]
fn a_released_candidate_is_supported_after_the_marker_passed_it() {
    let (g, mut l, blocks) = grace_chain(3);
    // No own creation (DEC-446): each tick reaches the support arm.
    l.crypto = Crypto::new([key_of(9); PRIVATE_KEY_SIZE])
        .ok()
        .expect("a key");
    submit_at(&mut l, &pay(10, F, 1), 10);
    assert_eq!(rank(&l, 5), 1, "precondition: #5 is second");
    let x = deviation_after(&g, &blocks[5], 5, 61);
    let (outcome, _) = receive_at(&mut l, &x, 20);
    assert!(
        matches!(outcome, ReceiveBlockOutcome::Deferred { .. }),
        "held: {outcome:?}"
    );
    // The fill threshold reached early: `t_exp` at 0, so rank 1 is due at
    // `ID 2`, before the release at `t_accept + ID 1`.
    l.grace_base = 0;
    let (outcome, _) = l.on_tick(W2);
    assert_eq!(support_of(&outcome), None, "held: not supportable");
    assert_eq!(l.grace_marker, 1, "moved past rank 1");
    let (outcome, _) = l.on_tick(I);
    assert!(
        matches!(outcome, TickOutcome::RelayReleasedBlock(_)),
        "{outcome:?}"
    );
    assert_eq!(head_of(&l), (6, x.view().hash()));
    assert_eq!(l.grace_marker, 0, "restarted by the head move");
    let (outcome, _) = l.on_tick(I);
    let message = support_of(&outcome).expect("supported once released");
    assert_eq!(message.deviation_block_hash, x.view().hash());
}

/// Code review RP5 — a re-entry into collecting disarms the schedule as a
/// not-Ready end does, so a return to Ready in the same root does not keep
/// the old origin.
#[test]
fn a_re_entry_disarms_the_schedule() {
    let (_, mut l, _) = grace_chain(3);
    submit_at(&mut l, &pay(10, F, 1), 10);
    l.grace_marker = 2;
    assert_eq!(origin(&l).0, GraceState::Armed);
    let _ = l.reenter_collecting();
    assert_eq!(origin(&l).0, GraceState::Unarmed);
    assert_eq!(l.grace_marker, 0);
}

// --- AC3: the step function and grace_admits ---------------------------------

/// AC3 / M5 — the expiry instants at the defaults: rank 1 at `t_exp + ID 2`,
/// rank 2 one step later, rank 3 two; each admitted exactly at its instant
/// and not 1 ms before.
#[test]
fn the_expiries_admit_one_rank_each_at_their_instants() {
    let (_, mut l, _) = grace_chain(2);
    super::logging::listen();
    submit_at(&mut l, &pay(10, F, 1), 10);
    super::logging::said(
        &["grace"],
        &[std::format!(
            "DEBUG grace state=starts seq=6 from={I} cause=candidate"
        )],
    );
    for (k, at) in [(1, I + W2), (2, I + W2 + S31), (3, I + W2 + 2 * S31)] {
        assert_eq!(l.rank_instant(k), Some(at));
        assert_eq!(l.grace_rank(at), k);
        assert_eq!(l.grace_rank(at - 1), k - 1);
    }
    assert_eq!(l.grace_rank(I), 0);
}

/// AC3 (DEC-411) — ID 2 = 0 and ID 31 = 0: every rank at the first
/// expiry, `t_exp` itself; ID 1 = 0: the restart's origin is its instant.
#[test]
fn zero_parameters_admit_every_rank_at_t_exp() {
    let (_, mut l, _) = support_chain_on(2, local_storage(2), TEST_W, |c| {
        for id in [
            parameter::GRACE_PERIOD_WINDOW_MS,
            parameter::GRACE_PERIOD_STEP_MS,
        ] {
            c.add_literal(id, &0u32.to_le_bytes())
                .ok()
                .expect("literal");
        }
        c.add_literal(parameter::INTER_BLOCK_INTERVAL_MS, &0u32.to_le_bytes())
            .ok()
            .expect("literal");
    });
    l.replenishment_at = PARKED;
    // The head #5's restart at its acceptance: base = now + 0.
    assert_eq!(l.grace_base, l.t_accept);
    let t = l.t_accept + 5;
    submit_at(&mut l, &pay(10, F, 1), t);
    assert_eq!(origin(&l), (GraceState::Armed, t));
    let roster = l.node_info.max_known_node_id();
    assert_eq!(l.grace_rank(t), roster, "every rank at t_exp");
    assert_eq!(l.grace_rank(t - 1), 0);
}

/// AC3 — ID 2 = 0 with ID 31 at its default: rank 1 at `t_exp` itself,
/// each further rank one ID 31 step later.
#[test]
fn a_zero_window_admits_rank_one_at_t_exp() {
    let (_, mut l, _) = support_chain_on(2, local_storage(2), TEST_W, |c| {
        c.add_literal(parameter::GRACE_PERIOD_WINDOW_MS, &0u32.to_le_bytes())
            .ok()
            .expect("literal");
    });
    accepted_at_zero(&mut l);
    submit_at(&mut l, &pay(10, F, 1), 10);
    assert_eq!(origin(&l), (GraceState::Armed, I));
    for (k, at) in [(1, I), (2, I + S31), (3, I + 2 * S31)] {
        assert_eq!(l.rank_instant(k), Some(at));
        assert_eq!(l.grace_rank(at), k);
        assert_eq!(l.grace_rank(at - 1), k - 1);
    }
}

/// AC3 — `k` never exceeds the roster, and `u64` saturation near
/// `u64::MAX` neither wraps nor panics.
#[test]
fn k_is_capped_at_the_roster_and_saturates() {
    let (_, mut l, _) = grace_chain(2);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let roster = l.node_info.max_known_node_id();
    assert_eq!(l.grace_rank(u64::MAX), roster);
    l.grace_base = u64::MAX - 1;
    assert_eq!(l.rank_instant(1), Some(u64::MAX));
    assert_eq!(l.rank_instant(roster), Some(u64::MAX));
    assert_eq!(l.grace_rank(u64::MAX - 2), 0);
    assert_eq!(l.grace_rank(u64::MAX), 1);
}

/// AC3 (FR44) — the top is admitted at every `k`; no accumulated vote
/// changes across any number of expiries (FR47: no reset at an expiry).
#[test]
fn expiries_change_no_vote_and_always_admit_the_top() {
    let (_, mut l, _) = grace_chain(2);
    // Signing with another key, the node creates nothing (DEC-446): only
    // the expiries run.
    l.crypto = Crypto::new([key_of(9); PRIVATE_KEY_SIZE])
        .ok()
        .expect("a key");
    submit_at(&mut l, &pay(10, F, 1), 10);
    let roster = l.node_info.max_known_node_id();
    let votes: std::vec::Vec<u32> = (0..=roster)
        .map(|n| l.vote_engine.accumulated_vote_of(n))
        .collect();
    let top = l.vote_engine.top_creator().expect("a top");
    for k in 0..=roster {
        assert!(admitted(&l.vote_engine, top, k));
    }
    for step in 0..=u64::from(roster) + 2 {
        let _ = l.on_tick(I + W2 + step * S31);
    }
    let after: std::vec::Vec<u32> = (0..=roster)
        .map(|n| l.vote_engine.accumulated_vote_of(n))
        .collect();
    assert_eq!(votes, after);
}

/// AC3 / AC4 — the candidate's rank decides: node #4's deviation is
/// refused at intake before its rank's instant and supported from it.
#[test]
fn a_candidate_is_admitted_exactly_at_its_ranks_instant() {
    let r = {
        let (_, l, _) = grace_chain(3);
        rank(&l, 4)
    };
    assert!(r >= 1, "precondition: #4 is not the top");
    let at = I + W2 + u64::from(r - 1) * S31;
    for (now, supported) in [(at - 1, false), (at, true)] {
        let (g, mut l, blocks) = grace_chain(3);
        submit_at(&mut l, &pay(10, F, 1), 10);
        assert_eq!(l.rank_instant(r), Some(at));
        let x = deviation_after(&g, &blocks[5], 4, 1);
        let (outcome, _) = receive_at(&mut l, &x, now);
        assert_eq!(
            matches!(outcome, ReceiveBlockOutcome::AcceptedAndSendSupport(_)),
            supported,
            "at {now}"
        );
    }
}

/// Record 21: each fault of the rewind has its own cause, and none of them
/// passes for a creator the schedule does not admit yet.
#[test]
fn a_fault_of_the_rewind_is_not_a_rank_that_waits() {
    use crate::api::support::Withheld;
    let mut seen = [0; 2];
    for reads in 0..8 {
        let (g, mut l, blocks) = super::creation::creator_chain_on(3, failing_storage(3), 80);
        accepted_at_zero(&mut l);
        let view = pay(10, F, 1);
        let view = TransactionView::from_bytes(view.as_bytes()).expect("a transaction");
        let _ = l.receive_transaction(view, 10);
        let d = deviation_after(&g, &blocks[5], 5, 1);
        let _ = receive_at(&mut l, &d, I + 10);
        let at = l.rank_instant(5).expect("armed");
        l.storage.failing_slot = slot(&l, &d);
        l.storage.reads_left.set(reads);
        l.storage.failures_left.set(1);
        match l.grace_admits(2, at) {
            Ok(()) => assert_eq!(l.storage.failures_left.get(), 1, "read {reads}"),
            Err(Withheld::Unreadable) => {
                assert!(l.is_ready() && !l.reentry_due);
                seen[0] += 1;
            }
            Err(Withheld::Restore) => {
                assert!(!l.is_ready() || l.reentry_due || l.storage.failures_left.get() == 0);
                seen[1] += 1;
            }
            Err(other) => panic!("read {reads}: {other:?}"),
        }
    }
    assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
}

/// AC3 (DEC-489) — in the run case the order is read at `p − 1`: `d` by
/// node #5 resets `u` (FR37) and moves every node below `u` up a rank on
/// the live engine; `grace_admits` still answers by the order at #5.
#[test]
fn the_run_case_reads_the_order_at_p_minus_1() {
    let (g, mut l, blocks) = grace_chain(3);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let before: std::vec::Vec<u32> = (0..=5).map(|n| rank(&l, n)).collect();
    let d = deviation_after(&g, &blocks[5], 5, 1);
    let _ = receive_at(&mut l, &d, I + 10);
    assert_eq!(head_of(&l), (6, d.view().hash()));
    // A node the acceptance moved up, at least to rank 1 below rank 2.
    let (c, r) = (0..=5u32)
        .filter(|&n| n != 5 && n != 1)
        .map(|n| (n, before[n as usize]))
        .find(|&(n, r)| r >= 2 && rank(&l, n) < r)
        .expect("d's acceptance reordered a rank");
    let at = l.rank_instant(r).expect("armed");
    assert!(
        admitted(&l.vote_engine, c, r - 1),
        "the live order would admit"
    );
    let live: std::vec::Vec<u32> = (0..=5)
        .map(|n| l.vote_engine.accumulated_vote_of(n))
        .collect();
    assert!(
        l.grace_admits(c, at - 1).is_err(),
        "the order at #5 does not"
    );
    assert!(l.grace_admits(c, at).is_ok(), "admitted at its rank at #5");
    let restored: std::vec::Vec<u32> = (0..=5)
        .map(|n| l.vote_engine.accumulated_vote_of(n))
        .collect();
    assert_eq!(live, restored, "the engine is restored");
    assert_eq!(head_of(&l), (6, d.view().hash()));
}

// --- AC4: the expiry tick ------------------------------------------------------

/// AC4 / M6 / M7 — a candidate refused at intake because its rank was not
/// admitted is supported at the expiry that admits it, exactly once; the
/// registry term is that instant (DEC-454).
#[test]
pub(super) fn a_refused_candidate_is_supported_at_its_expiry_exactly_once() {
    let (g, mut l, blocks) = grace_chain(3);
    // No own creation (DEC-446): each tick reaches the support arm.
    l.crypto = Crypto::new([key_of(9); PRIVATE_KEY_SIZE])
        .ok()
        .expect("a key");
    submit_at(&mut l, &pay(10, F, 1), 10);
    let r = rank(&l, 4);
    let x = deviation_after(&g, &blocks[5], 4, 1);
    super::logging::listen();
    let (outcome, next) = receive_at(&mut l, &x, I + 10);
    super::logging::told_once("DEBUG support state=withheld", &x, "cause=not-admitted");
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(instant(next), Some(I + W2), "the first expiry");
    let at = l.rank_instant(r).expect("armed");
    super::logging::listen();
    let (outcome, _) = l.on_tick(at - 1);
    assert_eq!(support_of(&outcome), None, "1 ms before");
    let (outcome, _) = l.on_tick(at);
    let message = support_of(&outcome).expect("supported at the expiry");
    assert_eq!(message.proposer_node_id, 4);
    assert_eq!(message.deviation_block_hash, x.view().hash());
    assert_eq!(l.grace_marker, r);
    let (outcome, next) = l.on_tick(at);
    assert_eq!(support_of(&outcome), None, "exactly once");
    // Each rank once, however many calls it lasts.
    let ranks: std::vec::Vec<_> = (1..=r)
        .map(|k| std::format!("DEBUG grace state=admits seq=6 rank={k}"))
        .collect();
    super::logging::said(&["grace"], &ranks[ranks.len().saturating_sub(2)..]);
    super::logging::told_once("DEBUG support state=sent", &x, "");
    assert!(instant(next).is_some_and(|t| t > at), "no loop");
}

/// DEC-587 — the expiry tick reads blocks after the tick's own re-entry: the
/// rewind to the order at `p − 1`. A slot that goes bad for good at any of
/// these reads never makes the ticks repeat at one instant: a re-entry disarms
/// the grace schedule.
#[test]
fn a_bad_slot_at_the_expiry_never_spins_the_tick() {
    use crate::approval::test_seams::{READY_EXITS, counted};
    let (mut met, mut reentered) = (0, 0);
    for victim in 0..8 {
        for reads in 0..50 {
            let storage = FailingReadStorage {
                inner: local_storage(3),
                failing_slot: NONE_REF,
                reads_left: core::cell::Cell::new(reads),
                failures_left: core::cell::Cell::new(u32::MAX),
                attempts: core::cell::Cell::new(0),
                reads: core::cell::Cell::new(0),
            };
            let (g, mut l, blocks) = support_chain_on(3, storage, TEST_W, |_| {});
            accepted_at_zero(&mut l);
            // No own creation (DEC-446): each tick reaches the support arm.
            l.crypto = Crypto::new([key_of(9); PRIVATE_KEY_SIZE])
                .ok()
                .expect("a key");
            submit_at(&mut l, &pay(10, F, 1), 10);
            // The run case: `d` is the head, `x` waits for its rank at #5.
            let d = deviation_after(&g, &blocks[5], 5, 1);
            let x = deviation_after(&g, &blocks[5], 4, 1);
            let at = l.rank_instant(rank(&l, 4)).expect("armed");
            let _ = receive_at(&mut l, &d, I + 10);
            let _ = receive_at(&mut l, &x, I + 20);
            assert!(l.grace_marker < l.grace_rank(at), "the arm is due");
            l.storage.failing_slot = victim;
            let exits = counted(&READY_EXITS);
            let next = l.on_tick(at).1;
            reentered += u32::from(counted(&READY_EXITS) > exits);
            assert_no_spin(&mut l, next, at);
            if l.storage.failures_left.get() == u32::MAX {
                break;
            }
            met += 1;
        }
    }
    assert!(met >= 10 && reentered >= 1, "{met}, {reentered}");
}

/// AC4 — two candidates due at once: one support per call, `At(now)`
/// between them, in rank order.
#[test]
fn two_due_candidates_give_one_support_per_call() {
    let (g, mut l, blocks) = grace_chain(3);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let lower = if rank(&l, 5) < rank(&l, 2) { 5 } else { 2 };
    let both = rank(&l, 5).max(rank(&l, 2));
    assert!(
        rank(&l, 3) > both,
        "precondition: the local node ranks below"
    );
    let d = deviation_after(&g, &blocks[5], 5, 1);
    let x = deviation_after(&g, &blocks[5], 2, 2);
    for block in [&d, &x] {
        let (outcome, _) = receive_at(&mut l, block, I + 10);
        assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    }
    let late = l.rank_instant(both).expect("armed");
    let (first, next) = l.on_tick(late);
    let first = support_of(&first)
        .expect("the first support")
        .proposer_node_id;
    assert!(
        instant(next).is_some_and(|t| t <= late),
        "a further due candidate: a past instant, called back at once"
    );
    let (second, _) = l.on_tick(late);
    let second = support_of(&second)
        .expect("the second support")
        .proposer_node_id;
    assert_eq!(first, lower, "rank order at #5");
    assert_eq!(first + second, 7, "both supported");
    let (third, next) = l.on_tick(late);
    assert_eq!(support_of(&third), None);
    assert!(
        instant(next).is_some_and(|t| t > late),
        "the local rank's expiry"
    );
}

/// AC4 / M6 — a refused evaluation (the local node is not in the subgroup)
/// advances the marker: no loop.
#[test]
fn a_refused_evaluation_advances_the_marker() {
    let (g, mut l, blocks) = grace_chain(2);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let x = deviation_after(&g, &blocks[5], 4, 1);
    let _ = receive_at(&mut l, &x, I + 10);
    let late = I + W2 + 100 * S31;
    // Node #2 ranks above #4: precedence (2), its DEC-200 sibling, first.
    let (outcome, _) = l.on_tick(late);
    assert!(matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    let (outcome, next) = l.on_tick(late);
    assert_eq!(support_of(&outcome), None);
    assert_eq!(l.grace_marker, l.grace_rank(late));
    assert!(instant(next).is_none_or(|t| t > late), "no At(now) loop");
}

/// AC4, code review RP3 — the marker after a tick that emitted nothing
/// always moves past `g`: to `k` when every candidate fitted, below the
/// first rank that did not, and past that rank when it was `g + 1` (nine
/// blocks of one creator, one rank, at `P_g`).
#[test]
fn the_marker_always_moves() {
    use crate::api::grace::marker_after;
    assert_eq!(marker_after(9, 2, u32::MAX), 9, "all fitted");
    assert_eq!(marker_after(9, 2, 6), 5, "below the first rank left out");
    assert_eq!(marker_after(9, 2, 3), 3, "the tied rank g + 1: past it");
    assert_eq!(marker_after(4, 2, 7), 4, "never above k");
}

/// AC4 — a candidate supported at intake is not re-signed at its expiry.
#[test]
fn a_candidate_supported_at_intake_is_not_re_signed() {
    let (g, mut l, blocks) = grace_chain(3);
    // Signing with another key, the node creates nothing (DEC-446): the
    // tick reaches the support arm, not DEC-200's sibling (precedence (2)).
    l.crypto = Crypto::new([key_of(9); PRIVATE_KEY_SIZE])
        .ok()
        .expect("a key");
    submit_at(&mut l, &pay(10, F, 1), 10);
    let x = deviation_after(&g, &blocks[5], 4, 1);
    let late = I + W2 + 100 * S31;
    let (outcome, _) = receive_at(&mut l, &x, late);
    assert!(matches!(
        outcome,
        ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert_eq!(l.grace_marker, 0, "the intake does not move the marker");
    let (outcome, _) = l.on_tick(late);
    assert_eq!(support_of(&outcome), None);
}

/// AC4 — no grace term while unarmed or past the roster.
#[test]
fn no_grace_term_while_unarmed_or_past_the_roster() {
    let (_, mut l, _) = grace_chain(2);
    assert_eq!(l.grace_term(), None, "unarmed");
    submit_at(&mut l, &pay(10, F, 1), 10);
    assert_eq!(l.grace_term(), Some(I + W2));
    l.grace_marker = l.node_info.max_known_node_id();
    assert_eq!(l.grace_term(), None, "past the roster");
}

// --- AC9: the no-read guarantee -------------------------------------------------

/// AC9 (deferred-work 573) / M14 — at `k = 0` an intake of a non-top
/// candidate makes no storage read for support: the reads of the intake
/// equal those of the same intake by a node that supports nothing.
#[test]
fn an_unarmed_schedule_reads_nothing_for_support() {
    let reads_of = |local: u32| {
        let storage = FailingReadStorage {
            inner: local_storage(local),
            failing_slot: NONE_REF,
            reads_left: core::cell::Cell::new(0),
            failures_left: core::cell::Cell::new(0),
            attempts: core::cell::Cell::new(0),
            reads: core::cell::Cell::new(0),
        };
        let (g, mut l, blocks) = support_chain_on(local, storage, TEST_W, |_| {});
        accepted_at_zero(&mut l);
        let x = deviation_after(&g, &blocks[5], 4, 1);
        let before = l.storage.reads.get();
        let (outcome, _) = l.receive_block(x.view(), I + W2 + 100 * S31);
        assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
        l.storage.reads.get() - before
    };
    // Node #3 is in node #4's subgroup; node #2 is not, and an unarmed
    // node #3 must read no more than it.
    let in_subgroup = reads_of(3);
    let control = reads_of(2);
    assert!(
        in_subgroup <= control,
        "support read {in_subgroup} > {control}"
    );
}

/// AC9 / M14 — in the run case the rewind comes only after the RAM checks:
/// node #3, holding node #5's `d1` as the head (the run open at 6), takes
/// `d1`'s FR21-lighter twin, which the non-conflict ring refuses before the grace check
/// once #3 supported `d1`. Its intake at `k ≥ 1` reads no more than at
/// `k = 0`, where no rewind runs at all.
#[test]
fn the_run_cases_rewind_follows_the_ram_checks() {
    let reads_of = |at: u64| {
        let storage = FailingReadStorage {
            inner: local_storage(3),
            failing_slot: NONE_REF,
            reads_left: core::cell::Cell::new(0),
            failures_left: core::cell::Cell::new(0),
            attempts: core::cell::Cell::new(0),
            reads: core::cell::Cell::new(0),
        };
        let (g, mut l, blocks) = support_chain_on(3, storage, TEST_W, |_| {});
        accepted_at_zero(&mut l);
        submit_at(&mut l, &pay(10, F, 1), 10);
        let d1 = deviation_after(&g, &blocks[5], 5, 1);
        // FR21-lighter, so it stays a side branch (no hold, DEC-503).
        let twin = lighter_twin(&d1, 2, |salt| deviation_after(&g, &blocks[5], 5, salt));
        let (outcome, _) = l.receive_block(d1.view(), at);
        assert_eq!(head_of(&l), (6, d1.view().hash()));
        assert_eq!(
            matches!(outcome, ReceiveBlockOutcome::AcceptedAndSendSupport(_)),
            at > I + W2,
            "the ring holds d1 only when supported"
        );
        let before = l.storage.reads.get();
        let _ = l.receive_block(twin.view(), at);
        assert_eq!(head_of(&l).1, d1.view().hash());
        l.storage.reads.get() - before
    };
    let late = reads_of(I + W2 + 10 * S31);
    let early = reads_of(I + 1);
    assert!(late <= early, "the run case rewound: {late} > {early}");
}

// --- AC12: the clean slot -------------------------------------------------------

/// AC12 (D5, DEC-492) / M15 — at a clean slot (#7 with `H = 8`: `s ≡ K − 1
/// (mod K)`, `K = clean_slot_spacing(H)` = 4, DEC-502) a node holding only a
/// non-clean transaction (a registration) has no origin; a clean one
/// arriving starts `t_exp` at its arrival.
#[test]
fn at_a_clean_slot_only_a_clean_transaction_arms() {
    let mut config = window_config_builder(TEST_W);
    config
        .add_literal(parameter::BLOCK_FILL_THRESHOLD_PERCENT, &[80])
        .ok()
        .expect("literal");
    let (mut g, mut l, blocks) = support_chain_with(2, local_storage(2), config);
    support_to_clean_slot(&mut g, &mut l, &blocks[5]);
    accepted_at_zero(&mut l);
    let registration = registration_tx(5, 0, 6, key_of(6));
    let view = TransactionView::from_bytes(registration.as_bytes()).expect("a registration");
    let (outcome, _) = l.receive_transaction(view, 10);
    assert_eq!(outcome, ReceiveTransactionOutcome::AcceptedToMempool);
    assert_eq!(origin(&l).0, GraceState::Unarmed, "not clean");
    assert_eq!(l.grace_term(), None, "schedules nothing");
    let late = I + 1_000;
    submit_at(&mut l, &pay(10, F, 1), late);
    assert_eq!(
        origin(&l),
        (GraceState::Armed, late),
        "t_exp at its arrival"
    );
}
