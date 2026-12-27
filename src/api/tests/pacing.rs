//! Story 8.4 — FR9 pacing: the verdict at intake (AC3, DEC-455), the release
//! on the tick (AC4, DEC-456, DEC-457) and the one-per-call precedence (AC5,
//! DEC-458).

use super::creation::PARKED;
use super::intake::transfer_by;
use super::mempool_drive::in_pool;
use super::*;
use crate::api::creation::{Creation, reaches_threshold};

/// ID 1's code-baked default: the FR9 pacing window (and trigger (b)'s wait).
pub(super) const I: u64 = 900_000;
/// The instant these tests' active head was accepted.
pub(super) const T0: u64 = 1_000;

// --- Fixtures ------------------------------------------------------------------

/// The pacing tests' clock: the head accepted at [`T0`], the replenishment
/// request parked (its own tests are in `schedule`).
pub(super) fn clock<S: StorageTrait>(bc: &mut Chain16<S>) {
    bc.t_accept = T0;
    bc.replenishment_at = PARKED;
}

/// A Ready genesis node (node #0, the creator) on `W = 16`, clocked.
pub(super) fn paced() -> (TestChain, Block) {
    let (mut bc, _, b1) = ready_genesis(16);
    clock(&mut bc);
    (bc, b1)
}

/// A Ready genesis node on the override set `builder`, clocked.
pub(super) fn paced_on(builder: ChainConfigPayloadBuilder) -> (TestChain, Block) {
    let (crypto, storage, chain_config) = test_backends();
    let mut bc = new_chain(crypto, storage, chain_config, 0, 0);
    let genesis = bc
        .process_genesis(CURRENCY, builder.content())
        .unwrap_or_else(|e| panic!("genesis: {}", e as u8));
    clock(&mut bc);
    (bc, genesis.block_one)
}

/// The ID 20 percentage one transfer stays below and two transfers reach,
/// against the code-baked 2015 B limit.
pub(super) fn two_transfer_percent() -> u8 {
    let two = 2 + 2 * NODE_TRANSFER_SIZE;
    let percent = (two * 100 / 2015) as u8;
    assert!((2 + NODE_TRANSFER_SIZE) * 100 < usize::from(percent) * 2015);
    percent
}

/// [`paced_on`] with ID 20 at [`two_transfer_percent`]: a one-transfer
/// block is small, a two-transfer block is not.
pub(super) fn two_transfer_chain() -> (TestChain, Block) {
    let mut builder = window_config_builder(16);
    builder
        .add_literal(
            parameter::BLOCK_FILL_THRESHOLD_PERCENT,
            &[two_transfer_percent()],
        )
        .ok()
        .expect("a one-byte literal is well-formed");
    paced_on(builder)
}

/// A one-transfer block at `seq` on `prev`: node #0 pays itself `amount`.
pub(super) fn small(seq: u32, prev: [u8; 32], amount: u64) -> Block {
    transfer(seq, prev, 0, amount)
}

/// A two-transfer block at `seq` on `prev` (node #0 to itself, `amount` and
/// `amount + 1`).
pub(super) fn full(seq: u32, prev: [u8; 32], amount: u64) -> Block {
    let first = transfer_tx(seq, 0, amount);
    let second = transfer_tx(seq, 0, amount + 1);
    tx_block(seq, prev, 0, |b| {
        b.add_node_transfer(&first).ok().expect("first");
        b.add_node_transfer(&second).ok().expect("second");
    })
}

/// The instant a `NextCall` names; `None` for `Idle`.
pub(super) fn instant(next: NextCall) -> Option<u64> {
    match next {
        NextCall::At(at) => Some(at),
        NextCall::Idle => None,
    }
}

pub(super) fn deferred(wait: u64) -> ReceiveBlockOutcome {
    ReceiveBlockOutcome::Deferred {
        remaining_wait_time_ms: wait,
    }
}

/// The block a tick relayed (`RelayReleasedBlock`), read through the
/// accessor; `None` for any other outcome.
pub(super) fn relayed<S: StorageTrait>(bc: &Chain16<S>, outcome: &TickOutcome) -> Option<[u8; 32]> {
    let TickOutcome::RelayReleasedBlock(block) = outcome else {
        return None;
    };
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = bc.stored_block(block, &mut buf).expect("readable");
    Some(view.hash())
}

/// Bit 6: `block`'s Tier-3 signature checks are final (DEC-420's RAM twin).
fn accepted<S: StorageTrait>(bc: &Chain16<S>, block: &Block) -> Option<bool> {
    let view = block.view();
    bc.blocks
        .find(view.sequence(), &view.hash())
        .and_then(|idx| bc.blocks.get(idx))
        .map(|entry| entry.is_signatures_accepted())
}

/// The number of Stored children of the head pacing holds.
fn held_children<S: StorageTrait>(bc: &Chain16<S>) -> usize {
    let pacing = bc.pacing().expect("configured");
    (0..TEST_MAX_BLOCKS as u32)
        .filter(|&idx| bc.is_held_child(idx, pacing))
        .count()
}

// --- AC3: the verdict at intake ----------------------------------------------

/// AC3 (M1) — a small transaction block on the head before `t_accept + ID 1`
/// is judged, stored with its effects inverted, its signatures accepted
/// (bit 6) and the DEC-420 flag, and reported `Deferred` with the exact wait;
/// the head stays; the `NextCall` is the release instant.
#[test]
pub(super) fn a_small_early_block_is_deferred_with_the_exact_wait() {
    let (mut bc, b1) = paced();
    let (replica, _) = paced();
    let x = small(2, b1.view().hash(), 7);
    logging::listen();
    let (outcome, next) = bc.receive_block(x.view(), T0 + 10);
    logging::said(
        &["block", "next", "compare"],
        &[std::format!(
            "DEBUG block block={} creator=0 kind=1 result=held cause=none",
            logging::name(&x)
        )],
    );
    assert_eq!(outcome, deferred(I - 10));
    assert_eq!(instant(next), Some(T0 + I), "the release term");
    assert_eq!(status_of(&bc, &x), Some(BlockStatus::Stored));
    assert_eq!(head_of(&bc).0, 1, "the head stays");
    assert_eq!(accepted(&bc, &x), Some(true), "bit 6: judged at intake");
    assert!(slot_flag(&bc, &x), "DEC-420: persisted flagged");
    assert!(
        bc.node_info == replica.node_info,
        "the effects are inverted"
    );
    assert!(bc.vote_engine == replica.vote_engine);
    assert_eq!(bc.circulating_currency, replica.circulating_currency);
    assert_eq!(held_children(&bc), 1);
    logging::listen();
    let _ = bc.on_tick(T0 + I);
    logging::said(
        &["released"],
        &[std::format!(
            "DEBUG released block={} result=head cause=none",
            logging::name(&x)
        )],
    );

    // A fault met in the release takes the head back at the end of the call.
    let (mut bc, _) = paced();
    let _ = bc.receive_block(x.view(), T0 + 10);
    bc.ask_reentry(true, crate::logging::cause("asked"));
    logging::listen();
    assert!(matches!(
        bc.release_tick(T0 + I),
        crate::api::pacing::Release::None
    ));
    logging::said(
        &["released"],
        &[std::format!(
            "DEBUG released block={} result=replaced cause=none",
            logging::name(&x)
        )],
    );
}

/// AC3 — FR13 does not run on a `Deferred` intake: a mempool entry the held
/// block carries stays in the pool until the release.
#[test]
fn a_deferred_intake_leaves_the_mempool_unchanged() {
    let (mut bc, b1) = paced();
    let tx = transfer_tx(2, 0, 7);
    let tx_view = TransactionView::from_bytes(tx.as_bytes()).expect("a transaction");
    let _ = bc.receive_transaction(tx_view, T0);
    assert!(in_pool(&bc, tx.as_bytes()));
    let x = tx_block(2, b1.view().hash(), 0, |b| {
        b.add_node_transfer(&tx).ok().expect("transfer");
    });
    let (outcome, _) = bc.receive_block(x.view(), T0 + 10);
    assert_eq!(outcome, deferred(I - 10));
    assert!(in_pool(&bc, tx.as_bytes()), "FR13 does not run");
    let (outcome, _) = bc.on_tick(T0 + I);
    assert_eq!(relayed(&bc, &outcome), Some(x.view().hash()));
    assert!(!in_pool(&bc, tx.as_bytes()), "removed at the release");
}

/// AC3 — at and after the instant the block is promoted at intake.
#[test]
fn a_small_block_at_or_after_the_instant_is_promoted() {
    for now in [T0 + I, T0 + I + 1] {
        let (mut bc, b1) = paced();
        let x = small(2, b1.view().hash(), 7);
        let (outcome, _) = bc.receive_block(x.view(), now);
        assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently, "at {now}");
        assert_eq!(head_of(&bc), (2, x.view().hash()));
    }
}

/// AC3 — the threshold is inclusive: a block whose payload is exactly ID 20 %
/// of the limit is promoted at once; one percent higher it is held.
#[test]
fn a_block_at_the_threshold_is_promoted() {
    let payload = 2 + NODE_TRANSFER_SIZE;
    let limit = (10 * payload) as u32;
    for (percent, expected) in [(10u8, None), (11, Some(I - 10))] {
        let mut builder = window_config_builder(16);
        builder
            .add_literal(parameter::BLOCK_SIZE_LIMIT, &limit.to_le_bytes())
            .ok()
            .expect("a four-byte literal");
        builder
            .add_literal(parameter::REQUIRED_SUPPORT, &[1])
            .ok()
            .expect("a one-byte literal");
        builder
            .add_literal(parameter::BLOCK_FILL_THRESHOLD_PERCENT, &[percent])
            .ok()
            .expect("a one-byte literal");
        let (mut bc, b1) = paced_on(builder);
        assert_eq!(bc.enforceable_block_size_limit(), limit);
        let x = small(2, b1.view().hash(), 7);
        assert_eq!(x.view().len() - HEADER_SIZE, payload);
        let (outcome, _) = bc.receive_block(x.view(), T0 + 10);
        match expected {
            None => assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently),
            Some(wait) => assert_eq!(outcome, deferred(wait)),
        }
    }
}

/// AC3 — a block at or above the threshold (two transfers on the
/// two-transfer chain) is promoted at once; one transfer is held.
#[test]
fn a_full_block_is_promoted_and_a_small_one_held() {
    let (mut bc, b1) = two_transfer_chain();
    let x = small(2, b1.view().hash(), 7);
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    let (mut bc2, b1) = two_transfer_chain();
    let f = full(2, b1.view().hash(), 7);
    assert_eq!(
        bc2.receive_block(f.view(), T0 + 10).0,
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&bc2), (2, f.view().hash()));
    let _ = &mut bc;
}

/// AC3, Story 9.5 AC5 (DEC-521, M12) — the content conditions: every small
/// transaction block paces, a carry-forward-only one included (its owed
/// placement is checked at the release, as any block's); a chain-config
/// block and a balance block do not.
#[test]
fn every_small_transaction_block_paces() {
    let (bc, b1) = paced();
    let prev = b1.view().hash();
    let early = T0 + 10;
    assert_eq!(bc.pace_wait(&small(2, prev, 7).view(), early), Some(I - 10));
    let config = chain_config_anchor_block(2, prev);
    assert_eq!(bc.pace_wait(&config.view(), early), None, "chain config");
    let balance = balance_block(2, prev, &[(0, 1, 0, 0)], 0);
    assert_eq!(bc.pace_wait(&balance.view(), early), None, "balance");
    let carry = utxo_tx(2, &[], None, &[Ok(10)]);
    let carry_block = complex_tx_block(2, prev, 0, 0, &[&carry]);
    assert_eq!(
        bc.pace_wait(&carry_block.view(), early),
        Some(I - 10),
        "carry-forward only"
    );
    let spend = utxo_tx(2, &[(1, 0, 10)], None, &[Ok(5)]);
    let spend_block = complex_tx_block(2, prev, 0, 0, &[&spend]);
    assert_eq!(
        bc.pace_wait(&spend_block.view(), early),
        Some(I - 10),
        "a complex transaction with an input"
    );
}

/// AC3 (M2) — the step runs first: an invalid small block is refused and
/// nothing is stored (DEC-019).
#[test]
fn an_invalid_small_block_is_refused_not_held() {
    let (mut bc, b1) = paced();
    let bad = small(2, b1.view().hash(), CURRENCY);
    let (outcome, next) = bc.receive_block(bad.view(), T0 + 10);
    assert!(
        matches!(
            outcome,
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
        ),
        "{outcome:?}"
    );
    assert_eq!(status_of(&bc, &bad), None, "not stored");
    assert_eq!(instant(next), Some(PARKED), "nothing to release");
}

/// AC3 (DEC-455 addendum) — a small early block whose step fails locally is
/// `Deferred` too (never `AcceptedSilently`, which the radio relays), stored
/// without bit 6 and without the DEC-420 flag; the release tick runs the
/// full step on it, its signature included.
#[test]
fn a_local_failure_on_a_small_early_block_is_deferred_unverified() {
    let (mut bc, mint) = faulty_utxo_genesis();
    clock(&mut bc);
    let mint_idx = bc.active_chain_head_idx;
    let tx = utxo_tx(5, &[(4, 1, 40 + CX_FEE)], None, &[Err((1, 40))]);
    let spend = by_top(&bc, &complex_tx_block(5, mint.view().hash(), 0, 0, &[&tx]));
    bc.storage.failing_read_slot = mint_idx;
    let (outcome, next) = bc.receive_block(spend.view(), T0 + 10);
    assert_eq!(outcome, deferred(I - 10));
    assert_eq!(instant(next), Some(T0 + I));
    assert_eq!(status_of(&bc, &spend), Some(BlockStatus::Stored));
    assert_eq!(accepted(&bc, &spend), Some(false), "bit 6 clear");
    assert!(!slot_flag(&bc, &spend), "no DEC-420 flag");

    bc.storage.failing_read_slot = NONE_REF;
    let before = counted(&TX_SIGNATURE_VERIFICATIONS);
    let (outcome, _) = bc.on_tick(T0 + I);
    assert_eq!(relayed(&bc, &outcome), Some(spend.view().hash()));
    assert!(
        counted(&TX_SIGNATURE_VERIFICATIONS) > before,
        "the release verifies its input signature"
    );
    assert_eq!(accepted(&bc, &spend), Some(true));
    assert_eq!(head_of(&bc), (5, spend.view().hash()));
}

/// AC3 (M4, F3) — an orphan stored before its parent arrives is held a full
/// ID 1 from the parent's promotion, not from the old head's acceptance.
#[test]
fn an_orphan_child_is_held_a_full_interval_from_its_parents_promotion() {
    let (mut bc, b1) = paced();
    let a = small(2, b1.view().hash(), 7);
    let b = small(3, a.view().hash(), 8);
    assert_eq!(
        bc.receive_block(b.view(), T0 + 10).0,
        ReceiveBlockOutcome::AcceptedSilently,
        "an orphan is not a child of the head"
    );
    let promoted = T0 + I + 5;
    let (outcome, next) = bc.receive_block(a.view(), promoted);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (2, a.view().hash()));
    assert_eq!(status_of(&bc, &b), Some(BlockStatus::Stored), "held");
    assert_eq!(instant(next), Some(promoted + I), "a full ID 1 from A");
    let (outcome, _) = bc.on_tick(promoted + I - 1);
    assert_eq!(relayed(&bc, &outcome), None, "not before the instant");
    assert_eq!(status_of(&bc, &b), Some(BlockStatus::Stored));
    let (outcome, _) = bc.on_tick(promoted + I);
    assert_eq!(relayed(&bc, &outcome), Some(b.view().hash()));
}

/// AC3 — the switch replay never paces: a small block received before the
/// head's release instant that wins by FR22 becomes the head through the
/// replay at once.
#[test]
fn a_switch_replay_promotes_a_small_block() {
    let (mut bc, _, a2, z3) = super::switch::zero_tip_chain();
    clock(&mut bc);
    let s3 = alt(3, a2.view().hash(), 1, 1, 3, 40, false);
    // Small and early: held were it a direct extension outside a run (the
    // head `z3` is a deviation, so `pace_wait` itself exempts any block
    // there, DEC-548).
    let (percent, interval, _) = bc.creation_parameters().expect("parameters");
    let limit = bc.enforceable_block_size_limit() as usize;
    assert!(
        s3.view().payload_type() == PAYLOAD_TYPE_TRANSACTION
            && !reaches_threshold(s3.view().len() - HEADER_SIZE, limit, percent)
            && T0 + 10 < bc.t_accept + u64::from(interval),
        "small and early"
    );
    let (outcome, _) = bc.receive_block(s3.view(), T0 + 10);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, s3.view().hash()));
    assert_eq!(status_of(&bc, &z3), Some(BlockStatus::Connected));
}

// --- AC4: the release on the tick ----------------------------------------------

/// AC4 (M5) — end to end with a driver that only follows `NextCall`:
/// `Deferred`, the driver's next call at the instant, `RelayReleasedBlock`
/// naming that block, which is the active head.
#[test]
fn a_driver_following_next_call_releases_and_relays_the_held_block() {
    let (mut bc, b1) = paced();
    let x = small(2, b1.view().hash(), 7);
    let (outcome, mut next) = bc.receive_block(x.view(), T0 + 10);
    assert_eq!(outcome, deferred(I - 10));
    let mut outcomes = std::vec::Vec::new();
    while let NextCall::At(at) = next {
        if at == PARKED {
            break;
        }
        let (outcome, after) = bc.on_tick(at);
        outcomes.push((at, outcome));
        next = after;
        assert!(outcomes.len() < 4, "the driver converges");
    }
    assert_eq!(outcomes.len(), 1);
    let (at, outcome) = &outcomes[0];
    assert_eq!(*at, T0 + I);
    assert_eq!(relayed(&bc, outcome), Some(x.view().hash()));
    assert_eq!(head_of(&bc), (2, x.view().hash()));
    assert_eq!(status_of(&bc, &x), Some(BlockStatus::Active));
}

/// AC4 (M3, D3) — only the tick releases: an unrelated inbound block after
/// the instant runs the continuation, which leaves the held block alone.
#[test]
fn an_unrelated_block_after_the_instant_does_not_release() {
    let (mut bc, b1) = paced();
    let x = small(2, b1.view().hash(), 7);
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    let unrelated = node_transfer_block(9, 3, 8, 7);
    let (outcome, next) = bc.receive_block(unrelated.view(), T0 + I + 5);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(status_of(&bc, &x), Some(BlockStatus::Stored), "still held");
    assert_eq!(head_of(&bc).0, 1);
    assert!(
        matches!(next, NextCall::At(at) if at <= T0 + I + 5),
        "the release is due: {:?}",
        instant(next)
    );
    let (outcome, _) = bc.on_tick(T0 + I + 5);
    assert_eq!(relayed(&bc, &outcome), Some(x.view().hash()));
}

/// AC4 (D3) — two held siblings: the tick releases the best-ranked (equal
/// value, the lower hash); the other becomes a side block, never relayed.
#[test]
fn of_two_held_siblings_the_best_is_released_and_the_other_connected() {
    let (mut bc, b1) = paced();
    let x1 = small(2, b1.view().hash(), 7);
    let x2 = small(2, b1.view().hash(), 8);
    assert_eq!(bc.receive_block(x1.view(), T0 + 10).0, deferred(I - 10));
    assert_eq!(bc.receive_block(x2.view(), T0 + 20).0, deferred(I - 20));
    let (best, other) = if x1.view().hash() < x2.view().hash() {
        (&x1, &x2)
    } else {
        (&x2, &x1)
    };
    let (outcome, next) = bc.on_tick(T0 + I);
    assert_eq!(relayed(&bc, &outcome), Some(best.view().hash()));
    assert_eq!(head_of(&bc), (2, best.view().hash()));
    assert_eq!(status_of(&bc, other), Some(BlockStatus::Connected));
    // Nothing else to release; the two siblings are one creator's, so the
    // side one is a twin of the new head and its fact block is due at once
    // (Story 8.6, DEC-477, DEC-478).
    let (head, f, rank) = bc.creation_gate(0).expect("the local node is the top");
    assert_eq!(rank, 0, "the top");
    assert!(bc.due_twin_fact(head, f).is_some());
    assert_eq!(bc.release_call(T0 + I), None, "nothing else to release");
    assert_eq!(instant(next), Some(T0 + I), "the fact term, not a release");
}

/// AC4 — a full sibling arriving while one is held is promoted at once; the
/// held block becomes a side block.
#[test]
fn a_full_sibling_is_promoted_and_the_held_one_connected() {
    let (_, b1) = two_transfer_chain();
    let f = full(2, b1.view().hash(), 100);
    // The held block hashes above the full one, so FR22's hash tie-break
    // never favours it.
    let x = (7..)
        .map(|amount| small(2, b1.view().hash(), amount))
        .find(|x| x.view().hash() > f.view().hash())
        .expect("a hash above");
    let (mut bc, _) = two_transfer_chain();
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    let (outcome, next) = bc.receive_block(f.view(), T0 + 20);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (2, f.view().hash()));
    assert_eq!(status_of(&bc, &x), Some(BlockStatus::Connected));
    // No release term; `x` and `f` are one creator's, so `x` is a twin of
    // the head and its fact block is due at once (Story 8.6, DEC-477).
    let (head, at, rank) = bc.creation_gate(0).expect("the local node is the top");
    assert_eq!(rank, 0, "the top");
    assert!(bc.due_twin_fact(head, at).is_some());
    assert_eq!(bc.release_call(T0 + 20), None, "no release term");
    assert_eq!(instant(next), Some(T0 + 20), "the fact term, not a release");
}

/// AC4 (D3), code review RD1 — a held child whose own child arrives is held
/// no longer: the network has built on it, so the continuation promotes it
/// (unrelayed, DEC-456) and its child, now the head's small child, is held
/// from that acceptance; a later tick releases it.
#[test]
fn a_held_block_with_a_stored_child_is_promoted_by_the_continuation() {
    let (mut bc, b1) = paced();
    let x = small(2, b1.view().hash(), 7);
    let y = small(3, x.view().hash(), 8);
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    let (outcome, next) = bc.receive_block(y.view(), T0 + 20);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        head_of(&bc),
        (2, x.view().hash()),
        "x promoted, not relayed"
    );
    assert_eq!(status_of(&bc, &y), Some(BlockStatus::Stored), "y held");
    assert_eq!(instant(next), Some(T0 + 20 + I), "from x's acceptance");
    let (outcome, _) = bc.on_tick(T0 + 20 + I);
    assert_eq!(relayed(&bc, &outcome), Some(y.view().hash()));
}

/// AC4 (D3) — a block released by a tick is the head from that instant: a
/// small child arriving after it is held from the release.
#[test]
fn a_released_blocks_small_child_is_held_from_the_release() {
    let (mut bc, b1) = paced();
    let x = small(2, b1.view().hash(), 7);
    let y = small(3, x.view().hash(), 8);
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    let released = T0 + I;
    let (outcome, next) = bc.on_tick(released);
    assert_eq!(relayed(&bc, &outcome), Some(x.view().hash()));
    assert!(instant(next).is_some_and(|at| at >= released));
    assert_eq!(
        bc.receive_block(y.view(), released + 10).0,
        deferred(I - 10)
    );
    let (outcome, _) = bc.on_tick(released + I);
    assert_eq!(relayed(&bc, &outcome), Some(y.view().hash()));
}

/// AC4 — a restart rebuilds through the acquisition spine a fresh join runs
/// (FR59), where nothing paces (a Collecting or Processing admission never
/// does): the held block, judged at its intake, is taken onto the active
/// chain by the FR3 pass, and no release term remains. (The story's
/// "re-armed from the restart's `t_accept`" case is unreachable under FR59;
/// recorded for the Project Lead.)
#[test]
fn a_restart_takes_a_held_block_like_a_fresh_join() {
    let (mut bc, b1) = paced();
    let x = small(2, b1.view().hash(), 7);
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    let mut bc = restart(bc);
    let r = 5_000_000;
    let _ = bc.initialize_from_storage(r);
    assert!(bc.is_ready());
    assert_eq!(head_of(&bc), (2, x.view().hash()));
    assert_eq!(bc.t_accept, r);
    assert_eq!(bc.release_call(r), None);
}

/// AC4 (DEC-456, code review P4) — the tick relays only a block that is the
/// active head at the end of the call: a release in a call that ends in the
/// failed-restore re-entry (DEC-205, which may move the head away) is not
/// relayed, and nothing is created in it. The re-entry is armed directly —
/// the faults that arm it are the vote restore's, pinned by Story 6.7.
#[test]
fn a_release_in_a_call_ending_in_a_re_entry_is_not_relayed() {
    let (mut bc, b1) = paced();
    let x = small(2, b1.view().hash(), 7);
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    bc.reentry_due = true;
    let (outcome, _) = bc.on_tick(T0 + I);
    assert_eq!(outcome, TickOutcome::Idle);
    assert!(!bc.reentry_due, "the re-entry ran");
    assert!(bc.is_ready());
}

/// AC4 (code review P1) — a release the re-judge refuses locally, and keeps
/// refusing, does not spin the tick while the creation term is due at the
/// same instant: the tick passes on to creation, whose own local failure
/// then suppresses its term too (DEC-452), and a driver following
/// `NextCall` comes to rest. Story 6.4's chain as node #1, the creator at
/// #6 with a pending transfer, and proposer 4's small `d6` held; the engine
/// then loses its FR37 parameters (same values, so the order is unchanged):
/// every vote effect answers `NotParameterized`, a local fault.
#[test]
pub(super) fn a_persistently_refused_release_does_not_spin_the_tick() {
    let (g, mut l, blocks) = support_chain_on(1, local_storage(1), 16, |_| {});
    clock(&mut l);
    let pending = transfer_by(0, 1, 1, 500, 5, TEST_TRANSFER_FEE, 1, 1);
    let tx = TransactionView::from_bytes(pending.as_bytes()).expect("a transaction");
    let _ = l.receive_transaction(tx, T0);
    let d6 = deviation_after(&g, &blocks[5], 4, 61);
    assert_eq!(l.receive_block(d6.view(), T0 + 10).0, deferred(I - 10));
    let votes = engine_votes(&l);
    l.vote_engine = VoteEngine::new();
    for (node, vote) in votes.iter().enumerate() {
        l.vote_engine
            .set_accumulated_vote_for_test(node as u32, *vote);
    }
    let now = T0 + I;
    assert_eq!(
        l.creation_instant(now, Creation::Open, &mut None),
        Some(now),
        "the creation is due with the release"
    );
    logging::listen();
    let mut calls = 0;
    let mut next = Some(now);
    while let Some(at) = next.filter(|&at| at <= now) {
        let (outcome, n) = l.on_tick(at.max(now));
        assert!(relayed(&l, &outcome).is_none(), "still refused");
        next = instant(n);
        calls += 1;
        assert!(calls <= 2, "the tick spins: {outcome:?} then {next:?}");
    }
    assert_eq!(status_of(&l, &d6), Some(BlockStatus::Stored), "kept");
    // Judged in vain in every tick, told once (DEC-645); not released.
    let _ = l.on_tick(now + 1);
    logging::said(
        &["stalled", "released"],
        &[std::format!(
            "WARN stalled block={} cause=not-parameterized",
            logging::name(&d6)
        )],
    );
    logging::said(
        &["not-created"],
        &["WARN not-created kind=ordinary seq=6 step=header cause=not-parameterized"],
    );
}

/// AC4 (code review P2) — of two held siblings, one whose rank read fails:
/// the release picks nothing and reports a local refusal, not "nothing
/// held", so its term is not returned again before the next state-changing
/// call; both stay held, and a later call releases the best.
#[test]
fn an_unreadable_held_rank_refuses_the_release() {
    let (mut bc, b1) = faulty_genesis(16);
    clock(&mut bc);
    let x1 = small(2, b1.view().hash(), 7);
    let x2 = small(2, b1.view().hash(), 8);
    assert_eq!(bc.receive_block(x1.view(), T0 + 10).0, deferred(I - 10));
    assert_eq!(bc.receive_block(x2.view(), T0 + 20).0, deferred(I - 20));
    bc.storage.failing_read_slot = slot(&bc, &x1);
    assert!(matches!(
        bc.release_tick(T0 + I),
        crate::api::pacing::Release::Refused
    ));
    let (outcome, next) = bc.on_tick(T0 + I);
    assert_eq!(relayed(&bc, &outcome), None);
    assert_ne!(instant(next), Some(T0 + I), "no release call at once");
    assert_eq!(status_of(&bc, &x1), Some(BlockStatus::Stored));
    assert_eq!(status_of(&bc, &x2), Some(BlockStatus::Stored));
    bc.storage.failing_read_slot = NONE_REF;
    let best = if x1.view().hash() < x2.view().hash() {
        &x1
    } else {
        &x2
    };
    let (outcome, _) = bc.on_tick(T0 + I);
    assert_eq!(relayed(&bc, &outcome), Some(best.view().hash()));
}

/// AC5, code review follow-up RD-A — a switch in the release's own call
/// moves the head away from the released block: node #4's deviation `x` is
/// held; the top's `q2` (with its child `q3`, so not held, RD1) failed its
/// continuation step on a read and stayed Stored. Once `x` is released,
/// `q2`'s branch is a pending side head, which the release's pass connects
/// and FR22 switches to (heavier). Nothing is
/// relayed and nothing is created in that call — creation would read the
/// old head's acceptance and obligation (due at once from `T0`) — though
/// node #1 (credited by `q2` and `q3`) tops `q3`'s order with a transfer
/// pending; the creation comes one ID 1 after `q3`'s acceptance, on `q3`.
#[test]
fn a_switch_in_the_releases_call_defers_the_creation() {
    let storage = FaultyStorage {
        inner: local_storage(1),
        failing_read_slot: NONE_REF,
        corrupt: false,
        fail_saves: false,
    };
    let (mut g, mut l, blocks) = support_chain_on(1, storage, 16, |_| {});
    clock(&mut l);
    let pending = transfer_by(0, 1, 1, 500, 5, TEST_TRANSFER_FEE, 1, 1);
    let tx = TransactionView::from_bytes(pending.as_bytes()).expect("a transaction");
    let _ = l.receive_transaction(tx, T0);
    let x = deviation_after(&g, &blocks[5], 4, 61);
    let q2 = top_credits(&g, &blocks[5], &[1], 71);
    assert_eq!(receive(&mut g, &q2), ReceiveBlockOutcome::AcceptedSilently);
    let q3 = top_credits(&g, &q2, &[1], 81);
    assert_eq!(l.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    let _ = l.receive_block(q2.view(), T0 + 20);
    l.storage.failing_read_slot = slot(&l, &q2);
    let _ = l.receive_block(q3.view(), T0 + 30);
    l.storage.failing_read_slot = NONE_REF;
    assert_eq!(
        status_of(&l, &q2),
        Some(BlockStatus::Stored),
        "its promotion failed"
    );
    let (outcome, next) = l.on_tick(T0 + I);
    let next = instant(next);
    assert_eq!(head_of(&l), (7, q3.view().hash()), "switched past x");
    assert_eq!(status_of(&l, &x), Some(BlockStatus::Connected));
    assert!(
        !matches!(
            outcome,
            TickOutcome::SendCreatedBlock(_) | TickOutcome::RelayReleasedBlock(_)
        ),
        "{outcome:?}"
    );
    assert_eq!(next, Some(T0 + 2 * I), "trigger (b) from q3's acceptance");
    let (outcome, _) = l.on_tick(T0 + 2 * I);
    let TickOutcome::SendCreatedBlock(created) = outcome else {
        panic!("the creation: {outcome:?}");
    };
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = l.stored_block(&created, &mut buf).expect("readable");
    assert_eq!(view.previous_hash(), &q3.view().hash()[..], "on q3");
}

/// Story 9.7 AC4.2 — the same call with a failed switch in it: `f3`, forged
/// and worth more, stands beside `q3` on `q2`. The release of `x` connects
/// both; `f3` is attempted and deleted, the retry takes `q3`, and `x`, no
/// longer the head, is not relayed.
#[test]
fn a_release_that_ends_on_another_head_through_the_retry_is_not_relayed() {
    let storage = FaultyStorage {
        inner: local_storage(1),
        failing_read_slot: NONE_REF,
        corrupt: false,
        fail_saves: false,
    };
    let (mut g, mut l, blocks) = support_chain_on(1, storage, 16, |_| {});
    clock(&mut l);
    let x = deviation_after(&g, &blocks[5], 4, 61);
    let q2 = top_credits(&g, &blocks[5], &[1], 71);
    assert_eq!(receive(&mut g, &q2), ReceiveBlockOutcome::AcceptedSilently);
    let q3 = top_credits(&g, &q2, &[1], 81);
    let creator = q3.view().creator();
    let f3 = valued_by(7, q2.view().hash(), 50_000, 91, creator, key_of(creator));
    assert_eq!(l.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    let _ = l.receive_block(q2.view(), T0 + 20);
    l.storage.failing_read_slot = slot(&l, &q2);
    let _ = l.receive_block(q3.view(), T0 + 30);
    let _ = l.receive_block(f3.view(), T0 + 40);
    l.storage.failing_read_slot = NONE_REF;
    assert_eq!(status_of(&l, &q2), Some(BlockStatus::Stored));
    assert_eq!(status_of(&l, &f3), Some(BlockStatus::Stored));
    let before = counted(&SWITCH_ATTEMPTS);
    logging::listen();
    let (outcome, _) = l.on_tick(T0 + I);
    logging::said(
        &["released"],
        &[std::format!(
            "DEBUG released block={} result=replaced cause=none",
            logging::name(&x)
        )],
    );
    assert_eq!(counted(&SWITCH_ATTEMPTS) - before, 2, "`f3`, then `q3`");
    assert_eq!(status_of(&l, &f3), None);
    assert_eq!(head_of(&l), (7, q3.view().hash()));
    assert_eq!(status_of(&l, &x), Some(BlockStatus::Connected));
    assert!(
        !matches!(
            outcome,
            TickOutcome::SendCreatedBlock(_) | TickOutcome::RelayReleasedBlock(_)
        ),
        "{outcome:?}"
    );
}

/// AC3 (code review RD4) — the intake's whole step includes the FR37 vote
/// step, run and undone: a held block's apply that refuses on its own
/// content (an accumulated-vote overflow) is exact evidence — inverted,
/// not stored, `Rejected(InvalidEvidence)`; a valid held block leaves the
/// engine as it was.
#[test]
fn a_held_blocks_vote_step_runs_and_is_undone_at_intake() {
    let (mut bc, b1) = paced();
    let x = small(2, b1.view().hash(), 7);
    let before = engine_votes(&bc);
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    assert_eq!(engine_votes(&bc), before, "applied, then undone");
    assert_eq!(accepted(&bc, &x), Some(true));

    // Node #0, creator and top, at `V`: its interest still fits — the header
    // check (the derive half) grows only that — but the apply then adds the
    // `vote_scale` credit `x`'s transfer names it for, before the creator
    // reset, and overflows.
    let big = u32::MAX - 1_500;
    let (mut bc, b1) = paced();
    bc.vote_engine.set_accumulated_vote_for_test(0, big);
    let before = engine_votes(&bc);
    let (mut replica, _) = paced();
    replica.vote_engine.set_accumulated_vote_for_test(0, big);
    let x = resign(
        &tx_block(2, b1.view().hash(), 0, votes_for(2, 0, 1, 7)),
        0,
        vote_snapshot(big),
        1,
    );
    assert_eq!(step_reason(&mut bc, &x), None, "the derive half passes");
    let (outcome, next) = bc.receive_block(x.view(), T0 + 10);
    assert_eq!(
        outcome,
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(status_of(&bc, &x), None, "not stored");
    assert_eq!(engine_votes(&bc), before);
    assert!(
        bc.node_info == replica.node_info,
        "the derivation was inverted"
    );
    assert_eq!(instant(next), Some(PARKED), "nothing to release");
}

// --- AC5: the one-per-call precedence -----------------------------------------

/// AC5 (M6) — a release and a creation due together: the release first. On
/// Story 6.4's chain the local node #1 tops the order at #5 and holds a
/// transaction, so its creation is due at `t_accept + ID 1`; proposer 4's
/// small deviation on #5 arrived early and is held until the same instant
/// (ID 1 is both windows, DEC-458). The tick releases it; a creation first
/// would have built on the head the release replaces.
#[test]
fn a_release_comes_before_a_creation() {
    let (g, mut l, blocks) = support_chain_on(1, local_storage(1), 16, |_| {});
    clock(&mut l);
    let pending = transfer_by(0, 1, 1, 500, 5, TEST_TRANSFER_FEE, 1, 1);
    let tx = TransactionView::from_bytes(pending.as_bytes()).expect("a transaction");
    let (_, next) = l.receive_transaction(tx, T0);
    assert_eq!(instant(next), Some(T0 + I), "the creation term");
    let d6 = deviation_after(&g, &blocks[5], 4, 61);
    let (outcome, next) = l.receive_block(d6.view(), T0 + 10);
    assert_eq!(outcome, deferred(I - 10));
    assert_eq!(instant(next), Some(T0 + I), "both due at T0 + ID 1");
    assert_eq!(
        l.creation_instant(T0 + 10, Creation::Open, &mut None),
        Some(T0 + I)
    );

    let (outcome, next) = l.on_tick(T0 + I);
    assert_eq!(relayed(&l, &outcome), Some(d6.view().hash()));
    assert_eq!(head_of(&l), (6, d6.view().hash()));
    // Code review P8: the call's `NextCall` is the registry on the new head
    // — node #1 does not top the order at #7, so no creation is armed. The
    // released `d6` opens a run at 6 on the same anchor #5, so position 6's
    // grace schedule goes on (DEC-489), armed by the transfer: its first
    // expiry is the call's term (Story 8.5, DEC-491).
    assert_eq!(l.creation_instant(T0 + I, Creation::Open, &mut None), None);
    let expiry = l.rank_instant(1).expect("armed");
    assert!(expiry > T0 + I);
    assert_eq!(instant(next), Some(expiry));
}

/// AC5 (code review P8) — after a release the creation reads the new head,
/// on the next call: node #0's pending transfer, its held block `x` (no
/// creation while its own child is held, DEC-451), the release at
/// `T0 + ID 1` returns the creation term from `x`'s acceptance, and the
/// call at that instant builds on `x`.
#[test]
fn after_a_release_the_creation_builds_on_the_new_head_next_call() {
    let (mut bc, b1) = paced();
    let pending = transfer_by(0, 1, 0, 99, 1, TEST_TRANSFER_FEE, 0, 1);
    let tx = TransactionView::from_bytes(pending.as_bytes()).expect("a transaction");
    let _ = bc.receive_transaction(tx, T0);
    let x = small(2, b1.view().hash(), 7);
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    let (outcome, next) = bc.on_tick(T0 + I);
    assert_eq!(relayed(&bc, &outcome), Some(x.view().hash()));
    assert_eq!(instant(next), Some(T0 + 2 * I), "trigger (b) from x");
    let (outcome, _) = bc.on_tick(T0 + 2 * I);
    let TickOutcome::SendCreatedBlock(created) = outcome else {
        panic!("the creation: {outcome:?}");
    };
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = bc.stored_block(&created, &mut buf).expect("readable");
    assert_eq!(
        view.previous_hash(),
        &x.view().hash()[..],
        "on the new head"
    );
}

/// AC5 — a creation and a parent recovery due together: the block, with the
/// recovery's past instant as the `NextCall` (at once), then the request.
#[test]
fn a_creation_comes_before_a_parent_recovery() {
    let (mut bc, _) = paced();
    let pending = transfer_by(0, 1, 0, 99, 1, TEST_TRANSFER_FEE, 0, 1);
    let tx = TransactionView::from_bytes(pending.as_bytes()).expect("a transaction");
    let _ = bc.receive_transaction(tx, T0);
    let orphan = node_transfer_block(9, 3, 8, 7);
    let (_, next) = bc.receive_block(orphan.view(), T0 + 10);
    assert!(matches!(next, NextCall::At(at) if at <= T0 + I));
    let now = T0 + I;
    let (outcome, next) = bc.on_tick(now);
    assert!(
        matches!(outcome, TickOutcome::SendCreatedBlock(_)),
        "{outcome:?}"
    );
    assert!(
        matches!(next, NextCall::At(at) if at <= now),
        "the recovery is due at once: {:?}",
        instant(next)
    );
    assert_eq!(instant(next), instant(bc.next_parent_recovery_call()));
    let (outcome, _) = bc.on_tick(now);
    assert!(
        matches!(outcome, TickOutcome::SendParentRecoveryRequest(_)),
        "{outcome:?}"
    );
}

/// AC5 — a parent recovery and a replenishment due together: the request,
/// with the replenishment's instant as the `NextCall` (at once), then the
/// replenishment request.
#[test]
fn a_parent_recovery_comes_before_a_replenishment() {
    let (mut bc, _, _) = ready_genesis(16);
    bc.t_accept = T0;
    let orphan = node_transfer_block(9, 3, 8, 7);
    let _ = bc.receive_block(orphan.view(), T0);
    let scheduled = bc.replenishment_at;
    assert!(scheduled <= T0 + 500_000, "drawn within ID 22");
    let now = T0 + I;
    let (outcome, next) = bc.on_tick(now);
    assert!(
        matches!(outcome, TickOutcome::SendParentRecoveryRequest(_)),
        "{outcome:?}"
    );
    assert_eq!(instant(next), Some(scheduled), "the replenishment, at once");
    let (outcome, next) = bc.on_tick(now);
    assert_eq!(outcome, TickOutcome::SendMempoolReplenishmentRequest);
    assert_eq!(bc.replenishment_at, now + 2 * 500_000);
    assert!(matches!(next, NextCall::At(at) if at > now));
}
