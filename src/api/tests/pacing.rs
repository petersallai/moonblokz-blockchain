//! Story 8.4 — FR9 pacing: the verdict at intake (AC3, DEC-455), the release
//! on the tick (AC4, DEC-456, DEC-457) and the one-per-call precedence (AC5,
//! DEC-458).

use super::creation::PARKED;
use super::intake::transfer_by;
use super::mempool_drive::in_pool;
use super::*;
use crate::api::creation::Creation;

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
fn a_small_early_block_is_deferred_with_the_exact_wait() {
    let (mut bc, b1) = paced();
    let (replica, _) = paced();
    let x = small(2, b1.view().hash(), 7);
    let (outcome, next) = bc.receive_block(x.view(), T0 + 10);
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

/// AC3 — the content conditions: only a transaction block with an ordinary
/// transaction paces. A chain-config block, a balance block and a block
/// carrying only a zero-input (carry-forward) complex transaction do not.
#[test]
fn only_a_block_with_an_ordinary_transaction_paces() {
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
        None,
        "carry-forward only"
    );
    let spend = utxo_tx(2, &[(1, 0, 10)], None, &[Ok(5)]);
    let spend_block = complex_tx_block(2, prev, 0, 0, &[&spend]);
    assert_eq!(
        bc.pace_wait(&spend_block.view(), early),
        Some(I - 10),
        "a complex transaction with an input is ordinary"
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
    let tx = utxo_tx(4, &[(3, 1, 40 + CX_FEE)], None, &[Err((1, 40))]);
    let spend = by_top(&bc, &complex_tx_block(4, mint.view().hash(), 0, 0, &[&tx]));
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
    assert_eq!(head_of(&bc), (4, spend.view().hash()));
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
    assert!(
        bc.pace_wait(&s3.view(), T0 + 10).is_some(),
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
    assert_eq!(instant(next), Some(PARKED), "nothing else to release");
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
    assert_eq!(instant(next), Some(PARKED), "no release term");
}

/// AC4 (D3) — the released block's own small Stored child is held again,
/// from the release (`origin = now`), and released by a later tick.
#[test]
fn a_released_blocks_small_child_is_held_again_from_the_release() {
    let (mut bc, b1) = paced();
    let x = small(2, b1.view().hash(), 7);
    let y = small(3, x.view().hash(), 8);
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    assert_eq!(
        bc.receive_block(y.view(), T0 + 20).0,
        ReceiveBlockOutcome::AcceptedSilently,
        "a child of a Stored block is no head extension"
    );
    let released = T0 + I;
    let (outcome, next) = bc.on_tick(released);
    assert_eq!(relayed(&bc, &outcome), Some(x.view().hash()));
    assert_eq!(status_of(&bc, &y), Some(BlockStatus::Stored), "held again");
    assert_eq!(instant(next), Some(released + I));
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

/// AC4 (DEC-456) — the tick relays only a block that is the active head at
/// the end of the call: here the continuation goes on to the released
/// block's full child, which becomes the head, so nothing is relayed.
#[test]
fn a_released_block_that_is_not_the_head_at_the_end_is_not_relayed() {
    let (mut bc, b1) = two_transfer_chain();
    let x = small(2, b1.view().hash(), 7);
    let c = full(3, x.view().hash(), 8);
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    assert_eq!(
        bc.receive_block(c.view(), T0 + 20).0,
        ReceiveBlockOutcome::AcceptedSilently
    );
    let (outcome, _) = bc.on_tick(T0 + I);
    assert_eq!(outcome, TickOutcome::Idle);
    assert_eq!(head_of(&bc), (3, c.view().hash()));
    assert_eq!(status_of(&bc, &x), Some(BlockStatus::Active));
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
    assert_eq!(l.creation_instant(T0 + 10, Creation::Open), Some(T0 + I));

    let (outcome, _) = l.on_tick(T0 + I);
    assert_eq!(relayed(&l, &outcome), Some(d6.view().hash()));
    assert_eq!(head_of(&l), (6, d6.view().hash()));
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
    assert_eq!(bc.replenishment_at, now + 500_000);
    assert!(matches!(next, NextCall::At(at) if at > now));
}
