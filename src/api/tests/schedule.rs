//! Story 8.4 — the FR46 deadline registry (AC1, DEC-454), the every-entry
//! rule (AC2), the approval-evidence emission (AC6, DEC-459, DEC-460), the
//! replenishment request and its snapshot (AC7, DEC-461), the storage-save
//! failure (AC10, DEC-463) and the AR16 replay (AC12).

use super::creation::{PARKED, registration_by};
use super::intake::transfer_by;
use super::mempool_drive::{hash_of, put, submit};
use super::pacing::{I, T0, clock, deferred, instant, paced, relayed, small, two_transfer_percent};
use super::*;
use rand_xoshiro::rand_core::RngCore;

type O = ReceiveTransactionOutcome;
const F: u32 = TEST_TRANSFER_FEE;
/// ID 22's code-baked default: the replenishment interval.
pub(super) const ID22: u64 = 500_000;

// --- Fixtures ------------------------------------------------------------------

/// The `j` the next jitter draw from `bc`'s stream gives, without drawing.
fn next_jitter<S: StorageTrait>(bc: &Chain16<S>) -> u64 {
    bc.replenishment_jitter.clone().next_u64() % (ID22 + 1)
}

/// Story 6.4's chain as the non-creator node #5 (node #1 tops the order at
/// #5), ID 20 at [`two_transfer_percent`]: two of node #0's transfers reach
/// the threshold, one does not. Nothing scheduled, the head accepted at
/// [`T0`].
fn non_creator() -> (SupportChain, SupportChain, [Block; 6]) {
    let (g, mut l, blocks) = support_chain_on(5, local_storage(5), 16, |c| {
        c.add_literal(
            parameter::BLOCK_FILL_THRESHOLD_PERCENT,
            &[two_transfer_percent()],
        )
        .ok()
        .expect("a one-byte literal is well-formed");
    });
    l.t_accept = T0;
    l.replenishment_at = u64::MAX;
    (g, l, blocks)
}

/// Node #0's transfer to node #1 anchored at #5 (the support chain's head),
/// voting for node #1, at `fee`, made distinct by `comment`.
fn pay(fee: u32, comment: u64) -> NodeTransfer {
    transfer_by(0, 1, 1, 10, 5, fee, 1, comment)
}

fn submit_at<S: StorageTrait>(bc: &mut Chain16<S>, bytes: &[u8], now: u64) -> (O, NextCall) {
    let tx = TransactionView::from_bytes(bytes).expect("a transaction");
    bc.receive_transaction(tx, now)
}

/// Node #1's block at #6 on Story 6.4's #5 carrying `txs`.
fn top_block(g: &SupportChain, blocks: &[Block; 6], txs: &[&NodeTransfer]) -> Block {
    let template = tx_block(6, blocks[5].view().hash(), 0, |b| {
        for tx in txs {
            b.add_node_transfer(tx).ok().expect("add transfer");
        }
    });
    real_on(g, &template, 1, key_of(1))
}

/// IEEE CRC32 (reflected, polynomial `0xEDB88320`) — the FR30 `hash_crc32`.
pub(super) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

// --- AC1: one registry, computed --------------------------------------------------

/// AC1 — no term armed: `Idle`.
#[test]
fn no_armed_term_is_idle() {
    let mut bc = new_test_chain();
    let (outcome, next) = bc.on_tick(5);
    assert_eq!(outcome, TickOutcome::Idle);
    assert_eq!(instant(next), None);
    let tx = transfer_tx(2, 0, 7);
    assert_eq!(instant(submit_at(&mut bc, tx.as_bytes(), 6).1), None);
}

/// AC1 — the replenishment term alone: a Ready node with an empty mempool
/// and nothing else to do returns its drawn instant.
#[test]
fn the_replenishment_term_alone_returns_its_instant() {
    let (mut bc, _, _) = ready_genesis(16);
    bc.t_accept = T0;
    let j = next_jitter(&bc);
    let (outcome, next) = bc.on_tick(T0);
    assert_eq!(outcome, TickOutcome::Idle);
    assert_eq!(instant(next), Some(T0 + j));
}

/// AC1 (deferred-work 1030) — creation and parent recovery together in
/// Ready: the creator holds a candidate (due at `T0 + ID 1`) while a Stored
/// head waits for its parent. The earlier wins either way: first the
/// recovery; after a request close to the creation instant pushes the
/// recovery past it, the creation.
#[test]
fn the_earliest_of_recovery_and_creation_wins() {
    let (mut bc, _) = paced();
    let pending = transfer_by(0, 1, 0, 99, 1, F, 0, 1);
    let (_, next) = submit_at(&mut bc, pending.as_bytes(), T0);
    assert_eq!(instant(next), Some(T0 + I), "the creation term alone");
    let orphan = node_transfer_block(9, 3, 8, 7);
    let (_, next) = bc.receive_block(orphan.view(), T0 + 10);
    let recovery = instant(bc.next_parent_recovery_call()).expect("armed");
    assert!(recovery < T0 + I);
    assert_eq!(instant(next), Some(recovery), "the recovery is earlier");

    let (outcome, next) = bc.on_tick(T0 + I - 1_000);
    assert!(
        matches!(outcome, TickOutcome::SendParentRecoveryRequest(_)),
        "{outcome:?}"
    );
    assert!(instant(bc.next_parent_recovery_call()).expect("armed") > T0 + I);
    assert_eq!(instant(next), Some(T0 + I), "now the creation is earlier");
}

/// AC1 — a held paced child and a replenishment request: the earlier of the
/// release instant and the scheduled request wins, either way.
#[test]
fn the_earliest_of_release_and_replenishment_wins() {
    let (mut bc, b1) = paced();
    let x = small(2, b1.view().hash(), 7);
    assert_eq!(bc.receive_block(x.view(), T0 + 10).0, deferred(I - 10));
    bc.replenishment_at = T0 + 50;
    assert_eq!(instant(bc.on_tick(T0 + 20).1), Some(T0 + 50));
    bc.replenishment_at = T0 + I + 7;
    assert_eq!(instant(bc.on_tick(T0 + 30).1), Some(T0 + I));
}

// --- AC2: every entry returns the pending deadline -----------------------------

/// AC2 (deferred-work 587) — a Collecting node with a Stored head gets the
/// parent-recovery instant from `submit_local_transaction`'s not-Ready
/// return.
#[test]
fn submit_local_transaction_returns_the_pending_recovery() {
    let mut bc = new_test_chain();
    let orphan = node_transfer_block(5, 3, 4, 7);
    let _ = bc.receive_block(orphan.view(), 0);
    let tx = transfer_tx(2, 0, 7);
    let view = TransactionView::from_bytes(tx.as_bytes()).expect("a transaction");
    let (outcome, next) = bc.submit_local_transaction(view, 500);
    assert_eq!(
        outcome,
        LocalTransactionOutcome::Rejected(LocalRejectReason::NotReady)
    );
    let recovery = instant(bc.next_parent_recovery_call());
    assert!(recovery.is_some());
    assert_eq!(instant(next), recovery);
}

/// AC2 — a refused restart is terminal (an empty tree, nothing to
/// schedule): every entry returns `Idle`.
#[test]
fn a_refused_restart_returns_idle_from_every_entry() {
    let (_, mut storage, _) = test_backends();
    let cfg = chain_config_anchor_block(1, [0u8; 32]);
    let tampered = {
        let mut bytes = [0u8; MAX_BLOCK_SIZE];
        let exact = cfg.serialized_bytes();
        bytes[..exact.len()].copy_from_slice(exact);
        bytes[HEADER_SIZE + 2] ^= 0xFF;
        Block::from_bytes(&bytes[..exact.len()])
            .ok()
            .expect("still structurally a block")
    };
    storage
        .set_chain_configuration(&tampered)
        .ok()
        .expect("the control plane does not verify signatures");
    storage
        .save_block(0, &genesis_zero_block(1_000), false)
        .ok()
        .expect("save");
    let crypto = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("key");
    let mut bc = new_chain(
        crypto,
        storage,
        empty_chain_config(TestChain::BUILD_LIMITS),
        5,
        0,
    );
    let (outcome, next) = bc.initialize_from_storage(500);
    assert!(matches!(outcome, InitOutcome::Rejected(_)));
    assert_eq!(instant(next), None, "initialize_from_storage");
    let block = node_transfer_block(5, 3, 4, 7);
    assert_eq!(instant(bc.receive_block(block.view(), 600).1), None);
    let message = support_by(1, 4, 6, [7; 32]);
    let body = body_of(&message);
    let support = SupportView::from_bytes(&body).expect("one body");
    assert_eq!(instant(bc.receive_support(support, 700).1), None);
    assert_eq!(instant(bc.on_tick(800).1), None, "on_tick");
    let tx = transfer_tx(2, 0, 7);
    assert_eq!(instant(submit_at(&mut bc, tx.as_bytes(), 900).1), None);
    let view = TransactionView::from_bytes(tx.as_bytes()).expect("a transaction");
    assert_eq!(instant(bc.submit_local_transaction(view, 1_000).1), None);
}

// --- AC6: approval-evidence emission ---------------------------------------------

/// AC6 (M10, M11) — a support that completes the package returns
/// `NextCall::At(now)`; the tick emits the evidence block from the creation
/// slot without verifying its aggregate (D7), the proposer's accumulator is
/// released, and a second node accepts the same bytes (I-15), verifying the
/// aggregate in full.
#[test]
fn a_completing_support_emits_the_evidence_on_the_tick() {
    let (mut g, mut l, _, d, d_idx) = proposer_chain(4);
    l.replenishment_at = PARKED;
    accumulate(&mut l, &d, d_idx, 1);
    let now = 7_777_777;
    assert_eq!(l.run_step(now).map(|(tip, _)| tip), None, "incomplete");
    let second = l.approval.members()[1];
    let message = support_by(second, 4, 6, d.view().hash());
    let body = body_of(&message);
    let (outcome, next) = l.receive_support(SupportView::from_bytes(&body).expect("body"), now);
    assert_eq!(outcome, ReceiveSupportOutcome::Accepted);
    assert_eq!(instant(next), Some(now), "the evidence is due at once");

    let aggregates = counted(&AGGREGATE_VERIFICATIONS);
    let (outcome, _) = l.on_tick(now);
    let TickOutcome::SendCreatedBlock(created) = outcome else {
        panic!("the evidence block: {outcome:?}");
    };
    assert_eq!(
        counted(&AGGREGATE_VERIFICATIONS),
        aggregates,
        "D7: the own aggregate is not verified again"
    );
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = l.stored_block(&created, &mut buf).expect("readable");
    let e = Block::from_bytes(view.serialized_bytes())
        .ok()
        .expect("a block");
    assert_eq!(e.view().payload_type(), PAYLOAD_TYPE_APPROVAL);
    assert_eq!(head_of(&l), (7, e.view().hash()));
    assert!(l.approval_live().is_err(), "released");

    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    let aggregates = counted(&AGGREGATE_VERIFICATIONS);
    assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        counted(&AGGREGATE_VERIFICATIONS) - aggregates,
        1,
        "a peer verifies it"
    );
    assert_eq!(head_of(&g), (7, e.view().hash()));
}

/// AC6 — an incomplete package arms no evidence call and the tick builds
/// nothing.
#[test]
fn an_incomplete_package_arms_no_evidence_call() {
    let (_, mut l, _, d, d_idx) = proposer_chain(4);
    l.replenishment_at = PARKED;
    accumulate(&mut l, &d, d_idx, 1);
    let now = 7_777_777;
    assert_eq!(l.run_step(now).map(|(tip, _)| tip), None);
    let stored = l.blocks.len();
    let (outcome, _) = l.on_tick(now);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(l.blocks.len(), stored, "nothing built");
    assert!(l.approval_live().is_ok());
}

/// AC6 (D6), Story 9.3 AC2 — a complete package whose next extension owes
/// an obligation (proposer 4's `d@7` on `W = 8` drops block #0, node #0's
/// seed source) arms no evidence call: the run's step is the balance
/// replay, which the tick makes on `d` in the run's override form (FR27),
/// and the evidence waits for its FR29 pacing.
#[test]
fn an_obligated_run_arms_no_evidence_call() {
    let (mut g, mut l, blocks) = support_chain_on(4, local_storage(4), 8, |_| {});
    let b6 = normal_after(&g, &blocks[5], 1, 2);
    for node in [&mut g, &mut l] {
        assert_eq!(receive(node, &b6), ReceiveBlockOutcome::AcceptedSilently);
    }
    let d = deviation_after(&g, &b6, 4, 1);
    assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
    let d_idx = l.blocks.find(7, &d.view().hash()).expect("held");
    l.replenishment_at = PARKED;
    accumulate(&mut l, &d, d_idx, 2);
    let now = 7_777_777;
    assert!(
        matches!(l.run_step(now), Some((tip, ApprovalStep::Replay)) if tip == d_idx),
        "the replay, not the evidence"
    );
    let (outcome, next) = l.on_tick(now);
    let TickOutcome::SendCreatedBlock(created) = outcome else {
        panic!("the balance replay: {outcome:?}");
    };
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = l.stored_block(&created, &mut buf).expect("readable");
    assert_eq!(view.payload_type(), PAYLOAD_TYPE_BALANCE);
    assert_eq!(view.previous_hash(), &d.view().hash()[..], "on d");
    assert_eq!(
        (view.first_voted_node(), view.consumed_votes()),
        (4, 0),
        "the override form"
    );
    assert_ne!(instant(next), Some(now), "no evidence call at once");
}

/// AC6, code review RD2 — DEC-200's sibling case: proposer 2's complete
/// package on `d`, held off the active chain under node 5's heavier `y@6`.
/// The tick builds the evidence on `d` (the run's tip), admits it under `d`
/// as a side block with bit 6 (D7 for the switch replay), and runs FR22 in
/// the same call: the evidence makes `d`'s branch the heavier, the switch
/// replays it without verifying the aggregate, and it is emitted as the
/// active head. The next tick has nothing to do.
#[test]
fn the_sibling_cases_evidence_is_admitted_under_its_tip_and_switched_to() {
    let (_, mut l, _, d, d_idx, y) = sibling_proposer();
    l.replenishment_at = PARKED;
    accumulate(&mut l, &d, d_idx, 2);
    let now = 7_777_777;
    assert_eq!(head_of(&l), (6, y.view().hash()));
    assert_eq!(
        l.run_step(now).map(|(tip, _)| tip),
        Some(d_idx),
        "the run's tip is d"
    );
    let aggregates = counted(&AGGREGATE_VERIFICATIONS);
    let (outcome, next) = l.on_tick(now);
    let TickOutcome::SendCreatedBlock(created) = outcome else {
        panic!("the evidence block: {outcome:?}");
    };
    assert_eq!(
        counted(&AGGREGATE_VERIFICATIONS),
        aggregates,
        "neither the admission nor the switch replay verifies the own aggregate"
    );
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = l.stored_block(&created, &mut buf).expect("readable");
    let e = Block::from_bytes(view.serialized_bytes())
        .ok()
        .expect("a block");
    assert_eq!(e.view().payload_type(), PAYLOAD_TYPE_APPROVAL);
    assert_eq!(e.view().previous_hash(), &d.view().hash()[..], "on d");
    assert_eq!(head_of(&l), (7, e.view().hash()), "switched to d's branch");
    assert_eq!(status_of(&l, &y), Some(BlockStatus::Connected));
    let e_idx = slot(&l, &e);
    assert!(l.blocks.get(e_idx).expect("e").is_signatures_accepted());
    assert!(l.approval_live().is_err(), "released");
    assert_ne!(instant(next), Some(now), "no evidence call is left");
    assert_eq!(l.on_tick(now).0, TickOutcome::Idle);
    // An accumulator that ended with its evidence is not given up, whatever
    // comes later.
    super::logging::listen();
    l.non_conflict.raise_floor(6);
    assert!(l.approval_live_ram().is_err(), "ended as far as RAM tells");
    l.record_support_state();
    super::logging::said::<&str>(&["approval"], &[]);
}

/// `block` held in `bc` as a Stored child of `parent` that no rule has
/// judged — what a walk fault at intake leaves (Tier 2's run rules read the
/// ancestry, so an unreadable one keeps the block Stored for a later
/// judgement, Story 6.7 D4). Its bytes read back. Returns its slot.
fn unjudged_child<S: StorageTrait>(bc: &mut Chain16<S>, block: &Block, parent: u32) -> u32 {
    let view = block.view();
    let mut entry = BlockEntry::new(view.hash(), parent, view.sequence());
    entry.set_payload_type(view.payload_type());
    entry.set_len(block.len() as u32);
    let idx = bc.blocks.insert(entry).expect("a free slot");
    bc.blocks.adjust_head_ref_count(parent, 1);
    bc.storage.save_block(idx, block, false).ok().expect("save");
    idx
}

/// Code review (2026-12-12), DEC-200's sibling case — another node's block
/// held unjudged above `d` (the run rules would refuse it) is not the run's
/// tip, though it is higher: the evidence is built on `d`. Taken as the
/// tip, the builder would refuse it, and the armed evidence term would
/// starve the ordinary block while it stays Stored.
#[test]
fn an_unjudged_foreign_block_above_d_does_not_carry_the_sibling_evidence() {
    let (g, mut l, _, d, d_idx, y) = sibling_proposer();
    let foreign = normal_after(&g, &d, 3, 9);
    unjudged_child(&mut l, &foreign, d_idx);
    assert_eq!(head_of(&l), (6, y.view().hash()), "still on y");
    l.replenishment_at = PARKED;
    accumulate(&mut l, &d, d_idx, 2);
    let now = 7_777_777;
    assert_eq!(
        l.run_step(now).map(|(tip, _)| tip),
        Some(d_idx),
        "the run's tip is d"
    );
    let (outcome, _) = l.on_tick(now);
    let TickOutcome::SendCreatedBlock(created) = outcome else {
        panic!("the evidence block: {outcome:?}");
    };
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = l.stored_block(&created, &mut buf).expect("readable");
    assert_eq!(view.payload_type(), PAYLOAD_TYPE_APPROVAL);
    assert_eq!(view.previous_hash(), &d.view().hash()[..], "on d");
}

/// Code review (2026-12-12), DEC-200's sibling case — an own block and
/// another node's unjudged block at the same height above `d`: the own block
/// is the run's tip whatever their slots (the foreign one sits in the higher
/// slot, which the former sequence-then-slot choice would have taken).
/// Story 9.2 AC4 (RD-B, deferred-work 1050): while that own tip is Stored,
/// the run has no tip — building lower would twin it — and once it is
/// Connected (judged) it is the tip again.
#[test]
fn the_sibling_run_tip_is_the_own_block_at_a_tied_height() {
    let (g, mut l, _, d, d_idx, _) = sibling_proposer();
    let own = normal_after(&g, &d, l.local_node_id, 11);
    let foreign = normal_after(&g, &d, 3, 9);
    let own_idx = unjudged_child(&mut l, &own, d_idx);
    let foreign_idx = unjudged_child(&mut l, &foreign, d_idx);
    assert!(
        foreign_idx > own_idx,
        "the foreign block wins a slot tie-break"
    );
    assert!(
        l.evidence_run_tip(d_idx, 6).is_none(),
        "RD-B: a Stored own tip waits for its judgement"
    );
    assert!(l.blocks.set_status(own_idx, BlockStatus::Connected));
    // What the own emission of `own` records (DEC-538).
    (l.run_obligation, l.run_obligation_tip) = (Some(TailObligation::None), own_idx);
    let (tip, _) = l.evidence_run_tip(d_idx, 6).expect("a tip");
    assert_eq!(tip, own_idx);
}

/// Story 9.2 AC4 (RD-B) — with a complete package and the own block above
/// `d` Stored, the run step arms nothing and the tick builds nothing on `d`
/// (it would twin the own block); judged Connected, the run step names it.
/// (The build on a judged own tip: `the_sibling_runs_replays_are_built_at_
/// its_off_chain_tip`, on real run blocks.)
#[test]
fn a_stored_own_tip_arms_no_evidence_until_it_is_judged() {
    let (g, mut l, _, d, d_idx, _) = sibling_proposer();
    l.replenishment_at = PARKED;
    accumulate(&mut l, &d, d_idx, 2);
    let own = normal_after(&g, &d, l.local_node_id, 11);
    let own_idx = unjudged_child(&mut l, &own, d_idx);
    let now = 7_777_777;
    assert_eq!(l.run_step(now), None, "no term");
    let stored = l.blocks.len();
    let (outcome, _) = l.on_tick(now);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(l.blocks.len(), stored, "nothing built on d");
    assert!(l.blocks.set_status(own_idx, BlockStatus::Connected));
    // What the own emission of `own` records (DEC-538).
    (l.run_obligation, l.run_obligation_tip) = (Some(TailObligation::None), own_idx);
    assert_eq!(l.run_step(now), Some((own_idx, ApprovalStep::Evidence)));
}

/// AC6, code review RD3 (premise checked) — an accumulator the reads kill (a
/// validated `u` block at `p`) while its RAM half is still live arms no
/// evidence call: `run_step` reads both halves (`approval_step` →
/// `approval_live`), so no root returns `At(now)` for it and the tick
/// builds nothing for it.
#[test]
fn an_accumulator_the_reads_kill_arms_no_evidence_call() {
    let (_, mut l, blocks, d, d_idx) = proposer_chain(4);
    l.replenishment_at = PARKED;
    accumulate(&mut l, &d, d_idx, 2);
    let now = 7_777_777;
    assert_eq!(
        l.run_step(now).map(|(tip, _)| tip),
        Some(d_idx),
        "the control"
    );
    let u = u_block(&blocks, &[&d]);
    super::logging::listen();
    let (outcome, next) = l.receive_block(u.view(), now);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(l.approval_live_ram(), Ok(d_idx), "the RAM half is live");
    assert!(l.approval_live().is_err(), "the reads are not");
    assert_eq!(l.run_step(now).map(|(tip, _)| tip), None);
    assert_ne!(instant(next), Some(now), "no evidence call");
    let stored = l.blocks.len();
    let (outcome, next) = l.on_tick(now);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(l.blocks.len(), stored, "nothing built");
    super::logging::told_once("WARN approval state=given-up", &d, "cause=regular-block");
    assert_ne!(instant(next), Some(now));
}

// --- AC7: the replenishment request ------------------------------------------------

/// AC7 (M13, M9) — below the threshold the first request waits the seeded
/// jitter `j ∈ [0, ID 22]` (reproducible: an identical node draws the same),
/// then comes every 2 × ID 22 (DEC-617).
#[test]
fn the_first_request_waits_the_seeded_jitter_then_every_interval() {
    let (mut bc, _, _) = ready_genesis(16);
    let (twin, _, _) = ready_genesis(16);
    bc.t_accept = T0;
    let j = next_jitter(&bc);
    assert_eq!(next_jitter(&twin), j, "reproducible from the seed");
    assert!(j > 0 && j <= ID22, "a non-trivial draw: {j}");
    assert_eq!(instant(bc.on_tick(T0).1), Some(T0 + j));
    assert_eq!(bc.on_tick(T0 + j - 1).0, TickOutcome::Idle, "not before");
    let (outcome, next) = bc.on_tick(T0 + j);
    assert_eq!(outcome, TickOutcome::SendMempoolReplenishmentRequest);
    assert_eq!(
        instant(next),
        Some(T0 + j + 2 * ID22),
        "then every 2 × ID 22"
    );
    assert_eq!(
        bc.on_tick(T0 + j + 2 * ID22 - 1).0,
        TickOutcome::Idle,
        "not before"
    );
    let (outcome, next) = bc.on_tick(T0 + j + 2 * ID22);
    assert_eq!(outcome, TickOutcome::SendMempoolReplenishmentRequest);
    assert_eq!(instant(next), Some(T0 + j + 4 * ID22));
}

/// Story 10.4 AC10.4 — twice the largest ID 22 does not overflow.
#[test]
fn the_request_period_is_twice_the_largest_interval() {
    let mut builder = window_config_builder(16);
    builder
        .add_literal(
            parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS,
            &u32::MAX.to_le_bytes(),
        )
        .ok()
        .expect("ID 22");
    let (crypto, storage, chain_config) = test_backends();
    let mut bc = new_chain(crypto, storage, chain_config, 0, 0);
    let _ = bc
        .process_genesis(CURRENCY, builder.content())
        .ok()
        .expect("genesis");
    let _ = bc.on_tick(T0);
    let at = bc.replenishment_at;
    assert_eq!(
        bc.on_tick(at).0,
        TickOutcome::SendMempoolReplenishmentRequest
    );
    assert_eq!(bc.replenishment_at, at + 2 * u64::from(u32::MAX));
}

/// AC7 — two nodes with different seeds draw different jitters.
#[test]
fn different_seeds_draw_different_jitters() {
    let draw = |seed: u64| {
        let (crypto, storage, chain_config) = test_backends();
        let mut bc = new_chain(crypto, storage, chain_config, 0, seed);
        let _ = bc
            .process_genesis(CURRENCY, window_config_builder(16).content())
            .ok()
            .expect("genesis");
        next_jitter(&bc)
    };
    assert_ne!(draw(0), draw(1));
}

/// AC7 (M15) — an excursion above the threshold and back below within 2 × ID 22
/// of the last request does not bring the next one sooner than that request
/// + 2 × ID 22: the future instant is kept above the threshold.
#[test]
fn an_excursion_above_never_requests_sooner_than_the_interval() {
    let (g, mut l, blocks) = non_creator();
    let _ = l.on_tick(T0);
    let first = l.replenishment_at;
    assert_eq!(
        l.on_tick(first).0,
        TickOutcome::SendMempoolReplenishmentRequest
    );
    assert_eq!(l.replenishment_at, first + 2 * ID22);
    let (a, b) = (pay(F, 1), pay(F, 2));
    for tx in [&a, &b] {
        assert_eq!(
            submit_at(&mut l, tx.as_bytes(), first + 10).0,
            O::AcceptedToMempool
        );
    }
    assert!(!l.replenishment_below(), "above the threshold");
    assert_eq!(
        l.replenishment_at,
        first + 2 * ID22,
        "a future instant is kept"
    );
    let block = top_block(&g, &blocks, &[&a, &b]);
    let (outcome, _) = l.receive_block(block.view(), first + 20);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert!(l.replenishment_below(), "back below");
    assert_eq!(
        l.replenishment_at,
        first + 2 * ID22,
        "no fresh, sooner draw"
    );
}

/// AC7 (M14) — a scheduled instant that elapses while the content is above
/// the threshold, with no root in between, is cancelled at the start of the
/// root that drops it below: that root draws a fresh jitter, not an
/// immediate request.
#[test]
fn an_instant_elapsed_above_is_redrawn_at_the_drop() {
    let (g, mut l, blocks) = non_creator();
    let mut stream = l.replenishment_jitter.clone();
    let j0 = stream.next_u64() % (ID22 + 1);
    let j1 = stream.next_u64() % (ID22 + 1);
    assert!(j0 > 1 && j1 > 0, "non-trivial draws: {j0}, {j1}");
    let _ = l.on_tick(T0);
    let scheduled = l.replenishment_at;
    assert_eq!(scheduled, T0 + j0);
    let (a, b) = (pay(F, 1), pay(F, 2));
    for tx in [&a, &b] {
        assert_eq!(
            submit_at(&mut l, tx.as_bytes(), T0 + 1).0,
            O::AcceptedToMempool
        );
    }
    assert_eq!(l.replenishment_at, scheduled, "kept: still in the future");
    let drop = scheduled + 100;
    let block = top_block(&g, &blocks, &[&a, &b]);
    let (outcome, next) = l.receive_block(block.view(), drop);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(l.replenishment_at, drop + j1, "a fresh jitter");
    assert_eq!(instant(next), Some(drop + j1));
}

/// AC7 (M8) — at or above the threshold nothing is requested: the instant
/// the first (below) transaction's root drew is cancelled once it passes,
/// and nothing is scheduled again.
#[test]
fn at_or_above_the_threshold_nothing_is_requested() {
    let (_, mut l, _) = non_creator();
    for (i, tx) in [pay(F, 1), pay(F, 2)].iter().enumerate() {
        assert_eq!(
            submit_at(&mut l, tx.as_bytes(), T0 + i as u64).0,
            O::AcceptedToMempool
        );
    }
    assert!(l.replenishment_at <= T0 + ID22, "drawn while below");
    // Story 8.5: node #5 is rank 1, admitted to create from its first grace
    // expiry; signing with another key it creates nothing (DEC-446), and the
    // expiries past the roster leave no grace term.
    l.crypto = Crypto::new([key_of(9); PRIVATE_KEY_SIZE])
        .ok()
        .expect("a key");
    let (outcome, next) = l.on_tick(T0 + 10 * ID22);
    assert_eq!(outcome, TickOutcome::Idle);
    assert_eq!(instant(next), None);
    assert_eq!(l.replenishment_at, u64::MAX);
}

/// AC7 (M7) — outside Ready nothing is scheduled: a Collecting node's
/// `NextCall` is its parent recovery alone.
#[test]
fn collecting_schedules_no_replenishment() {
    let mut bc = new_test_chain();
    let orphan = node_transfer_block(5, 3, 4, 7);
    let (_, next) = bc.receive_block(orphan.view(), 0);
    assert_eq!(bc.replenishment_at, u64::MAX);
    assert_eq!(instant(next), instant(bc.next_parent_recovery_call()));
    let (outcome, _) = bc.on_tick(10 * ID22);
    assert!(
        matches!(outcome, TickOutcome::SendParentRecoveryRequest(_)),
        "{outcome:?}"
    );
    assert_eq!(bc.replenishment_at, u64::MAX);
}

/// AC7 — not gated on the creator role: the creator (genesis node #0) and a
/// non-creator (node #5 on Story 6.4's chain) both request.
#[test]
fn a_creator_and_a_non_creator_both_request() {
    let (mut creator, _, _) = ready_genesis(16);
    creator.t_accept = T0;
    let (_, mut other, _) = non_creator();
    let _ = creator.on_tick(T0);
    let _ = other.on_tick(T0);
    let at = creator.replenishment_at;
    assert_eq!(
        creator.on_tick(at).0,
        TickOutcome::SendMempoolReplenishmentRequest
    );
    let at = other.replenishment_at;
    assert_eq!(
        other.on_tick(at).0,
        TickOutcome::SendMempoolReplenishmentRequest
    );
}

/// AC7 — the snapshot is the includable set at the next sequence in FR45
/// order, each value `crc32_ieee(hash)`, truncated to the caller's buffer.
/// After the clean #6 ([`support_to_clean_slot`]) the next block #7 is a
/// clean slot (`s ≡ K − 1 (mod K)`, `K = clean_slot_spacing(TEST_H)` = 4,
/// DEC-502): an unclean registration, a future-anchored entry and a Deferred
/// one — each ranked above the listed transfers — are left out. (Expiry is
/// the same `includable` predicate, pinned by the fill's tests; no entry can
/// expire at #7 on `W = 16`.)
#[test]
fn the_snapshot_lists_the_includable_set_in_fr45_order() {
    let (mut g, mut l, blocks) = support_chain_on(1, local_storage(1), TEST_W, |_| {});
    support_to_clean_slot(&mut g, &mut l, &blocks[5]);
    let (hi, mid, lo) = (pay(4 * F, 1), pay(3 * F, 2), pay(2 * F, 3));
    for tx in [&lo, &hi, &mid] {
        assert_eq!(submit(&mut l, tx.as_bytes()), O::AcceptedToMempool);
    }
    let reg = registration_by(0, 6, key_of(6), 100 * REGISTRATION_SIZE as u64);
    assert_eq!(submit(&mut l, reg.as_bytes()), O::AcceptedToMempool);
    let future = transfer_by(0, 1, 1, 10, 7, 50 * F, 1, 4);
    let view = TransactionView::from_bytes(future.as_bytes()).expect("a transaction");
    assert!(matches!(
        l.mempool
            .try_add(view, u64::from(50 * F), false, false, false),
        moonblokz_mempool::AddResult::Admitted
    ));
    let held = pay(40 * F, 5);
    put(&mut l, held.as_bytes(), true, false);
    // The excluded entries rank above every listed one.
    let order: std::vec::Vec<[u8; 32]> = {
        let mut cursor = None;
        let mut all = std::vec::Vec::new();
        while let Some((slot, tx)) = l.mempool.top_after(cursor) {
            cursor = Some(slot);
            all.push(tx.hash());
        }
        all
    };
    let rank = |bytes: &[u8]| order.iter().position(|h| *h == hash_of(bytes));
    assert!(rank(future.as_bytes()) < rank(hi.as_bytes()));
    assert!(rank(reg.as_bytes()) < rank(hi.as_bytes()));

    let expected: std::vec::Vec<u32> = [&hi, &mid, &lo]
        .iter()
        .map(|tx| crc32_ieee(&hash_of(tx.as_bytes())))
        .collect();
    let mut out = [0u32; REPLENISHMENT_SNAPSHOT_MAX];
    let n = l.replenishment_snapshot(&mut out);
    assert_eq!(&out[..n], &expected[..]);
    let mut short = [0u32; 2];
    assert_eq!(l.replenishment_snapshot(&mut short), 2, "truncated");
    assert_eq!(&short[..], &expected[..2]);
}

/// AC7 (code review P9) — an expired entry is left out of the snapshot: on
/// the full `W = 6` window after #6, the next block #7 cannot include a
/// transfer anchored at #0 (`0 < 7 − 6`), and can include one at #1.
#[test]
fn the_snapshot_excludes_an_expired_entry() {
    let (mut bc, b5) = full_w6_genesis();
    let b6 = snapshot_block(&bc, 6, b5.view().hash());
    assert_eq!(receive(&mut bc, &b6), ReceiveBlockOutcome::AcceptedSilently);
    let gone = transfer_by(0, 1, 0, 5, 0, 1, 0, 0);
    let kept = transfer_by(0, 1, 0, 5, 1, 1, 0, 0);
    // Put after the head moved: step (3) ran before they were in the pool.
    put(&mut bc, gone.as_bytes(), false, false);
    put(&mut bc, kept.as_bytes(), false, false);
    let mut out = [0u32; REPLENISHMENT_SNAPSHOT_MAX];
    let n = bc.replenishment_snapshot(&mut out);
    assert_eq!(&out[..n], &[crc32_ieee(&hash_of(kept.as_bytes()))]);
}

/// AC7 — the snapshot is empty outside Ready.
#[test]
fn the_snapshot_is_empty_outside_ready() {
    let bc = new_test_chain();
    let mut out = [0u32; REPLENISHMENT_SNAPSHOT_MAX];
    assert_eq!(bc.replenishment_snapshot(&mut out), 0);
}

/// AC7 — the cap is one block's worth of the smallest transaction, pinned
/// per scheme on the 2015 B tier.
#[test]
fn the_snapshot_cap_is_pinned_per_scheme() {
    let expected = if cfg!(feature = "bls-min-pk") {
        14
    } else if cfg!(feature = "bls-min-sig") {
        22
    } else {
        19
    };
    if cfg!(feature = "block-size-2015") {
        assert_eq!(REPLENISHMENT_SNAPSHOT_MAX, expected);
    }
}

// --- AC10: storage-save failure -----------------------------------------------------

/// AC10 (D10, DEC-463, deferred-work 32) — a refused durable write is
/// `Rejected(Unstorable)`, changes no state and leaves the `NextCall` as it
/// was, for a held block and for a promoted one.
#[test]
fn an_unstorable_block_leaves_the_next_call_unchanged() {
    for now in [T0 + 10, T0 + I] {
        let (mut bc, b1) = faulty_genesis(16);
        let (mut replica, _) = faulty_genesis(16);
        for node in [&mut bc, &mut replica] {
            clock(node);
            let _ = node.on_tick(T0);
        }
        let before = instant(bc.on_tick(T0 + 5).1);
        let _ = replica.on_tick(T0 + 5);
        bc.storage.fail_saves = true;
        let x = small(2, b1.view().hash(), 7);
        let (outcome, next) = bc.receive_block(x.view(), now);
        assert_eq!(
            outcome,
            ReceiveBlockOutcome::Rejected(RejectReason::Unstorable),
            "at {now}"
        );
        assert_eq!(instant(next), before, "at {now}: the call before");
        assert!(bc.node_info == replica.node_info);
        assert!(bc.vote_engine == replica.vote_engine);
        assert!(bc.blocks == replica.blocks);
        assert_eq!(bc.t_accept, replica.t_accept);
    }
}

// --- AC12: embassy-free replay (AR16) -----------------------------------------------

/// AC12 (FR63) — a fixed event-and-tick sequence (a held block and its
/// release, a support completing a package and its evidence, a replenishment
/// drop with its jitter and a period) driven twice from identical
/// construction inputs gives identical outcomes and `NextCall`s.
#[test]
fn a_fixed_event_sequence_replays_identically() {
    fn run() -> std::vec::Vec<std::string::String> {
        let mut log = std::vec::Vec::new();
        let (mut bc, b1) = paced();
        bc.replenishment_at = u64::MAX;
        let x = small(2, b1.view().hash(), 7);
        let (o, n) = bc.receive_block(x.view(), T0 + 10);
        let mut next = instant(n);
        log.push(std::format!("{o:?} {next:?}"));
        let mut now = T0 + 10;
        // The driver's loop: each call at the instant the previous one named.
        for _ in 0..4 {
            let Some(at) = next else {
                break;
            };
            now = at.max(now);
            let (o, n) = bc.on_tick(now);
            next = instant(n);
            log.push(std::format!("{now} {o:?} {:?} {next:?}", relayed(&bc, &o)));
        }

        let (_, mut l, _, d, d_idx) = proposer_chain(4);
        accumulate(&mut l, &d, d_idx, 1);
        let second = l.approval.members()[1];
        let body = body_of(&support_by(second, 4, 6, d.view().hash()));
        let (o, n) = l.receive_support(SupportView::from_bytes(&body).expect("body"), 9_000_000);
        log.push(std::format!("{o:?} {:?}", instant(n)));
        let (o, n) = l.on_tick(9_000_000);
        log.push(std::format!("{o:?} {:?} {:?}", head_of(&l), instant(n)));
        log
    }
    let first = run();
    assert!(first.len() >= 5, "{first:?}");
    assert_eq!(first, run());
}

// --- AC8: zero cadences ---------------------------------------------------------

/// AC8 (D9, DEC-462, deferred-work 124) — with ID 9 ≥ 1 (the configuration
/// refuses 0) the first request is emitted at `now ≥ ID 9 ≥ 1`: a tick at 0
/// emits nothing, and no request timestamp is ever written as 0, the
/// "never requested" sentinel.
#[test]
fn no_request_timestamp_is_written_as_zero() {
    let mut bc = new_test_chain();
    let orphan = node_transfer_block(5, 3, 4, 7);
    let (_, next) = bc.receive_block(orphan.view(), 0);
    let first = instant(next).expect("recovery armed");
    assert!(first >= 1, "the cooldown from 0 is ID 9 ≥ 1");
    assert!(!matches!(
        bc.on_tick(0).0,
        TickOutcome::SendParentRecoveryRequest(_)
    ));
    assert_eq!(bc.last_parent_request_emit_timestamp, 0, "nothing emitted");
    assert_eq!(
        bc.chain_heads.last_request_timestamp_of(slot(&bc, &orphan)),
        Some(0),
        "never requested"
    );
    let (outcome, _) = bc.on_tick(first);
    assert!(
        matches!(outcome, TickOutcome::SendParentRecoveryRequest(_)),
        "{outcome:?}"
    );
    assert_eq!(bc.last_parent_request_emit_timestamp, first);
    assert_ne!(bc.last_parent_request_emit_timestamp, 0);
    assert_eq!(
        bc.chain_heads.last_request_timestamp_of(slot(&bc, &orphan)),
        Some(first),
        "the per-head stamp too"
    );
}

/// AC7 (M7) — a root that ends outside Ready clears a scheduled request, so
/// the next Ready entry draws a fresh jitter (the FR2 re-entry that leaves
/// Ready, modelled by the phase alone: the rule reads nothing else).
#[test]
fn a_root_ending_outside_ready_clears_the_schedule() {
    let (mut bc, _, _) = ready_genesis(16);
    bc.t_accept = T0;
    bc.replenishment_at = T0 + 1_000;
    bc.lifecycle_phase = LifecyclePhase::Collecting;
    let before = bc.begin_call(T0);
    let _ = bc.settle_call(
        before,
        T0,
        crate::api::creation::Creation::Open,
        false,
        None,
    );
    assert_eq!(bc.replenishment_at, u64::MAX, "nothing scheduled");
}
