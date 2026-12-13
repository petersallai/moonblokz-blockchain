//! Story 8.5 — fallback creation: the direct case (AC5) and DEC-200's
//! sibling (AC6, DEC-493, DEC-494, DEC-496). The support chain's order at
//! #5: #1 (the top), #5, #0, #2, #3, #4.

use super::creation::{PARKED, creator_chain, pay};
use super::*;
use crate::creator::rank_of;
use moonblokz_configuration::chain_info;

const I: u64 = 900_000;
const W2: u64 = 240_000;
const S31: u64 = 900_000;
const F: u32 = TEST_TRANSFER_FEE;

/// The support chain on node `local`, its head #5 accepted at 0 (the
/// grace origin `0 + ID 1`, unarmed), the replenishment request parked.
fn clocked<S: StorageTrait>(bc: &mut Chain16<S>) {
    bc.t_accept = 0;
    bc.replenishment_at = PARKED;
    bc.grace_base = I;
    bc.grace_state = GraceState::Unarmed;
    bc.grace_marker = 0;
}

fn fallback_chain(local: u32) -> (SupportChain, SupportChain, [Block; 6]) {
    let (g, mut l, blocks) = creator_chain(local, 80);
    clocked(&mut l);
    (g, l, blocks)
}

fn submit_at<S: StorageTrait>(bc: &mut Chain16<S>, tx: &NodeTransfer, now: u64) -> NextCall {
    let view = TransactionView::from_bytes(tx.as_bytes()).expect("a transaction");
    let (outcome, next) = bc.receive_transaction(view, now);
    assert_eq!(outcome, ReceiveTransactionOutcome::AcceptedToMempool);
    next
}

fn instant(next: NextCall) -> Option<u64> {
    match next {
        NextCall::At(at) => Some(at),
        NextCall::Idle => None,
    }
}

/// The block a `SendCreatedBlock` names, read back.
fn created<S: StorageTrait>(bc: &Chain16<S>, outcome: &TickOutcome) -> Option<Block> {
    let TickOutcome::SendCreatedBlock(stored) = outcome else {
        return None;
    };
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = bc.stored_block(stored, &mut buf)?;
    Block::from_bytes(view.serialized_bytes()).ok()
}

fn grown_at<S: StorageTrait>(bc: &Chain16<S>, node: u32) -> u32 {
    bc.vote_engine
        .grown(bc.vote_engine.accumulated_vote_of(node))
        .expect("grown")
}

// --- AC5: the direct case -----------------------------------------------------

/// AC5 — rank 1 (node #5) creates exactly at `t_exp + ID 2`, in deviation
/// form (`first_voted_node` = the top, both snapshots at the head), and opens
/// its accumulator; the creation term is that instant.
#[test]
fn rank_one_creates_a_deviation_at_the_first_expiry() {
    let (_, mut l, _) = fallback_chain(5);
    assert_eq!(rank_of(&l.vote_engine, 5), 1);
    let next = submit_at(&mut l, &pay(10, F, 1), 10);
    assert_eq!(instant(next), Some(I + W2), "the creation term");
    let (top_cv, own_cv) = (grown_at(&l, 1), grown_at(&l, 5));
    let (outcome, _) = l.on_tick(I + W2 - 1);
    assert!(created(&l, &outcome).is_none(), "1 ms before");
    let (outcome, _) = l.on_tick(I + W2);
    let d = created(&l, &outcome).expect("the fallback deviation");
    let view = d.view();
    assert_eq!(
        (view.sequence(), view.creator(), view.first_voted_node()),
        (6, 5, 1)
    );
    assert_eq!(view.consumed_votes(), own_cv);
    assert_eq!(view.consumed_votes_from_first_voted_node(), top_cv);
    assert_eq!(head_of(&l), (6, view.hash()));
    assert_eq!(l.approval.deviation(), Some((6, &view.hash())));
    assert!(!l.approval.members().is_empty(), "the ranked subgroup");
}

/// AC5 — rank 2 (node #0) is not admitted before one more step.
#[test]
fn rank_two_creates_one_step_later() {
    let (_, mut l, _) = fallback_chain(0);
    assert_eq!(rank_of(&l.vote_engine, 0), 2);
    let next = submit_at(&mut l, &pay(10, F, 1), 10);
    assert_eq!(instant(next), Some(I + W2), "the first expiry's grace term");
    assert_eq!(l.creation_instant(10, Creation::Open), Some(I + W2 + S31));
    let (outcome, _) = l.on_tick(I + W2 + S31 - 1);
    assert!(created(&l, &outcome).is_none());
    let (outcome, _) = l.on_tick(I + W2 + S31);
    let d = created(&l, &outcome).expect("rank 2's deviation");
    assert_eq!(d.view().creator(), 0);
}

/// AC5 (I-09, FR37) — a peer admits the fallback deviation with the full
/// step; the top's accumulated vote is untouched by the expiry and reset
/// only by the acceptance.
#[test]
fn a_peer_admits_the_fallback_deviation_and_resets_the_top_on_acceptance() {
    let (mut g, mut l, _) = fallback_chain(5);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let before = l.vote_engine.accumulated_vote_of(1);
    let _ = l.on_tick(I + W2 - 1);
    assert_eq!(
        l.vote_engine.accumulated_vote_of(1),
        before,
        "no reset at an expiry"
    );
    let (outcome, _) = l.on_tick(I + W2);
    let d = created(&l, &outcome).expect("the deviation");
    assert!(g.vote_engine.accumulated_vote_of(1) > 0);
    assert!(matches!(
        receive(&mut g, &d),
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert_eq!(head_of(&g), (6, d.view().hash()), "the full step on #5");
    assert_eq!(
        g.vote_engine.accumulated_vote_of(1),
        0,
        "FR37 at acceptance"
    );
}

/// AC5 (FR12, FR44) — the top's own block arriving later still wins: an
/// approval-less deviation is never heavier. Rank 2 (node #0, no votes):
/// rank 1 ties the top's value in this fixture (equal votes), where FR21
/// falls to the size and the hash.
#[test]
fn the_tops_later_block_still_wins() {
    let (g, mut l, blocks) = fallback_chain(0);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let (outcome, _) = l.on_tick(I + W2 + S31);
    let d = created(&l, &outcome).expect("the deviation");
    assert!(
        d.view().consumed_votes() < grown_at(&g, 1),
        "strictly lighter"
    );
    let top = normal_after(&g, &blocks[5], 1, 3);
    let _ = l.receive_block(top.view(), I + W2 + S31 + 10);
    assert_eq!(head_of(&l), (6, top.view().hash()));
}

/// AC5 (DEC-439) — an unregistered node creates nothing at any expiry.
#[test]
fn an_unregistered_node_creates_nothing() {
    let (_, mut l, _) = fallback_chain(7);
    submit_at(&mut l, &pay(10, F, 1), 10);
    for step in 0..8 {
        let (outcome, _) = l.on_tick(I + W2 + step * S31);
        assert!(created(&l, &outcome).is_none());
    }
    assert_eq!(head_of(&l).0, 5);
}

// --- AC6: DEC-200's sibling ---------------------------------------------------

/// Node #5's approval-less deviation at 6 on #5 carrying a registration of
/// node #6 (the active head at the local node once received).
fn d1_registering_six(g: &SupportChain, blocks: &[Block; 6]) -> Block {
    let template = tx_block(6, blocks[5].view().hash(), 0, |b| {
        b.add_registration(&registration_tx(1, 0, 6, key_of(6)))
            .ok()
            .expect("add registration");
    });
    deviation_on(g, &template, 5)
}

/// AC6 / M8 / M9 — node #3 (rank 4) admitted while `d1` (node #5's) is
/// the head builds the sibling on #5: `d1`'s payload and header with
/// `creator`, `consumed_votes` (`grown(av(3))` at #5) and the signature
/// replaced; a side block, handed out while lighter, its accumulator open.
#[test]
fn the_sibling_is_d1_with_three_fields_replaced() {
    let (g, mut l, blocks) = fallback_chain(3);
    assert_eq!(rank_of(&l.vote_engine, 3), 4);
    let own_cv = grown_at(&l, 3);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let d1 = deviation_after(&g, &blocks[5], 5, 1);
    let _ = l.receive_block(d1.view(), I + 10);
    assert_eq!(head_of(&l), (6, d1.view().hash()));
    let at = l.rank_instant(4).expect("armed");
    let (outcome, _) = l.on_tick(at - 1);
    assert!(created(&l, &outcome).is_none(), "not before its rank");
    let (outcome, _) = l.on_tick(at);
    let sibling = created(&l, &outcome).expect("handed out (DEC-494)");
    let (s, d) = (sibling.view(), d1.view());
    assert_eq!(s.payload(), d.payload(), "the payload byte-equal");
    assert_eq!(
        (
            s.version(),
            s.sequence(),
            s.mined_amount(),
            s.payload_type()
        ),
        (
            d.version(),
            d.sequence(),
            d.mined_amount(),
            d.payload_type()
        )
    );
    assert_eq!(
        (
            s.first_voted_node(),
            s.consumed_votes_from_first_voted_node(),
            s.previous_hash()
        ),
        (
            d.first_voted_node(),
            d.consumed_votes_from_first_voted_node(),
            d.previous_hash()
        ),
        "on #5, not on the head"
    );
    assert_eq!((s.creator(), s.consumed_votes()), (3, own_cv));
    assert_ne!(s.signature(), d.signature());
    assert_eq!(head_of(&l), (6, d.hash()), "a lighter side block");
    assert_eq!(l.approval.deviation(), Some((6, &s.hash())));
    // No second own child of #5 (DEC-451).
    let (outcome, _) = l.on_tick(at);
    assert!(created(&l, &outcome).is_none());
}

/// AC6 — a peer holding `d1` admits the sibling (Tier 1 and Tier 2 on #5).
#[test]
fn a_peer_holding_d1_admits_the_sibling() {
    let (mut g, mut l, blocks) = fallback_chain(3);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let d1 = deviation_after(&g, &blocks[5], 5, 1);
    let _ = l.receive_block(d1.view(), I + 10);
    let (outcome, _) = l.on_tick(l.rank_instant(4).expect("armed"));
    let sibling = created(&l, &outcome).expect("the sibling");
    assert_eq!(receive(&mut g, &d1), ReceiveBlockOutcome::AcceptedSilently);
    assert!(matches!(
        receive(&mut g, &sibling),
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert!(g.blocks.find(6, &sibling.view().hash()).is_some(), "held");
}

/// AC6 / M10 (deferred-work 867) — under a chain-info-bound reward
/// (`registered_node_count / 7`) the reward at #6's pre-state is 0 and at
/// `d1`'s post-state 1 (`d1` registers node #6): the sibling carries `d1`'s
/// value, the one its peers resolve at #5.
#[test]
fn the_siblings_mined_amount_is_the_one_at_p_minus_1() {
    // GETCHAININFO 1, 0; PUSH_U8 7; DIV; RET.
    let program = [
        0x71,
        chain_info::REGISTERED_NODE_COUNT,
        0,
        0x10,
        7,
        0x43,
        0x01,
    ];
    let (g, mut l, blocks) = support_chain_on(3, local_storage(3), TEST_W, |c| {
        c.add_bytecode(parameter::MINING_REWARD, &program)
            .ok()
            .expect("the program frames");
    });
    clocked(&mut l);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let d1 = d1_registering_six(&g, &blocks);
    assert_eq!(d1.view().mined_amount(), 0);
    let _ = l.receive_block(d1.view(), I + 10);
    assert_eq!(head_of(&l), (6, d1.view().hash()));
    assert_eq!(
        l.creation_parameters().map(|(_, _, reward)| reward),
        Some(1)
    );
    let (outcome, _) = l.on_tick(l.rank_instant(4).expect("armed"));
    let sibling = created(&l, &outcome).expect("the sibling");
    assert_eq!(sibling.view().mined_amount(), 0, "the value at #5");
}

/// AC6 — a replay-payload `d1` (balance or chain-config) is copied
/// byte-equal: the builder over a planted block of each kind.
#[test]
fn a_replay_payload_is_copied_byte_equal() {
    let (_, mut l, blocks) = fallback_chain(3);
    let prev = blocks[5].view().hash();
    let balance = balance_block(6, prev, &[(1, 500, 3, 1), (4, 7, 0, 1)], 4);
    let config = chain_config_block_from(6, prev, &mut window_config_builder(TEST_W));
    for d1 in [balance, config] {
        plant(&mut l, &d1, true, true);
        let idx = l.blocks.find(6, &d1.view().hash()).expect("planted");
        let mut out = crate::api::creation::unbuilt_block();
        assert!(l.build_sibling_into(idx, 77, &mut out).is_some());
        let (s, d) = (out.view(), d1.view());
        assert_eq!(s.payload_type(), d.payload_type());
        assert_eq!(s.payload(), d.payload(), "byte-equal");
        assert_eq!((s.creator(), s.consumed_votes()), (3, 77));
    }
}

/// AC6 (D9, DEC-496) — the top holding another proposer's approval-less
/// run at 6 creates nothing at 6, at any expiry.
#[test]
fn the_top_holding_another_proposers_run_creates_nothing() {
    let (g, mut l, blocks) = fallback_chain(1);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let d1 = deviation_after(&g, &blocks[5], 5, 1);
    let _ = l.receive_block(d1.view(), I + 10);
    for step in 0..8 {
        let (outcome, _) = l.on_tick(I + W2 + step * S31);
        assert!(created(&l, &outcome).is_none());
    }
    assert_eq!(head_of(&l), (6, d1.view().hash()));
}
