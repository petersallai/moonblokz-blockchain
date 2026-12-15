//! Story 8.5 — fallback creation: the direct case (AC5) and DEC-200's
//! sibling (AC6, DEC-493, DEC-494, DEC-496). The support chain's order at
//! #5: #1 (the top), #5, #0, #2, #3, #4.

use super::creation::{PARKED, creator_chain, park_clock, pay};
use super::fact::fact_reason;
use super::*;
use crate::approval::RING_KIND_TWIN;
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

fn instant(next: &NextCall) -> Option<u64> {
    match *next {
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
    assert_eq!(instant(&next), Some(I + W2), "the creation term");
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
    assert_eq!(
        instant(&next),
        Some(I + W2),
        "the first expiry's grace term"
    );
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

// --- AC7: twin retries --------------------------------------------------------

/// Node #3's twin of `a5` on `a4` (Story 8.6's round-seed fixture): the
/// conflict `(3, 5, a4)`, members of `A` at `a4` without #3: `{0, 1, 4}`.
fn twin_of_a5(blocks: &[Block; 6]) -> Block {
    resign(
        &tx_block(5, blocks[4].view().hash(), 0, votes_for(5, 2, 1, 9_999)),
        3,
        blocks[5].view().consumed_votes(),
        key_of(3),
    )
}

/// The top (#1) at `a5` holding the twin builds the normal-form round-0
/// fact block `f` at 6 at once (DEC-477).
fn round_zero(blocks: &[Block; 6], y: &Block) -> Block {
    let (_, mut top, _) = fallback_chain(1);
    let _ = top.receive_block(y.view(), 10);
    let (outcome, _) = top.on_tick(10);
    let f = created(&top, &outcome).expect("the fact block");
    assert_eq!(f.view().previous_hash(), blocks[5].view().hash());
    assert_eq!(
        f.view().creator(),
        f.view().first_voted_node(),
        "normal form"
    );
    f
}

/// Code review RD2 — only a confirmed round opener re-bases the origin onto
/// the twin schedule: with `f`'s read failing, a root keeps the ordinary
/// schedule; once it reads, the next root re-bases at its instant.
#[test]
fn a_failed_opener_read_keeps_the_ordinary_schedule() {
    let (_, _, blocks) = fallback_chain(1);
    let y = twin_of_a5(&blocks);
    let f = round_zero(&blocks, &y);
    let storage = FaultyStorage {
        inner: local_storage(4),
        failing_read_slot: NONE_REF,
        fail_saves: false,
    };
    let (_, mut l, _) = support_chain_on(4, storage, TEST_W, |c| {
        c.add_literal(parameter::BLOCK_FILL_THRESHOLD_PERCENT, &[80])
            .ok()
            .expect("literal");
    });
    park_clock(&mut l);
    clocked(&mut l);
    let _ = l.receive_block(y.view(), 10);
    let _ = l.receive_block(f.view(), T_F);
    assert_eq!(l.grace_state, GraceState::Twin, "re-based at f");
    // As if the re-base had not happened yet, `f` unreadable.
    l.grace_state = GraceState::Unarmed;
    l.storage.failing_read_slot = slot(&l, &f);
    submit_at(&mut l, &pay(10, F, 1), T_F + 10);
    assert_eq!(l.grace_state, GraceState::Armed, "the ordinary schedule");
    l.storage.failing_read_slot = NONE_REF;
    submit_at(&mut l, &pay(11, F, 2), T_F + 20);
    assert_eq!((l.grace_state, l.grace_base), (GraceState::Twin, T_F + 20));
}

/// Node `local` holding the twin and `f`, received at `t_f`.
fn holding_round_zero(local: u32, y: &Block, f: &Block, t_f: u64) -> SupportChain {
    let (_, mut bc, _) = fallback_chain(local);
    let _ = bc.receive_block(y.view(), 10);
    let _ = bc.receive_block(f.view(), t_f);
    assert_eq!(head_of(&bc), (6, f.view().hash()));
    assert_eq!(bc.grace_state, GraceState::Twin, "re-based at f");
    assert_eq!(bc.grace_base, t_f);
    bc
}

const T_F: u64 = 5_000;

/// AC7 / M11 (DEC-490) — no retry before `t_f + ID 31`; at it, rank 1 (node
/// #5) builds `f_1` on `f − 1` in deviation form: the top and its snapshot,
/// round 1 with round 1's members, `f`'s proof and `mined_amount`; never
/// heavier than `f`, handed out, its accumulator open.
#[test]
fn the_rank_one_retry_follows_one_step_after_f() {
    let (_, _, blocks) = fallback_chain(5);
    let y = twin_of_a5(&blocks);
    let f = round_zero(&blocks, &y);
    let mut l = holding_round_zero(5, &y, &f, T_F);
    assert_eq!(l.rank_instant(1), Some(T_F + S31));
    let (outcome, next) = l.on_tick(T_F + S31 - 1);
    assert!(created(&l, &outcome).is_none(), "not before t_f + ID 31");
    assert_eq!(instant(&next), Some(T_F + S31));
    let (outcome, _) = l.on_tick(T_F + S31);
    let retry = created(&l, &outcome).expect("the retry (DEC-494)");
    let (r, fv) = (retry.view(), f.view());
    assert_eq!(r.payload_type(), PAYLOAD_TYPE_TWIN_FACT);
    assert_eq!(
        (r.sequence(), r.creator(), r.first_voted_node()),
        (6, 5, 1),
        "a deviation naming the top"
    );
    assert_eq!(r.previous_hash(), blocks[5].view().hash());
    assert_eq!(r.mined_amount(), fv.mined_amount());
    let (rp, fp) = (
        TwinFactView::from_payload(r.payload()).expect("frames"),
        TwinFactView::from_payload(fv.payload()).expect("frames"),
    );
    assert_eq!(rp.proof_header(), fp.proof_header());
    assert_eq!(rp.proof_payload_hash(), fp.proof_payload_hash());
    assert_eq!((fp.round(), rp.round()), (Some(0), Some(1)));
    // Never heavier than `f` (FR12); here #5's vote ties the top's, so
    // FR21's size and hash pick the head (the strictly lighter case: the
    // rank-2 retry below).
    assert_eq!(r.consumed_votes(), fv.consumed_votes());
    assert_eq!(l.approval.deviation(), Some((6, &r.hash())));
    // A fresh peer at `a5` judges it with I-43 in full (rule 6 at k = 1).
    let (_, mut peer, _) = fallback_chain(0);
    let _ = peer.receive_block(y.view(), 10);
    assert_eq!(fact_reason(&mut peer, &retry), None);
    // No second own child of `f − 1`.
    let (outcome, _) = l.on_tick(T_F + 2 * S31);
    assert!(created(&l, &outcome).is_none());
}

/// AC7 (DEC-344, DEC-474, DEC-479) — the retry's round: the members #0 and
/// #4, which supported round 0 on `f`, support round 1 (ring `(3, 5, 1)`
/// free) once their own twin schedule admits rank 1; `f`'s creator #1
/// supports it too. The package complete, the opener's evidence approves
/// the round and wins by FR21: its late-node list starts with `f`'s
/// creator, and the conflict's hold lifts by its key. AC2: the switch onto
/// the evidence restarts the origin.
#[test]
fn the_retrys_round_is_approved_and_wins() {
    let (_, _, blocks) = fallback_chain(5);
    let y = twin_of_a5(&blocks);
    let f = round_zero(&blocks, &y);
    let mut l = holding_round_zero(5, &y, &f, T_F);
    let (outcome, _) = l.on_tick(T_F + S31);
    let retry = created(&l, &outcome).expect("the retry");
    let mut supports = std::vec::Vec::new();
    for member in [0, 1, 4] {
        let (_, mut peer, _) = fallback_chain(member);
        let _ = peer.receive_block(y.view(), 10);
        let round_zero = peer.receive_block(f.view(), T_F).0;
        if member != 1 {
            assert!(
                matches!(round_zero, ReceiveBlockOutcome::AcceptedAndSendSupport(_)),
                "#{member} supported round 0"
            );
        }
        let early = peer.receive_block(retry.view(), T_F + S31 - 1).0;
        assert_eq!(
            early,
            ReceiveBlockOutcome::AcceptedSilently,
            "before rank 1"
        );
        let (_, mut peer, _) = fallback_chain(member);
        let _ = peer.receive_block(y.view(), 10);
        let _ = peer.receive_block(f.view(), T_F);
        match peer.receive_block(retry.view(), T_F + S31).0 {
            ReceiveBlockOutcome::AcceptedAndSendSupport(support) => supports.push(support),
            other => panic!("#{member} did not support round 1: {other:?}"),
        }
    }
    for support in &supports {
        let body = body_of(support);
        let (outcome, _) = l.receive_support(
            SupportView::from_bytes(&body).expect("one body"),
            T_F + S31 + 1,
        );
        assert_eq!(outcome, ReceiveSupportOutcome::Accepted);
    }
    assert!(l.approval.is_complete());
    let (outcome, _) = l.on_tick(T_F + S31 + 2);
    let evidence = created(&l, &outcome).expect("the round-1 evidence");
    let ev = evidence.view();
    assert_eq!(ev.payload_type(), PAYLOAD_TYPE_APPROVAL);
    assert_eq!(ev.previous_hash(), retry.view().hash());
    assert_eq!(head_of(&l), (7, ev.hash()), "wins by FR21");
    let approval = ApprovalView::from_payload(ev.payload()).expect("frames");
    assert_eq!(
        approval.late_entry(0).map(|(node, _)| node),
        Some(1),
        "DEC-344"
    );
    assert_eq!(
        l.holds_twin_approval(3, 5, &blocks[4].view().hash()),
        Some(true),
        "DEC-474"
    );
    // AC2: the evidence closing the run, reached by the FR22 switch from
    // `f`'s branch, moves `p − 1` from `a5` to 7: the origin restarts
    // (`now + ID 1`, unarmed with an empty mempool, the marker reset).
    assert_eq!(
        (l.grace_state, l.grace_base, l.grace_marker),
        (GraceState::Unarmed, T_F + S31 + 2 + I, 0)
    );
}

/// AC7 (DEC-479) — a member's retry self-supports with the real
/// `first_voted_node`, so the grace check runs: node #0 (rank 2, a member
/// of `{0, 1, 4}`, which supported round 0) builds `f_2` at `t_f + 2 · ID
/// 31` — strictly lighter than `f`, a side block handed out (DEC-494) —
/// and supports its own round on the next call (ring `(3, 5, 2)` free).
#[test]
fn a_members_retry_supports_its_own_round() {
    let (_, _, blocks) = fallback_chain(0);
    let y = twin_of_a5(&blocks);
    let f = round_zero(&blocks, &y);
    let mut l = holding_round_zero(0, &y, &f, T_F);
    // At the head `f` the top's reset lifts #0 to rank 1; the order that
    // counts is `f − 1`'s.
    assert_eq!(rank_of(&l.vote_engine, 0), 1);
    let (outcome, _) = l.on_tick(T_F + S31);
    assert!(created(&l, &outcome).is_none(), "rank 1 only");
    let (outcome, next) = l.on_tick(T_F + 2 * S31);
    let retry = created(&l, &outcome).expect("the rank-2 retry");
    let proof = TwinFactView::from_payload(retry.view().payload()).expect("frames");
    assert_eq!(proof.round(), Some(2));
    assert!(retry.view().consumed_votes() < f.view().consumed_votes());
    assert_eq!(head_of(&l), (6, f.view().hash()), "a lighter side block");
    let j = l.approval.rank_of(0).expect("a member");
    assert!(!l.approval.holds_rank(j), "no support before the send");
    assert_eq!(instant(&next), Some(T_F + 2 * S31), "self-support due");
    let (outcome, _) = l.on_tick(T_F + 2 * S31 + 1);
    assert!(
        created(&l, &outcome).is_none(),
        "the self-support emits nothing"
    );
    assert!(l.approval.holds_rank(j));
    assert!(l.non_conflict.holds(RING_KIND_TWIN, 3, 5, 2));
}

// --- AC11: end to end on `NextCall` -------------------------------------------

/// Node `local` on the support chain holding the transfer from 10.
fn world(local: u32) -> SupportChain {
    let (_, mut bc, _) = fallback_chain(local);
    submit_at(&mut bc, &pay(10, F, 1), 10);
    bc
}

/// What a node following only its `NextCall` does: up to `limit` ticks,
/// each at the later of the instant and `clock`; the blocks it sends and
/// the supports it emits, with their instants, and the last instant.
#[allow(clippy::type_complexity)]
fn follow(
    bc: &mut SupportChain,
    mut at: Option<u64>,
    clock: u64,
    limit: usize,
) -> (
    std::vec::Vec<(u64, Block)>,
    std::vec::Vec<SupportMessage>,
    Option<u64>,
) {
    let (mut blocks, mut supports) = (std::vec::Vec::new(), std::vec::Vec::new());
    for _ in 0..limit {
        let Some(due) = at else {
            break;
        };
        let now = due.max(clock);
        let (outcome, next) = bc.on_tick(now);
        at = instant(&next);
        if let Some(block) = created(bc, &outcome) {
            blocks.push((now, block));
        } else if let TickOutcome::SendSupport(support) = outcome {
            supports.push(support);
        }
    }
    (blocks, supports, at)
}

/// The members of `bc`'s open accumulator.
fn members_of(bc: &SupportChain) -> std::vec::Vec<u32> {
    (0..6)
        .filter(|&n| bc.approval.rank_of(n).is_some())
        .collect()
}

/// One run of AC11's first scenario: the top #1 silent; rank 1 (#5)
/// follows its `NextCall` to the deviation at its expiry; each member of
/// its subgroup supports — the first at its intake, the others by their own
/// expiry tick, having received `d` 1 ms early; the proposer's
/// `receive_support` → `At(now)` → the evidence; every node admits both.
/// The log of every outcome and instant (AR16), and `(d, e)`.
fn silent_top_end_to_end() -> (std::vec::Vec<std::string::String>, (Block, Block)) {
    use std::format;
    let mut log = std::vec::Vec::new();
    let mut p = world(5);
    let (sent, _, after) = follow(&mut p, Some(10), 10, 1);
    assert!(sent.is_empty(), "nothing before rank 1's expiry");
    log.push(format!("proposer {after:?}"));
    let (sent, _, after) = follow(&mut p, Some(I + W2), I + W2, 1);
    log.push(format!("proposer {after:?}"));
    let d = sent
        .into_iter()
        .next()
        .expect("the deviation at the expiry")
        .1;
    log.push(format!("d {:?}", d.view().hash()));
    assert_eq!(d.view().first_voted_node(), 1);
    let members = members_of(&p);
    log.push(format!("members {members:?}"));
    assert!(members.len() >= 2, "at least two supporters: {members:?}");
    let mut supporters: std::vec::Vec<SupportChain> = members.iter().map(|&n| world(n)).collect();
    let mut supports = std::vec::Vec::new();
    for (i, q) in supporters.iter_mut().enumerate() {
        if i == 0 {
            let (o, next) = q.receive_block(d.view(), I + W2);
            log.push(format!("intake {o:?} {:?}", instant(&next)));
            let ReceiveBlockOutcome::AcceptedAndSendSupport(support) = o else {
                panic!("the intake supports at the expiry: {o:?}");
            };
            supports.push(support);
        } else {
            let (o, next) = q.receive_block(d.view(), I + W2 - 1);
            log.push(format!("early {o:?} {:?}", instant(&next)));
            assert_eq!(o, ReceiveBlockOutcome::AcceptedSilently);
            assert_eq!(instant(&next), Some(I + W2), "its grace term");
            let (_, emitted, after) = follow(q, instant(&next), I + W2 - 1, 1);
            log.push(format!("tick {} {after:?}", emitted.len()));
            supports.push(
                emitted
                    .into_iter()
                    .next()
                    .expect("SendSupport at the expiry"),
            );
        }
    }
    let mut evidence = None;
    for (i, support) in supports.iter().enumerate() {
        let body = body_of(support);
        let now = I + W2 + 10 + i as u64;
        let (o, next) = p.receive_support(SupportView::from_bytes(&body).expect("one body"), now);
        log.push(format!("support {o:?} {:?}", instant(&next)));
        if p.approval.is_complete() && evidence.is_none() {
            // Due at once: the evidence term `now`, or the marker's past
            // rank-1 instant (the intake does not move it, DEC-491).
            assert!(instant(&next).is_some_and(|at| at <= now), "due at once");
            let (sent, _, after) = follow(&mut p, instant(&next), now, 1);
            log.push(format!("evidence {after:?}"));
            evidence = sent.into_iter().next().map(|(at, block)| {
                // AC2: the evidence above `d`, no switch, moves the anchor
                // to `e`: the origin restarts at its acceptance.
                assert_eq!(head_of(&p), (7, block.view().hash()));
                assert_eq!((p.grace_base, p.grace_marker), (at + I, 0));
                block
            });
        }
    }
    let evidence = evidence.expect("the evidence");
    assert_eq!(evidence.view().payload_type(), PAYLOAD_TYPE_APPROVAL);
    for q in &mut supporters {
        let (o, next) = q.receive_block(evidence.view(), I + W2 + 100);
        log.push(format!("peer evidence {o:?} {:?}", instant(&next)));
        assert_eq!(head_of(q), (7, evidence.view().hash()), "d and e held");
    }
    (log, (d, evidence))
}

/// AC11 (epics AC1–AC6; FR63; deferred-work 883) and AR16 — the silent
/// top's fallback end to end on `NextCall`; then a node on `u`'s late block
/// at 6 receives `d` and `e` and switches to the approved branch through a
/// real switch. The same run twice gives identical outcomes and instants.
#[test]
fn a_silent_tops_fallback_runs_end_to_end() {
    let (log, (d, evidence)) = silent_top_end_to_end();
    let (g, mut late, blocks) = fallback_chain(2);
    let u = normal_after(&g, &blocks[5], 1, 3);
    for (block, now) in [
        (&u, I + W2 + 200),
        (&d, I + W2 + 201),
        (&evidence, I + W2 + 202),
    ] {
        let (o, _) = late.receive_block(block.view(), now);
        assert!(
            matches!(
                o,
                ReceiveBlockOutcome::AcceptedSilently
                    | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
            ),
            "{o:?}"
        );
    }
    release_held(&mut late);
    assert_eq!(
        head_of(&late),
        (7, evidence.view().hash()),
        "the approved branch"
    );
    assert_eq!(late.active_open_run, NO_OPEN_RUN);
    let (again, _) = silent_top_end_to_end();
    assert_eq!(log, again, "AR16");
}

/// AC11's second scenario — rank 1's round never completes (its
/// supporters silent): rank 2 (#0), holding `d1`, follows its `NextCall` to
/// the DEC-200 sibling one step later; the sibling's members support it at
/// their intake, its evidence is built on the side block and wins by FR21.
#[test]
fn a_failed_round_is_followed_by_rank_twos_sibling() {
    let mut p5 = world(5);
    let (sent, _, _) = follow(&mut p5, Some(I + W2), I + W2, 1);
    let d1 = sent.into_iter().next().expect("d1").1;
    let mut p = world(0);
    let (o, next) = p.receive_block(d1.view(), I + W2);
    assert!(matches!(
        o,
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert_eq!(head_of(&p), (6, d1.view().hash()));
    // The marker's rank-1 tick first (the intake evaluated `d1`, DEC-491),
    // then rank 2's expiry.
    let (sent, _, _) = follow(&mut p, instant(&next), I + W2, 3);
    let (at, sibling) = sent.into_iter().next().expect("the sibling");
    assert_eq!(at, I + W2 + S31, "rank 2's expiry");
    assert_eq!(
        (sibling.view().creator(), sibling.view().previous_hash()),
        (0, d1.view().previous_hash())
    );
    let members = members_of(&p);
    assert!(!members.is_empty());
    let mut supporters: std::vec::Vec<SupportChain> = members.iter().map(|&n| world(n)).collect();
    let mut evidence = None;
    for (i, q) in supporters.iter_mut().enumerate() {
        let _ = q.receive_block(d1.view(), I + W2 + 1);
        let (o, _) = q.receive_block(sibling.view(), at);
        let ReceiveBlockOutcome::AcceptedAndSendSupport(support) = o else {
            panic!("member #{} does not support the sibling: {o:?}", members[i]);
        };
        let body = body_of(&support);
        let now = at + 10 + i as u64;
        let (o, next) = p.receive_support(SupportView::from_bytes(&body).expect("one body"), now);
        assert_eq!(o, ReceiveSupportOutcome::Accepted);
        if p.approval.is_complete() && evidence.is_none() {
            let (sent, _, _) = follow(&mut p, instant(&next), now, 1);
            evidence = sent.into_iter().next().map(|(_, block)| block);
        }
    }
    let evidence = evidence.expect("the sibling's evidence");
    assert_eq!(evidence.view().previous_hash(), sibling.view().hash());
    assert_eq!(head_of(&p), (7, evidence.view().hash()), "wins by FR21");
    for q in &mut supporters {
        let _ = q.receive_block(evidence.view(), at + 100);
        assert_eq!(head_of(q), (7, evidence.view().hash()));
    }
}

// --- DEC-500: an admitted lower rank opens the due round ---------------------

/// DEC-500 — a due round arms the schedule with an empty mempool (the top
/// has content to make, DEC-477), so the creation term is rank 1's first
/// expiry, not the scan's `now`.
#[test]
fn a_due_round_arms_the_schedule_with_an_empty_mempool() {
    let (_, mut l, blocks) = fallback_chain(5);
    assert_eq!(l.grace_state, GraceState::Unarmed);
    let y = twin_of_a5(&blocks);
    let (_, next) = l.receive_block(y.view(), 10);
    assert_eq!((l.grace_state, l.grace_base), (GraceState::Armed, I));
    assert_eq!(instant(&next), Some(I + W2), "rank 1's expiry");
}

/// DEC-500 (FR71, DEC-283) — the top silent, rank 1 (node #5) opens the
/// conflict's round at its first expiry in deviation form: the top and its
/// snapshot, round 1 with round 1's members, `y`'s proof; a fresh peer
/// judges it with I-43 in full and a member supports it only once its own
/// schedule (armed by the same conflict) admits rank 1.
#[test]
fn rank_one_opens_the_round_when_the_top_is_silent() {
    let (_, mut l, blocks) = fallback_chain(5);
    let y = twin_of_a5(&blocks);
    let _ = l.receive_block(y.view(), 10);
    let (top_cv, own_cv) = (grown_at(&l, 1), grown_at(&l, 5));
    let (outcome, _) = l.on_tick(I + W2 - 1);
    assert!(created(&l, &outcome).is_none(), "1 ms before");
    let (outcome, _) = l.on_tick(I + W2);
    let f = created(&l, &outcome).expect("the round opener");
    let view = f.view();
    assert_eq!(view.payload_type(), PAYLOAD_TYPE_TWIN_FACT);
    assert_eq!(
        (view.sequence(), view.creator(), view.first_voted_node()),
        (6, 5, 1),
        "a deviation naming the top"
    );
    assert_eq!(view.previous_hash(), blocks[5].view().hash());
    assert_eq!(view.consumed_votes(), own_cv);
    assert_eq!(view.consumed_votes_from_first_voted_node(), top_cv);
    let proof = TwinFactView::from_payload(view.payload()).expect("frames");
    assert_eq!(proof.round(), Some(1));
    assert_eq!(
        proof.proof_header(),
        &y.view().serialized_bytes()[..HEADER_SIZE]
    );
    assert_eq!(l.approval.deviation(), Some((6, &view.hash())));
    assert_eq!(members_of(&l), [0, 1, 4], "round 1's subgroup");
    let (_, mut peer, _) = fallback_chain(0);
    let _ = peer.receive_block(y.view(), 10);
    assert_eq!(fact_reason(&mut peer, &f), None, "I-43 rule 6 at k = 1");
    for (at, supports) in [(I + W2 - 1, false), (I + W2, true)] {
        let (_, mut peer, _) = fallback_chain(0);
        let _ = peer.receive_block(y.view(), 10);
        let outcome = peer.receive_block(f.view(), at).0;
        assert_eq!(
            matches!(outcome, ReceiveBlockOutcome::AcceptedAndSendSupport(_)),
            supports,
            "{outcome:?} at {at}"
        );
    }
}

/// DEC-500 — the round opened by rank 1 is one run: the members' supports
/// complete it, the opener's evidence closes it at `f + 1` and wins by
/// FR21, approving the conflict (DEC-474).
#[test]
fn the_rank_one_round_is_approved_by_one_evidence() {
    let (_, mut l, blocks) = fallback_chain(5);
    let y = twin_of_a5(&blocks);
    let _ = l.receive_block(y.view(), 10);
    let (outcome, _) = l.on_tick(I + W2);
    let f = created(&l, &outcome).expect("the round opener");
    for member in [0, 1, 4] {
        let (_, mut peer, _) = fallback_chain(member);
        let _ = peer.receive_block(y.view(), 10);
        let ReceiveBlockOutcome::AcceptedAndSendSupport(support) =
            peer.receive_block(f.view(), I + W2).0
        else {
            panic!("#{member} did not support");
        };
        let body = body_of(&support);
        let (outcome, _) = l.receive_support(
            SupportView::from_bytes(&body).expect("one body"),
            I + W2 + 1,
        );
        assert_eq!(outcome, ReceiveSupportOutcome::Accepted);
    }
    let (outcome, _) = l.on_tick(I + W2 + 2);
    let evidence = created(&l, &outcome).expect("the evidence");
    let ev = evidence.view();
    assert_eq!(ev.payload_type(), PAYLOAD_TYPE_APPROVAL);
    assert_eq!(ev.previous_hash(), f.view().hash());
    assert_eq!(head_of(&l), (7, ev.hash()));
    assert_eq!(
        l.holds_twin_approval(3, 5, &blocks[4].view().hash()),
        Some(true)
    );
}

/// DEC-500, DEC-501 — a lower rank's round opener is followed by a retry,
/// never by DEC-200's byte-equal sibling: after #5's round 1, rank 2 (#0)
/// makes round 2 at `t_f + 2 · ID 31` on the twin schedule.
#[test]
fn a_lower_ranks_round_is_followed_by_a_retry() {
    let (_, mut l, blocks) = fallback_chain(5);
    let y = twin_of_a5(&blocks);
    let _ = l.receive_block(y.view(), 10);
    let (outcome, _) = l.on_tick(I + W2);
    let f = created(&l, &outcome).expect("round 1");
    let (_, mut v, _) = fallback_chain(0);
    let _ = v.receive_block(y.view(), 10);
    let _ = v.receive_block(f.view(), I + W2);
    assert_eq!((v.grace_state, v.grace_base), (GraceState::Twin, I + W2));
    let at = I + W2 + 2 * S31;
    let (outcome, _) = v.on_tick(at - 1);
    assert!(created(&v, &outcome).is_none(), "not before rank 2");
    let (outcome, _) = v.on_tick(at);
    let retry = created(&v, &outcome).expect("the retry");
    let (r, fv) = (retry.view(), f.view());
    assert_eq!((r.sequence(), r.creator(), r.first_voted_node()), (6, 0, 1));
    assert_ne!(r.payload(), fv.payload(), "not a copy");
    let proof = TwinFactView::from_payload(r.payload()).expect("frames");
    assert_eq!(proof.round(), Some(2));
}

/// DEC-500 (DEC-479) — a first opener that is a member of its own round
/// supports it at the next tick: rank 2 (node #0), the top and rank 1
/// silent, opens round 2 at its expiry; its own re-base must not hold its
/// self-support for `2 · ID 31`.
#[test]
fn a_member_first_opener_supports_its_own_round_at_once() {
    let (_, mut l, blocks) = fallback_chain(0);
    assert_eq!(rank_of(&l.vote_engine, 0), 2);
    let _ = l.receive_block(twin_of_a5(&blocks).view(), 10);
    let (outcome, _) = l.on_tick(I + W2 + S31);
    let f = created(&l, &outcome).expect("the round opener");
    let proof = TwinFactView::from_payload(f.view().payload()).expect("frames");
    assert_eq!(proof.round(), Some(2));
    let j = l.approval.rank_of(0).expect("a member");
    assert!(!l.approval.holds_rank(j));
    let _ = l.on_tick(I + W2 + S31 + 1);
    assert!(l.approval.holds_rank(j), "the self-support");
}

/// The tops' blocks 6..=`s + H − 1` on `a5`, so the next block `f = s + H`
/// makes `y`'s conflict penalty-only.
fn tops_to_the_late_side(blocks: &[Block; 6]) -> std::vec::Vec<Block> {
    let (mut g, _, _) = fallback_chain(1);
    let h = g.verification_horizon().expect("H");
    let mut run: std::vec::Vec<Block> = std::vec::Vec::new();
    for seq in 6..5 + h {
        let top = g.vote_engine.top_creator().expect("top");
        let block = normal_after(
            &g,
            run.last().unwrap_or(&blocks[5]),
            top,
            700 + u64::from(seq),
        );
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        run.push(block);
    }
    run
}

/// Node `local` holding the tops' run and `y`, then `extra`.
fn on_the_late_side(local: u32, run: &[Block], y: &Block, extra: &[&Block]) -> SupportChain {
    let (_, mut bc, _) = fallback_chain(local);
    for block in run.iter().chain([y]).chain(extra.iter().copied()) {
        assert_eq!(
            receive(&mut bc, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    bc
}

/// DEC-501 — a penalty-only conflict (`f = s + H`) arms the schedule like a
/// round, and the admitted lower rank (#5) makes the penalty-only fact block
/// in deviation form: no members, no round, the deviation's accumulator
/// open; a fresh peer judges it with I-43 in full.
#[test]
fn a_lower_rank_makes_the_penalty_only_fact_block() {
    let (_, _, blocks) = fallback_chain(5);
    let y = twin_of_a5(&blocks);
    let run = tops_to_the_late_side(&blocks);
    let mut l = on_the_late_side(5, &run, &y, &[]);
    let f = run.last().expect("run").view().sequence() + 1;
    assert!(l.due_twin_fact(l.active_chain_head_idx, f).is_some());
    assert_eq!(l.grace_state, GraceState::Armed, "armed by the conflict");
    let rank = rank_of(&l.vote_engine, 5);
    assert!(rank > 0, "precondition: a lower rank");
    let top = l.vote_engine.top_creator().expect("top");
    let at = l.rank_instant(rank).expect("armed");
    let (outcome, _) = l.on_tick(at - 1);
    assert!(created(&l, &outcome).is_none(), "1 ms before");
    let (outcome, _) = l.on_tick(at);
    let fact = created(&l, &outcome).expect("the penalty-only fact block");
    let view = fact.view();
    assert_eq!(
        (view.sequence(), view.creator(), view.first_voted_node()),
        (f, 5, top)
    );
    let proof = TwinFactView::from_payload(view.payload()).expect("frames");
    assert_eq!((proof.m(), proof.round()), (0, None), "penalty-only");
    assert_eq!(l.approval.deviation(), Some((f, &view.hash())));
    let mut peer = on_the_late_side(0, &run, &y, &[]);
    assert_eq!(fact_reason(&mut peer, &fact), None);
}

/// DEC-501 — a lower rank's penalty-only fact block whose creator goes
/// silent is re-proposed by the next admitted rank as DEC-200's sibling,
/// its payload byte-equal; a peer admits the sibling. On the late side the
/// order at `f − 1` is #4 (the top), then #0, #1, #2.
#[test]
fn a_silent_penalty_only_proposer_gets_a_sibling() {
    let (_, _, blocks) = fallback_chain(0);
    let y = twin_of_a5(&blocks);
    let run = tops_to_the_late_side(&blocks);
    let mut l = on_the_late_side(0, &run, &y, &[]);
    let ranks: std::vec::Vec<u32> = (0..3).map(|n| rank_of(&l.vote_engine, n)).collect();
    assert_eq!(ranks, [1, 2, 3], "precondition: the order at f − 1");
    let at = l.rank_instant(1).expect("armed");
    let (outcome, _) = l.on_tick(at);
    let fact = created(&l, &outcome).expect("rank 1's penalty-only fact block");
    let mut v = on_the_late_side(1, &run, &y, &[&fact]);
    let at = v.rank_instant(2).expect("armed");
    let (outcome, _) = v.on_tick(at - 1);
    assert!(created(&v, &outcome).is_none(), "not before rank 2");
    let (outcome, _) = v.on_tick(at);
    let sibling = created(&v, &outcome).expect("the sibling");
    let (sv, fv) = (sibling.view(), fact.view());
    assert_eq!(
        (sv.sequence(), sv.creator(), sv.payload_type()),
        (fv.sequence(), 1, PAYLOAD_TYPE_TWIN_FACT)
    );
    assert_eq!(sv.first_voted_node(), fv.first_voted_node());
    assert_eq!(sv.previous_hash(), fv.previous_hash());
    assert_eq!(sv.payload(), fv.payload(), "byte-equal");
    let mut peer = on_the_late_side(2, &run, &y, &[&fact]);
    assert_eq!(
        receive(&mut peer, &sibling),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert!(peer.blocks.find(sv.sequence(), &sv.hash()).is_some());
    let mut fresh = on_the_late_side(3, &run, &y, &[]);
    assert_eq!(fact_reason(&mut fresh, &sibling), None, "I-43 in full");
}

/// DEC-500 — in an open run the position is its creator's: a round due at
/// `S_head + 1` above another proposer's run does not arm the schedule.
#[test]
fn a_due_round_above_an_open_run_arms_nothing() {
    let (_, mut l, blocks) = fallback_chain(5);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let (outcome, _) = l.on_tick(I + W2);
    let d = created(&l, &outcome).expect("rank 1's deviation");
    let (_, mut peer, _) = fallback_chain(0);
    let _ = peer.receive_block(d.view(), I + W2);
    assert_eq!(peer.active_open_run, 6);
    let _ = peer.receive_block(twin_of_a5(&blocks).view(), I + W2 + 1);
    let head = peer.active_chain_head_idx;
    assert!(peer.due_twin_fact(head, 7).is_some(), "a round due at 7");
    assert_eq!(peer.grace_state, GraceState::Unarmed);
}
