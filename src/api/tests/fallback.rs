//! Story 8.5 — fallback creation: the direct case (AC5) and DEC-200's
//! sibling (AC6, DEC-493, DEC-494, DEC-496). The support chain's order at
//! #5: #1 (the top), #5, #0, #2, #3, #4.

use super::creation::{PARKED, creator_chain, creator_chain_on, pay};
use super::fact::fact_reason;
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
    assert_eq!(
        l.creation_instant(10, Creation::Open, &mut None),
        Some(I + W2 + S31)
    );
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
    super::logging::listen();
    let _ = l.receive_block(top.view(), I + W2 + S31 + 10);
    super::logging::told_once("WARN approval state=given-up", &d, "cause=regular-block");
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

/// DEC-205 — a fault while the sibling's rewind of `d1` is restored: the tick
/// creates nothing and the node re-enters Collecting. A fault before the rewind
/// only refuses.
#[test]
fn a_failed_restore_of_the_siblings_rewind_reenters_collecting() {
    let mut reentered = 0;
    let mut refusals = 0;
    for reads in 0..6 {
        let (g, mut l, blocks) = creator_chain_on(3, failing_storage(3), 80);
        clocked(&mut l);
        let tx = pay(10, F, 1);
        let view = TransactionView::from_bytes(tx.as_bytes()).expect("a transaction");
        let _ = l.receive_transaction(view, 10);
        let d1 = deviation_after(&g, &blocks[5], 5, 1);
        let _ = l.receive_block(d1.view(), I + 10);
        let now = l.rank_instant(4).expect("armed");
        l.storage.failing_slot = slot(&l, &d1);
        l.storage.reads_left.set(reads);
        l.storage.failures_left.set(1);
        let exits = counted(&READY_EXITS);
        logging::listen();
        let (outcome, _) = l.on_tick(now);
        // Record 2 tells the re-entry, not record 18.
        let lines = logging::heard();
        let told: std::vec::Vec<_> = lines.iter().filter(|l| l.contains("not-created")).collect();
        let refused = "WARN not-created kind=sibling seq=6 step=build cause=unreadable";
        assert!(
            told.is_empty() || (l.is_ready() && *told == [refused]),
            "{told:?}"
        );
        refusals += told.len();
        let lines = !cfg!(feature = "logging")
            || lines.iter().any(|line| {
                line.contains("from=ready to=collecting cause=projection-restore head=")
            });
        if counted(&READY_EXITS) > exits {
            reentered += 1;
            assert!(lines, "reads {reads}");
            assert!(created(&l, &outcome).is_none(), "reads {reads}");
        }
    }
    assert!(reentered > 0);
    assert_eq!(refusals > 0, cfg!(feature = "logging"));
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
        assert!(l.build_sibling_into(idx, 77, &mut out).is_ok());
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

// --- AC11: end to end on `NextCall` -------------------------------------------

/// Node `local` on the support chain holding the transfer from 10.
pub(super) fn world(local: u32) -> SupportChain {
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
    super::logging::listen();
    let (sent, _, _) = follow(&mut p, instant(&next), I + W2, 3);
    let (at, sibling) = sent.into_iter().next().expect("the sibling");
    super::logging::tells_created(&sibling, "sibling", "2");
    super::logging::told_once("INFO approval state=opened", &sibling, "needed=2");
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

// --- DEC-501 (a): an admitted lower rank makes the due fact block -------------

/// Node #3's twin of `a5` on `a4`: the conflict `(3, 5, a4)`.
fn twin_of_a5(blocks: &[Block; 6]) -> Block {
    resign(
        &tx_block(5, blocks[4].view().hash(), 0, votes_for(5, 2, 1, 9_999)),
        3,
        blocks[5].view().consumed_votes(),
        key_of(3),
    )
}

/// DEC-501 (a) — a due conflict arms the schedule with an empty mempool
/// (the top has content to make, DEC-477), so the creation term is rank 1's
/// first expiry, not the scan's `now`.
#[test]
fn a_due_conflict_arms_the_schedule_with_an_empty_mempool() {
    let (_, mut l, blocks) = fallback_chain(5);
    assert_eq!(l.grace_state, GraceState::Unarmed);
    let y = twin_of_a5(&blocks);
    super::logging::listen();
    let (_, next) = l.receive_block(y.view(), 10);
    super::logging::said(
        &["grace"],
        &[std::format!(
            "DEBUG grace state=starts seq=6 from={I} cause=fact"
        )],
    );
    assert_eq!((l.grace_state, l.grace_base), (GraceState::Armed, I));
    assert_eq!(instant(&next), Some(I + W2), "rank 1's expiry");
}

/// AC4 (DEC-501 (a), DEC-503) — the top silent, rank 1 (node #5) makes the
/// conflict's fact block at its first expiry in deviation form: the top
/// and its snapshot, `y`'s proof, the deviation's accumulator open. A fresh
/// peer judges it with I-43 in full, admits it and applies FR72.
#[test]
fn rank_one_makes_the_fact_block_in_deviation_form_when_the_top_is_silent() {
    let (_, mut l, blocks) = fallback_chain(5);
    let y = twin_of_a5(&blocks);
    let _ = l.receive_block(y.view(), 10);
    let (top_cv, own_cv) = (grown_at(&l, 1), grown_at(&l, 5));
    let snapshot = grown_at(&l, 3);
    let (outcome, _) = l.on_tick(I + W2 - 1);
    assert!(created(&l, &outcome).is_none(), "1 ms before");
    let (outcome, _) = l.on_tick(I + W2);
    let f = created(&l, &outcome).expect("the fact block");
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
    assert_eq!(
        proof.proof_header(),
        &y.view().serialized_bytes()[..HEADER_SIZE]
    );
    assert_eq!(proof.snapshot(), snapshot);
    assert_eq!(l.approval.deviation(), Some((6, &view.hash())));
    assert_eq!(l.active_open_run, 6, "an ordinary deviation's run");
    let (_, mut peer, _) = fallback_chain(0);
    let _ = peer.receive_block(y.view(), 10);
    assert_eq!(fact_reason(&mut peer, &f), None, "I-43 in full");
    let (_, mut peer, _) = fallback_chain(0);
    let _ = peer.receive_block(y.view(), 10);
    let outcome = peer.receive_block(f.view(), I + W2).0;
    assert!(
        matches!(
            outcome,
            ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
        ),
        "{outcome:?}"
    );
    assert_eq!(head_of(&peer), (6, view.hash()));
    assert_eq!(peer.vote_engine.accumulated_vote_of(3), 0, "FR72: c reset");
    let idx = slot(&peer, &f);
    assert_eq!(
        peer.blocks.get(idx).expect("held").equivocator_filter(),
        Some(3)
    );
}

/// The tops' blocks 6..=`s + H − 1` on `a5`, so the next block is
/// `f = s + H`, the producer's horizon for `y`'s conflict.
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

/// DEC-501 (a), DEC-503 — a conflict at the producer's horizon (`f = s + H`)
/// arms the schedule, and the admitted lower rank (#5) makes the fact block
/// in deviation form, the deviation's accumulator open; a fresh peer judges
/// it with I-43 in full.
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
    assert!(TwinFactView::from_payload(view.payload()).is_some());
    assert_eq!(l.approval.deviation(), Some((f, &view.hash())));
    let mut peer = on_the_late_side(0, &run, &y, &[]);
    assert_eq!(fact_reason(&mut peer, &fact), None);
}

/// AC5 (DEC-501 (b), DEC-505; M4, M5) — a lower rank's fact block whose
/// creator goes silent is re-proposed by the next admitted rank as DEC-200's
/// sibling, its payload byte-equal; a peer holding both admits the sibling
/// and applies FR72 exactly once on the branch FR21 keeps: its votes equal
/// a fresh node's that received only the winner. AC8 (re-homed from 8.6's
/// retry test): a node holding its own child of `p − 1` never makes a
/// second one (DEC-451). On the late side the order at `f − 1` is #4
/// (the top), then #0, #1, #2.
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
    let fact = created(&l, &outcome).expect("rank 1's fact block");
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
    // AC8: the maker whose own child of `p − 1` FR21 leaves aside holds the
    // other maker's block as its head `d1`, the run open, so only DEC-451
    // stops a second own child, at rank 2's expiry or later. That is the
    // sibling maker while the sibling stays a side block, else #0 once it
    // holds the sibling (FR21's winner differs per scheme).
    let (maker, other) = if head_of(&v).1 == fv.hash() {
        (&mut v, fv.hash())
    } else {
        let _ = l.receive_block(sibling.view(), at);
        (&mut l, sv.hash())
    };
    assert_eq!(head_of(maker), (fv.sequence(), other), "precondition");
    assert_eq!(maker.active_open_run, fv.sequence(), "precondition");
    for now in [at, at + S31] {
        let (outcome, _) = maker.on_tick(now);
        assert!(created(maker, &outcome).is_none(), "no second own child");
    }
    let mut peer = on_the_late_side(2, &run, &y, &[&fact]);
    assert_eq!(
        receive(&mut peer, &sibling),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert!(peer.blocks.find(sv.sequence(), &sv.hash()).is_some());
    let winner = if head_of(&peer).1 == sv.hash() {
        &sibling
    } else {
        &fact
    };
    assert_eq!(head_of(&peer), (fv.sequence(), winner.view().hash()));
    assert_eq!(peer.vote_engine.accumulated_vote_of(3), 0, "FR72: c reset");
    let fresh = on_the_late_side(2, &run, &y, &[winner]);
    assert_eq!(votes_of(&peer), votes_of(&fresh), "FR72 once");
    let mut fresh = on_the_late_side(3, &run, &y, &[]);
    assert_eq!(fact_reason(&mut fresh, &sibling), None, "I-43 in full");
}

/// DEC-500 — in an open run the position is its creator's: a conflict due
/// at `S_head + 1` above another proposer's run does not arm the schedule.
#[test]
fn a_due_conflict_above_an_open_run_arms_nothing() {
    let (_, mut l, blocks) = fallback_chain(5);
    submit_at(&mut l, &pay(10, F, 1), 10);
    let (outcome, _) = l.on_tick(I + W2);
    let d = created(&l, &outcome).expect("rank 1's deviation");
    let (_, mut peer, _) = fallback_chain(0);
    let _ = peer.receive_block(d.view(), I + W2);
    assert_eq!(peer.active_open_run, 6);
    let _ = peer.receive_block(twin_of_a5(&blocks).view(), I + W2 + 1);
    let head = peer.active_chain_head_idx;
    assert!(peer.due_twin_fact(head, 7).is_some(), "a conflict due at 7");
    assert_eq!(peer.grace_state, GraceState::Unarmed);
}
