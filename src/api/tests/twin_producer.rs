//! Stories 8.6, 8.7 — the producer side of twin resolution (FR71, FR72;
//! DEC-477, DEC-478, DEC-480, DEC-481, DEC-501, DEC-503..505): the
//! open-run creation gate, the build-time detection and its creation term,
//! and the fact block — the evidence for the FR72 penalty only, built at
//! any `f ≤ s + H` (no round, no run of its own, DEC-503).
//!
//! The world is 6.13's [`twin_chain`]: node #1's `a3` on node #0's `a2` is
//! active, node #1's FR21-lighter sibling `y` of `a3` is a side branch, and
//! the local node #0 is the top at `a3`.

use super::fact::*;
use super::fixtures::*;
use super::*;
use moonblokz_chain_types::calculate_hash;

// --- The open-run creation gate ---------------------------------------------------------

/// AC2 (F6) — a third node that is the top at another proposer's deviation
/// `d` makes no block while `d`'s run is open, although a transaction is
/// held: no creation term, no signing, no `debug_assert!` on a refused own
/// block.
#[test]
fn a_third_node_creates_nothing_inside_another_proposers_run() {
    let (g, mut l, blocks) = super::creation::creator_chain(5, 80);
    let d = deviation_after(&g, &blocks[5], 2, 1);
    assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(l.vote_engine.top_creator(), Some(5));
    assert_eq!(l.active_open_run, 6, "d's run is open");
    let (_, next) =
        super::creation::submit_at(&mut l, super::creation::pay(10, 1, 1).as_bytes(), 0);
    assert_eq!(super::creation::at(next), None, "no creation term");
    let stored = l.blocks.len();
    for now in [0, super::creation::INTERVAL, 4 * super::creation::INTERVAL] {
        let (block, next) = super::creation::tick(&mut l, now);
        assert!(block.is_none());
        assert_eq!(super::creation::at(next), None);
    }
    assert_eq!(l.blocks.len(), stored, "nothing built");
}

// --- AC4: the build-time detection and its creation term --------------------------------

/// AC4 (DEC-478) — with `y` a side twin of `a3` and the local node the top
/// at `a3`, the next block records `(1, 3, a2)`: the scan names `y` and
/// `a3`, and the creation term is due at once, though no transaction is
/// held.
#[test]
fn a_side_twin_makes_the_fact_block_due_at_once() {
    let (bc, _, a3, y) = twin_chain();
    let (head, f, rank) = bc.creation_gate(0).expect("the top at a3");
    assert_eq!(rank, 0, "the top");
    assert_eq!((head, f), (slot(&bc, &a3), 4));
    super::logging::listen();
    let due = bc.due_twin_fact(head, f).expect("a conflict to record");
    assert_eq!(
        (due.y, due.x, due.c, due.s),
        (slot(&bc, &y), slot(&bc, &a3), 1, 3)
    );
    assert_eq!(bc.creation_instant(77, Creation::Open, &mut None), Some(77));
    // Told where it was learned, at the intake, and by no later scan.
    super::logging::said::<&str>(&["twin"], &[]);
}

/// AC1 — without a twin nothing is due: the creation term waits for content.
#[test]
fn no_twin_no_fact_term() {
    let (bc, _, _, _) = two_creator_chain();
    let (head, f, rank) = bc.creation_gate(0).expect("the top at a3");
    assert_eq!(rank, 0, "the top");
    assert!(bc.due_twin_fact(head, f).is_none());
    assert_eq!(bc.creation_instant(77, Creation::Open, &mut None), None);
}

/// AC4 (I-43 rule 4b) — a conflict whose fact block is already in the
/// window is not recorded again: after a peer's fact block for `(1, 3)` the
/// scan finds nothing.
#[test]
fn a_recorded_conflict_is_not_due_again() {
    let (mut bc, _, a3, y) = twin_chain();
    let e = fact_on(&bc, &a3, &y);
    assert_eq!(receive(&mut bc, &e), ReceiveBlockOutcome::AcceptedSilently);
    let head = slot(&bc, &e);
    assert!(bc.due_twin_fact(head, 5).is_none());
}

/// AC4 (DEC-481, DEC-503; M3) — the scan's reach: on a chain whose head is
/// 9 or 10, `y` at `s = 3` is due at `f = 10 = s + H − 1` and at
/// `f = 11 = s + H` alike (no round-opening boundary); past `s + H` the
/// scan reaches below `f − H` and finds nothing.
#[test]
fn the_scan_reaches_from_f_minus_h_to_f_minus_one() {
    for (last, f) in [(9u32, 10u32), (10, 11)] {
        let (mut bc, a2, head) = long_chain(last);
        let y = twin_y(&a2);
        assert_eq!(receive(&mut bc, &y), ReceiveBlockOutcome::AcceptedSilently);
        let head = bc.blocks.find(last, &head).expect("the head");
        let due = bc.due_twin_fact(head, f).expect("due");
        assert_eq!((due.c, due.s), (1, 3));
        assert!(bc.due_twin_fact(head, 12).is_none(), "s < f − H at f = 12");
    }
}

// --- AC3, AC4: the fact block -----------------------------------------------------------

/// AC3 / AC4 (DEC-477, DEC-503) — at `f = s + 1` the tick builds the fact
/// block byte for byte as the consumer-side fixture does; it becomes the
/// head, opens no run and names `c` in its FR72 filter, so the creation
/// gate stays open. A peer that saw `y` admits it silently (no support).
#[test]
pub(super) fn the_tick_builds_the_fact_block_and_opens_no_run() {
    super::logging::listen();
    let (mut bc, _, a3, y) = twin_chain();
    let expected = fact_on(&bc, &a3, &y);
    super::logging::tells_twin("found", &y, &a3);
    super::logging::listen();
    let (fact, _) = super::creation::tick(&mut bc, 1_000);
    let fact = fact.expect("the fact block");
    super::logging::said::<&str>(&["twin"], &[]);
    super::logging::tells_created(&fact, "twin-fact", "0");
    assert_eq!(
        fact.view().serialized_bytes(),
        expected.view().serialized_bytes(),
        "byte for byte"
    );
    assert_eq!(head_of(&bc), (4, fact.view().hash()));
    assert_eq!(bc.active_open_run, NO_OPEN_RUN, "no run");
    let idx = slot(&bc, &fact);
    assert_eq!(
        bc.blocks.get(idx).expect("held").equivocator_filter(),
        Some(1)
    );
    assert!(bc.creation_gate(1_000).is_some(), "the gate stays open");

    let (mut peer, _, _, _) = twin_chain();
    assert_eq!(
        receive(&mut peer, &fact),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&peer), head_of(&bc));
    assert_eq!(peer.active_open_run, NO_OPEN_RUN);
}

/// `block` received at the fixtures' unpaced instant: the outcome, the
/// instant and its `NextCall`.
fn receive_now<S: StorageTrait>(
    bc: &mut Chain16<S>,
    block: &Block,
) -> (ReceiveBlockOutcome, u64, NextCall) {
    let now = unpaced_now(bc);
    let (outcome, next) = bc.receive_block(block.view(), now);
    (outcome, now, next)
}

/// [`twin_chain`] over [`LongStorage`] (room for the blocks above `a3`):
/// node #0's genesis, `a2`, `a3` and `y`. `y` is FR21-lighter than `a3`, so
/// it stays a side branch (Story 8.7 F6).
fn twin_chain_long() -> Chain16<LongStorage> {
    let mut storage = LongStorage::new();
    storage
        .init([key_of(0); PRIVATE_KEY_SIZE], 0, [0u8; INIT_PARAMS_SIZE])
        .ok()
        .expect("the test backend initializes");
    let mut bc = local_node(0, storage);
    let genesis = bc
        .process_genesis(CURRENCY, window_config_builder(16).content())
        .ok()
        .expect("genesis succeeds");
    let a2 = alt(2, genesis.block_one.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 0, 8, false);
    for block in [&a2, &a3, &twin_y(&a2)] {
        assert_eq!(
            receive(&mut bc, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(head_of(&bc), (3, a3.view().hash()), "y stays a side branch");
    bc
}

/// The active block at `seq` on `bc`'s head.
fn active_at<S: StorageTrait>(bc: &Chain16<S>, seq: u32) -> u32 {
    let head = bc.active_chain_head_idx;
    bc.ancestor_at(head, seq).ok().flatten().expect("active")
}

/// The hash of the active block at `seq`.
fn active_hash<S: StorageTrait>(bc: &Chain16<S>, seq: u32) -> [u8; 32] {
    *bc.blocks.get(active_at(bc, seq)).expect("held").hash()
}

/// AC1, DEC-501 (a) — a node that is not the top makes no fact block
/// before its rank is admitted: on [`long_chain`]`(10)` node #1 makes block
/// 11; the held twin arms the schedule, and the fact term is the local
/// rank's expiry, not `now`.
#[test]
fn a_node_that_is_not_the_top_waits_for_its_rank() {
    let (mut bc, a2, _) = long_chain(10);
    let y = twin_y(&a2);
    let (_, now, _) = receive_now(&mut bc, &y);
    assert_eq!(bc.creation_gate(now), None, "not admitted yet");
    let (_, _, rank) = bc.creation_gate_open().expect("registered");
    assert!(rank > 0);
    let expiry = bc.rank_instant(rank).expect("armed by the twin");
    assert!(expiry > now);
    assert_eq!(
        bc.creation_instant(now, Creation::Open, &mut None),
        Some(expiry)
    );
}

/// AC1 — the intake that stores `y` at the entitled node returns
/// `At(now)` with an empty mempool (the creation term, DEC-454).
#[test]
fn the_intake_storing_the_twin_returns_at_now() {
    let (mut bc, _, a2, _) = two_creator_chain();
    let y = twin_y(&a2);
    let (outcome, now, next) = receive_now(&mut bc, &y);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        bc.creation_instant(now, Creation::Open, &mut None),
        Some(now)
    );
    assert!(
        super::creation::at(next).is_some_and(|at| at <= now),
        "the intake's NextCall is due"
    );
}

/// AC4 (D5, DEC-481; M2) — two conflicts: the lower `s` first. On
/// [`long_chain`]`(7)` node #1's blocks 3 and 5 each have a side twin; the
/// next block (8, node #0's) records `s = 3`.
#[test]
fn of_two_conflicts_the_lower_sequence_is_recorded_first() {
    let (mut bc, a2, _) = long_chain(7);
    let y3 = twin_y(&a2);
    let y5 = alt(5, active_hash(&bc, 4), 1, 1, 1, 905, false);
    for y in [&y5, &y3] {
        assert_eq!(receive(&mut bc, y), ReceiveBlockOutcome::AcceptedSilently);
    }
    let (head, f, _) = bc.creation_gate(0).expect("node #0 makes 8");
    assert_eq!(f, 8);
    let due = bc.due_twin_fact(head, f).expect("due");
    assert_eq!((due.c, due.s, due.y), (1, 3, slot(&bc, &y3)));
}

/// AC4 (D5, DEC-503; M2) — a conflict at `s = f − H` beside a later one: the
/// one nearest its horizon is recorded, so neither is lost to the FR58
/// reclamation. On [`long_chain`]`(11)` node #0's block 4 and node #1's
/// block 5 each have a side twin; the next block is 12 = 4 + H, and the
/// tick builds the fact block proving the twin of 4.
#[test]
fn the_conflict_nearest_its_horizon_is_recorded_first() {
    let (mut bc, _, head_hash) = long_chain(11);
    let y4 = alt(4, active_hash(&bc, 3), 0, 0, 1, 904, false);
    let y4 = real_on(&bc, &y4, 0, 1);
    let y5 = alt(5, active_hash(&bc, 4), 1, 1, 1, 905, false);
    for y in [&y5, &y4] {
        assert_eq!(receive(&mut bc, y), ReceiveBlockOutcome::AcceptedSilently);
    }
    let (head, f, _) = bc.creation_gate(0).expect("node #0 makes 12");
    assert_eq!(f, 12);
    let due = bc.due_twin_fact(head, f).expect("due");
    assert_eq!((due.c, due.s), (0, 4), "the lower s");
    let expected = fact_at(&bc, 11, head_hash, &y4);
    let (block, _) = super::creation::tick(&mut bc, 100);
    assert_eq!(
        block.expect("the fact block").view().serialized_bytes(),
        expected.view().serialized_bytes()
    );
}

/// AC4 — a forged sibling stored unverified (as while collecting):
/// the tick's twin check deletes it, builds nothing, and the next root arms
/// no fact term (no loop).
#[test]
fn a_forged_twin_is_deleted_by_the_tick_and_arms_nothing_again() {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let forged = resign(&twin_y(&a2), 1, twin_y(&a2).view().consumed_votes(), 0x55);
    let a2i = slot(&bc, &a2);
    plant_child(&mut bc, &forged, a2i, false, true);
    let (head, f, _) = bc.creation_gate(0).expect("the top");
    assert!(
        bc.due_twin_fact(head, f).is_some(),
        "the scan verifies nothing"
    );
    logging::listen();
    let (block, _) = super::creation::tick(&mut bc, 100);
    assert!(block.is_none(), "nothing built");
    logging::deletes(&forged, "forged");
    super::logging::tells_twin("forged", &forged, &a3);
    assert_eq!(status_of(&bc, &forged), None, "deleted");
    assert!(bc.due_twin_fact(head, f).is_none());
    assert_eq!(
        bc.creation_instant(100, Creation::Open, &mut None),
        None,
        "no loop"
    );
}

/// AC1 (715 (2)) — a sibling stored without bit 5 (as while collecting) is
/// verified by the tick, which marks it and builds the fact block.
#[test]
fn an_unverified_twin_is_verified_by_the_tick_then_recorded() {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let y = twin_y(&a2);
    let a2i = slot(&bc, &a2);
    plant_child(&mut bc, &y, a2i, false, true);
    assert_eq!(verified(&bc, &y), Some(false));
    super::logging::listen();
    let (block, _) = super::creation::tick(&mut bc, 100);
    super::logging::tells_twin("found", &y, &a3);
    let block = block.expect("the fact block");
    assert_eq!(verified(&bc, &y), Some(true), "bit 5 set by the tick");
    assert_eq!(
        block.view().serialized_bytes(),
        fact_on(&two_creator_chain().0, &a3, &y)
            .view()
            .serialized_bytes()
    );
}

/// AC1 — an honest fork (a sibling by another creator) is no twin: no term.
#[test]
fn an_honest_fork_makes_no_fact_term() {
    let (mut bc, _, a2, _) = two_creator_chain();
    let fork = valued_by(3, a2.view().hash(), 1, 20, 0, key_of(0));
    let a2i = slot(&bc, &a2);
    plant_child(&mut bc, &fork, a2i, true, true);
    let (head, f, _) = bc.creation_gate(0).expect("the top");
    assert!(bc.due_twin_fact(head, f).is_none());
}

/// AC4 (DEC-503; M3) — a conflict alone at `f = s + H`, the producer's
/// horizon: node #0's own block 4 twinned, the next block 12 (node #0's).
/// It opens no run, and its FR72 filter names `c`.
#[test]
fn a_late_conflict_is_built_at_s_plus_h() {
    let (mut bc, _, head_hash) = long_chain(11);
    let y4 = real_on(&bc, &alt(4, active_hash(&bc, 3), 0, 0, 1, 904, false), 0, 1);
    assert_eq!(receive(&mut bc, &y4), ReceiveBlockOutcome::AcceptedSilently);
    let expected = fact_at(&bc, 11, head_hash, &y4);
    let (block, _) = super::creation::tick(&mut bc, 100);
    let block = block.expect("the fact block");
    assert_eq!(
        block.view().serialized_bytes(),
        expected.view().serialized_bytes()
    );
    assert_eq!(head_of(&bc), (12, block.view().hash()));
    assert_eq!(bc.active_open_run, NO_OPEN_RUN, "no run");
    let idx = slot(&bc, &block);
    assert_eq!(
        bc.blocks.get(idx).expect("held").equivocator_filter(),
        Some(0)
    );
}

// --- AC4: rule 3 skipped by a verified match (DEC-480) ----------------------------------

/// The I-43 rule 3 verifications and match reads `f` causes.
fn counted_proofs(f: impl FnOnce()) -> (u32, u32) {
    use crate::approval::test_seams::{FACT_PROOF_VERIFICATIONS, TWIN_MATCH_READS, counted};
    let (v, r) = (
        counted(&FACT_PROOF_VERIFICATIONS),
        counted(&TWIN_MATCH_READS),
    );
    f();
    (
        counted(&FACT_PROOF_VERIFICATIONS) - v,
        counted(&TWIN_MATCH_READS) - r,
    )
}

/// AC4 (DEC-480) — the own admission and a peer holding `y` with bit 5 verify no
/// proof (one match read each); a peer not holding `y` verifies it once; a
/// peer holding `y` without bit 5 verifies it once.
#[test]
fn a_verified_twin_spares_the_proof_verification() {
    let (mut bc, _, a3, y) = twin_chain();
    assert_eq!(verified(&bc, &y), Some(true));
    let mut fact = None;
    assert_eq!(
        counted_proofs(|| fact = super::creation::tick(&mut bc, 100).0),
        (0, 1),
        "the own admission: y read (a3, the branch's own, skipped)"
    );
    let fact = fact.expect("built");

    let (mut peer, _, _, _) = twin_chain();
    assert_eq!(
        counted_proofs(|| {
            receive(&mut peer, &fact);
        }),
        (0, 1),
        "a peer holding y verified"
    );

    let (mut bare, _, _, _) = two_creator_chain();
    assert_eq!(
        counted_proofs(|| assert_eq!(fact_reason(&mut bare, &fact), None)),
        (1, 0),
        "a peer without y: no fork at P, no read"
    );

    let (mut unverified, _, a2, _) = two_creator_chain();
    let a2i = slot(&unverified, &a2);
    plant_child(&mut unverified, &y, a2i, false, true);
    assert_eq!(
        counted_proofs(|| assert_eq!(fact_reason(&mut unverified, &fact), None)),
        (1, 0),
        "bit 5 unset: no match read, the full check"
    );
    let _ = a3;
}

/// AC4 (DEC-480) — a peer holding `y` verified refuses a proof that differs from
/// `y` in one signature byte, or carries `y`'s header with another payload
/// hash: no match, the full check runs and fails.
#[test]
fn a_near_miss_proof_is_verified_in_full_and_refused() {
    let (mut bc, _, a3, y) = twin_chain();
    let mut header = [0u8; HEADER_SIZE];
    header.copy_from_slice(&y.view().serialized_bytes()[..HEADER_SIZE]);
    let payload_hash = calculate_hash(y.view().payload());
    let mut bad_signature = header;
    bad_signature[HEADER_SIZE - 1] ^= 1;
    let mut other_hash = payload_hash;
    other_hash[0] ^= 1;
    let oracle = fact_on(&bc, &a3, &y);
    let view = oracle.view();
    for proof in [(&bad_signature, &payload_hash), (&header, &other_hash)] {
        let block = fact_form_raw(
            4,
            a3.view().hash(),
            (0, key_of(0), view.consumed_votes()),
            (0, 0),
            proof,
            vote_snapshot(bc.vote_engine.accumulated_vote_of(1)),
        );
        assert_eq!(
            counted_proofs(|| assert_eq!(
                fact_reason(&mut bc, &block),
                Some(ValidationReason::TwinFactProof)
            ))
            .0,
            1
        );
    }
}

// --- AC7: a deviation run takes only due replays and its evidence (DEC-484) -------------

/// Story 8.6 AC17 — a deviation run refuses its proposer's padding at a
/// non-obligated position. (Story 9.2: re-homed on real chain-config drops
/// — node 4's `d` at #23 on [`config_run_chain`]: its replays at the
/// obligated #24..=#26 (the chain-config #8..=#10 dropped) are admitted,
/// its normal-form padding at #27, which drops the clean slot #11 and owes
/// nothing, passes rules 1–5 and is refused as run content — the step with
/// #27 obligated would take it, so the obligation alone decides; the
/// DEC-484 seam is retired.)
#[test]
fn a_deviation_run_refuses_padding_at_a_non_obligated_position() {
    let (mut g, _, blocks) = config_run_chain(4);
    let d = deviation_after(&g, &blocks[22], 4, 1);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(g.active_open_run, CONFIG_RUN_P);
    let replays = run_replays_by(4, &d);
    for replay in &replays {
        assert_eq!(
            receive(&mut g, replay),
            ReceiveBlockOutcome::AcceptedSilently,
            "an obligated position: the replay"
        );
    }
    assert_eq!(g.active_open_run, CONFIG_RUN_P, "the run is still open");
    assert_eq!(
        g.next_obligation,
        Some(TailObligation::None),
        "#27 drops the clean slot #11: nothing owed"
    );
    let padding = normal_after(&g, &replays[2], 4, 2);
    assert_eq!(
        run_rules(
            &padding.view(),
            Some((CONFIG_RUN_P, 4)),
            g.verification_horizon()
        ),
        Ok(()),
        "rules 1–5 admit it"
    );
    assert_eq!(
        step_reason_obligated(&mut g, &padding, Some(false)),
        Some(ValidationReason::RunContent),
        "a non-obligated position"
    );
    assert_eq!(
        step_reason_obligated(&mut g, &padding, Some(true)),
        None,
        "the control: the obligation alone decides"
    );
    assert_eq!(
        receive(&mut g, &padding),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(head_of(&g), (CONFIG_RUN_P + 3, replays[2].view().hash()));
}

// --- AR16 -------------------------------------------------------------------------------

/// The tick sequence of the producer test: each tick's block bytes and
/// `NextCall` instant.
#[allow(clippy::type_complexity)]
fn producer_run() -> std::vec::Vec<(Option<std::vec::Vec<u8>>, Option<u64>)> {
    let (mut bc, _, _, _) = twin_chain();
    (0..3u64)
        .map(|i| {
            let (block, next) = super::creation::tick(&mut bc, 1_000 + i);
            (
                block.map(|b| b.view().serialized_bytes().to_vec()),
                super::creation::at(next),
            )
        })
        .collect()
}

/// AR16 (FR63) — the same events from identical construction inputs give
/// identical blocks and `NextCall` values: the fact block once, then
/// nothing (no content, the conflict recorded).
#[test]
fn the_producer_is_deterministic() {
    let run = producer_run();
    assert_eq!(run, producer_run());
    assert!(run[0].0.is_some(), "the fact block");
    assert!(run[1..].iter().all(|(block, _)| block.is_none()));
}

// --- AC4 (DEC-483): a fact block may prove a fact block ---------------------------------

/// AC4 (DEC-483) — a twin of a fact block is a conflict like any other:
/// node #0 equivocates its fact block at 4 — `e1` proving `y`, `e2`
/// proving the third twin `z`, both on `a3`. A peer (node #0's view)
/// receives both; FR21 keeps one, and at the next block the top's scan
/// finds the other as the type-5 twin and the tick builds a fact block
/// proving it, admitted by its own core with the full I-43 check (Tier 1
/// accepts the type-5 proof).
#[test]
fn the_producer_records_a_twin_fact_block() {
    let (mut node0, a2, a3, _) = twin_chain();
    let z = alt(3, a2.view().hash(), 1, 1, 3, 41, false);
    let e2 = fact_on(&node0, &a3, &z);
    let e1 = super::creation::tick(&mut node0, 100).0.expect("e1");
    assert_ne!(e1.view().hash(), e2.view().hash());
    let (active, side) = if tip_rank(&e1).outranks(&tip_rank(&e2)) {
        (&e1, &e2)
    } else {
        (&e2, &e1)
    };

    let mut peer = twin_chain_long();
    for block in [&e1, &e2] {
        assert_eq!(
            receive_now(&mut peer, block).0,
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(head_of(&peer), (4, active.view().hash()), "FR21 decides");
    let (head, f, _) = peer.creation_gate(0).expect("the top at 4");
    assert_eq!((head, f), (slot(&peer, active), 5));
    let due = peer.due_twin_fact(head, f).expect("the type-5 twin");
    assert_eq!((due.c, due.s, due.y), (0, 4, slot(&peer, side)));
    let now = unpaced_now(&mut peer);
    let (fact, _) = super::creation::tick(&mut peer, now);
    let fact = fact.expect("a fact block proving a fact block");
    let view = fact.view();
    let Some(proof) = moonblokz_chain_types::TwinFactView::from_payload(view.payload()) else {
        panic!("a fact block");
    };
    assert_eq!(
        proof.proof_header(),
        &side.view().serialized_bytes()[..HEADER_SIZE]
    );
    assert_eq!(head_of(&peer), (5, view.hash()));
}

/// AC4 (715 (1)) — a twin pair stored before its parent arms nothing;
/// once `P` (= `a2`) arrives and its stored children connect (the small
/// ones at the pacing release, DEC-456), the conflict is visible to the
/// scan and the creation term is due at once.
#[test]
fn a_twin_pair_stored_before_its_parent_arms_once_connected() {
    let (_, _, a2, a3) = two_creator_chain();
    let y = twin_y(&a2);
    let (mut bc, _, _) = ready_genesis(16);
    for block in [&a3, &y] {
        let (outcome, now, _) = receive_now(&mut bc, block);
        assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(
            bc.creation_instant(now, Creation::Open, &mut None),
            None,
            "P unknown"
        );
    }
    assert_eq!(receive(&mut bc, &a2), ReceiveBlockOutcome::AcceptedSilently);
    release_held(&mut bc);
    assert_eq!(head_of(&bc).0, 3);
    let (head, f, _) = bc.creation_gate(0).expect("the top at the connected head");
    assert_eq!(f, 4);
    let due = bc.due_twin_fact(head, f).expect("the connected pair");
    assert_eq!((due.c, due.s), (1, 3));
    let now = unpaced_now(&mut bc);
    assert_eq!(
        bc.creation_instant(now, Creation::Open, &mut None),
        Some(now)
    );
}

/// AC4 — a peer holding `y` verified whose read of `y` fails falls back to
/// the full verification (a failed read is no match).
#[test]
fn a_failed_match_read_verifies_the_proof_in_full() {
    let (mut bc, _, a2, a3) = failing_two_creator_chain();
    let y = twin_y(&a2);
    assert_eq!(receive(&mut bc, &y), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(verified(&bc, &y), Some(true));
    let fact = fact_on(&bc, &a3, &y);
    bc.storage.failing_slot = slot(&bc, &y);
    bc.storage.reads_left.set(0);
    assert_eq!(
        counted_proofs(|| assert_eq!(fact_reason(&mut bc, &fact), None)),
        (1, 1),
        "one failed match read, then the full check"
    );
}

/// AC4 (DEC-503; M3) — on [`long_chain`]`(11)` node #1's block 5 twinned:
/// `f = 12 = s + H − 1`, built in the one form there is, byte-identical to
/// the hand-built one. A peer that does not hold the twin admits it with
/// the full I-43 check: rule 3 verifies the proof once (no verified match
/// to skip it).
#[test]
fn a_conflict_at_s_plus_h_minus_one_is_built_penalty_only() {
    let (mut bc, _, head_hash) = long_chain(11);
    let h = bc.verification_horizon().expect("H");
    assert_eq!(5 + h - 1, 12, "f = s + H − 1");
    let y5 = real_on(
        &bc,
        &alt(5, active_hash(&bc, 4), 1, 1, 1, 905, false),
        1,
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &y5), ReceiveBlockOutcome::AcceptedSilently);
    let expected = fact_at(&bc, 11, head_hash, &y5);
    let (block, _) = super::creation::tick(&mut bc, 100);
    let block = block.expect("the fact block");
    assert_eq!(
        block.view().serialized_bytes(),
        expected.view().serialized_bytes()
    );
    assert_eq!(bc.active_open_run, NO_OPEN_RUN, "no run");

    let (mut peer, ..) = long_chain(11);
    let mut outcome = None;
    let counts = counted_proofs(|| outcome = Some(receive(&mut peer, &block)));
    assert_eq!(outcome, Some(ReceiveBlockOutcome::AcceptedSilently));
    assert_eq!(counts, (1, 0), "rule 3 verified, no match read");
    assert_eq!(head_of(&peer), (12, block.view().hash()));
}

/// AC4 — a peer admits the penalty-only form with the full I-43 check and
/// applies FR72: `c` is reset and the block's filter names it.
#[test]
fn a_peer_admits_the_penalty_only_form_and_applies_fr72() {
    let (mut bc, _, _) = long_chain(11);
    let y4 = real_on(&bc, &alt(4, active_hash(&bc, 3), 0, 0, 1, 904, false), 0, 1);
    assert_eq!(receive(&mut bc, &y4), ReceiveBlockOutcome::AcceptedSilently);
    let block = super::creation::tick(&mut bc, 100)
        .0
        .expect("the penalty-only fact block");

    let (mut peer, ..) = long_chain(11);
    assert!(peer.vote_engine.accumulated_vote_of(0) > 0, "precondition");
    let mut outcome = None;
    let counts = counted_proofs(|| outcome = Some(receive(&mut peer, &block)));
    assert_eq!(outcome, Some(ReceiveBlockOutcome::AcceptedSilently));
    assert_eq!(counts, (1, 0), "rule 3 verified, no match read");
    assert_eq!(head_of(&peer), (12, block.view().hash()));
    let idx = slot(&peer, &block);
    assert_eq!(
        peer.blocks.get(idx).expect("held").equivocator_filter(),
        Some(0)
    );
    assert_eq!(peer.vote_engine.accumulated_vote_of(0), 0, "FR72: c reset");
    assert_eq!(peer.active_open_run, NO_OPEN_RUN, "no run");
}

// --- AC2: hold-free convergence ---------------------------------------------------------

/// The `support_chain` world on the local node `local` with node #1's twins
/// at 6 on `a5`: `a6` and `y6`, equal in value (I-09: one creator, one
/// parent). The node receives `a6`, or with `y_first` `y6` (a node on
/// `y6`'s side). Returns the node, `a6`, `y6` and the top at the received
/// twin.
fn multi_member_world_on(local: u32, y_first: bool) -> (SupportChain, Block, Block, u32) {
    let (_, mut l, [_, _, _, _, _, a5]) = support_chain(local);
    let a6 = real_on(
        &l,
        &tx_block(6, a5.view().hash(), 0, votes_for(6, 2, 1, 6_100)),
        1,
        key_of(1),
    );
    let y6 = resign(
        &tx_block(6, a5.view().hash(), 0, votes_for(6, 4, 1, 6_200)),
        1,
        a6.view().consumed_votes(),
        key_of(1),
    );
    let first = if y_first { &y6 } else { &a6 };
    let now = unpaced_now(&mut l);
    assert_eq!(
        l.receive_block(first.view(), now).0,
        ReceiveBlockOutcome::AcceptedSilently
    );
    let top = l.vote_engine.top_creator().expect("a top");
    (l, a6, y6, top)
}

/// AC2 (F12, DEC-503; M1) — the tie case, mirroring `lifecycle.qnt`
/// `noHoldTieConvergesTest`: the equivocating top #1's two
/// equal-value twins `a6` and `y6`, delivered 2 / 2 (#0 and #2 take `a6`,
/// #3 and #4 take `y6`) and then cross-delivered: every honest node's head
/// is the FR21-best twin (Rust's own order), and the next top extends it on
/// every node. Returns every outcome and head, for AR16.
fn tie_converges() -> std::vec::Vec<(ReceiveBlockOutcome, (u32, [u8; 32]))> {
    let mut log = std::vec::Vec::new();
    let mut nodes: std::vec::Vec<(SupportChain, Block, Block)> =
        [(0, false), (2, false), (3, true), (4, true)]
            .into_iter()
            .map(|(local, y_first)| {
                let (node, a6, y6, _) = multi_member_world_on(local, y_first);
                (node, a6, y6)
            })
            .collect();
    let best = {
        let (_, a6, y6) = &nodes[0];
        assert_eq!(
            a6.view().consumed_votes(),
            y6.view().consumed_votes(),
            "a tie"
        );
        if tip_rank(a6).outranks(&tip_rank(y6)) {
            a6.view().hash()
        } else {
            y6.view().hash()
        }
    };
    for (i, (node, a6, y6)) in nodes.iter_mut().enumerate() {
        let other = if i < 2 { &*y6 } else { &*a6 };
        let outcome = receive(node, other);
        log.push((outcome, head_of(node)));
        assert_eq!(head_of(node), (6, best), "FR21's twin");
    }
    let next = {
        let (node, ..) = &nodes[0];
        let top = node.vote_engine.top_creator().expect("a top");
        assert_ne!(top, 1, "the equivocator's own reset");
        let parent = if best == nodes[0].1.view().hash() {
            &nodes[0].1
        } else {
            &nodes[0].2
        };
        normal_after(node, parent, top, 7_700)
    };
    for (node, ..) in &mut nodes {
        let outcome = receive(node, &next);
        log.push((outcome, head_of(node)));
        assert_eq!(head_of(node), (7, next.view().hash()), "one head");
    }
    log
}

/// AC2 — the tie case end to end, replayed twice from identical inputs
/// (AR16).
#[test]
fn twins_of_a_tie_converge_on_the_fr21_best() {
    let first = tie_converges();
    assert_eq!(first, tie_converges(), "AR16");
}

/// AC2 (F12, DEC-503; M1) — the nested case, mirroring `lifecycle.qnt`
/// `noHoldNestedConvergesTest`: the non-top proposer #5's twin
/// deviations `d` and `d'` at 6 on `a5`, delivered 2 / 3 (#1 and #3 take
/// `d`, #0, #2 and #4 take `d'`) and then cross-delivered: every honest
/// node's head is the FR21-best twin. Every node holds an includable
/// transfer and receives at #5's rank expiry, so the subgroup members
/// support the twin they receive first, and none supports both (FR12
/// non-conflict; the ring without its kind byte, C2). Returns every outcome
/// and head, for AR16.
fn nested_converges() -> std::vec::Vec<(ReceiveBlockOutcome, (u32, [u8; 32]))> {
    let mut log = std::vec::Vec::new();
    let mut nodes: std::vec::Vec<(SupportChain, bool)> =
        [(1, true), (3, true), (0, false), (2, false), (4, false)]
            .into_iter()
            .map(|(local, first)| (super::fallback::world(local), first))
            .collect();
    let (g, _, blocks) = super::creation::creator_chain(5, 80);
    assert_ne!(g.vote_engine.top_creator(), Some(5), "a non-top proposer");
    let rank = crate::creator::rank_of(&g.vote_engine, 5);
    let at = nodes[0].0.rank_instant(rank).expect("armed");
    let d = deviation_after(&g, &blocks[5], 5, 1);
    let d_twin = deviation_after(&g, &blocks[5], 5, 2);
    assert_eq!(
        d.view().consumed_votes(),
        d_twin.view().consumed_votes(),
        "a tie"
    );
    let best = if tip_rank(&d).outranks(&tip_rank(&d_twin)) {
        d.view().hash()
    } else {
        d_twin.view().hash()
    };
    let mut supports = [0u32; 5];
    for round in [true, false] {
        for (i, (node, first)) in nodes.iter_mut().enumerate() {
            let block = if *first == round { &d } else { &d_twin };
            let outcome = node.receive_block(block.view(), at).0;
            assert!(
                matches!(
                    outcome,
                    ReceiveBlockOutcome::AcceptedSilently
                        | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
                ),
                "{outcome:?}"
            );
            supports[i] += u32::from(matches!(
                outcome,
                ReceiveBlockOutcome::AcceptedAndSendSupport(_)
            ));
            log.push((outcome, head_of(node)));
        }
    }
    assert!(supports.contains(&1), "a supporter: {supports:?}");
    assert!(
        supports.iter().all(|&n| n <= 1),
        "FR12: no node supports both twins: {supports:?}"
    );
    for (node, _) in &nodes {
        assert_eq!(head_of(node), (6, best), "FR21's twin");
    }
    log
}

/// AC2 — the nested case end to end, replayed twice from identical inputs
/// (AR16).
#[test]
fn twin_deviations_converge_on_the_fr21_best() {
    let first = nested_converges();
    assert_eq!(first, nested_converges(), "AR16");
}

// --- AC6: FR72 under the FR23 undo across a real switch ---------------------------------

/// `mirror` extended from `tip` by its tops, each block crediting every
/// other node of the support chain once, and every block delivered to `bc`
/// too, until FR21 moves `bc` onto the mirror's branch; the new tip.
fn credits_until_switched(
    bc: &mut SupportChain,
    mirror: &mut SupportChain,
    tip: &Block,
    salt: u64,
) -> Block {
    let mut last: Option<Block> = None;
    for i in 0..8u64 {
        let prev = last.as_ref().unwrap_or(tip);
        let top = mirror.vote_engine.top_creator().expect("a top");
        let targets: std::vec::Vec<u32> = (0..6).filter(|&n| n != top).collect();
        let next = top_credits(mirror, prev, &targets, salt + 100 * i);
        for node in [&mut *mirror, &mut *bc] {
            assert_eq!(receive(node, &next), ReceiveBlockOutcome::AcceptedSilently);
        }
        if head_of(bc).1 == next.view().hash() {
            return next;
        }
        last = Some(next);
    }
    panic!("FR21 never moved the node");
}

/// AC6 (F7, FR72, FR23; M6) — FR72 under the FR23 undo across a real switch
/// on the live `Blockchain`, in [`multi_member_world_on`]'s conflict: node
/// #1's `a6` and its twin `y6` on `a5`. On `a6`'s branch `k7` credits the
/// equivocator `c = 1`, the fact block `e` at 8 proving `y6` resets it (its
/// snapshot holds the credit) and `e9` credits every node, `c`'s credit
/// dropped. FR21 then moves the node to `y6`'s heavier branch: the undo of
/// `e9` and `e` restores `c` from the snapshot and drops nothing more, and
/// the vote state equals a node's that received only `y6`'s branch. The
/// reverse switch back to `e`'s extended branch applies the penalty again
/// exactly once: the vote state equals a node's that never left it.
#[test]
fn fr72_is_undone_and_reapplied_across_a_real_switch() {
    let (mut bc, a6, y6, _) = multi_member_world_on(2, false);
    let (mut on_e, ..) = multi_member_world_on(3, false);
    let (mut on_y, ..) = multi_member_world_on(4, true);
    // `e`'s branch: k7 banks c's credit, e resets c, e9 credits c (dropped).
    let k7 = top_credits(&on_e, &a6, &[1], 70);
    for node in [&mut bc, &mut on_e] {
        assert_eq!(receive(node, &k7), ReceiveBlockOutcome::AcceptedSilently);
    }
    let banked = bc.vote_engine.accumulated_vote_of(1);
    assert!(banked > 0, "c banked a credit");
    let e = fact_on(&bc, &k7, &y6);
    for node in [&mut bc, &mut on_e] {
        assert_eq!(receive(node, &e), ReceiveBlockOutcome::AcceptedSilently);
    }
    let snapshot = TwinFactView::from_payload(e.view().payload())
        .expect("frames")
        .snapshot();
    assert_eq!(snapshot, vote_snapshot(banked));
    let e9 = top_credits(&on_e, &e, &[0, 1, 2, 3, 4, 5], 90);
    for node in [&mut bc, &mut on_e] {
        assert_eq!(receive(node, &e9), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(
        bc.vote_engine.accumulated_vote_of(1),
        0,
        "reset, credit dropped"
    );

    // FR21 moves the node to `y6`'s branch: FR23 undoes `e9`, `e`, `k7`, `a6`.
    super::logging::listen();
    assert_eq!(receive(&mut bc, &y6), ReceiveBlockOutcome::AcceptedSilently);
    let y_tip = credits_until_switched(&mut bc, &mut on_y, &y6, 400);
    assert_eq!(head_of(&bc), head_of(&on_y));
    super::logging::said(
        &["credit-drop"],
        &[std::format!(
            "INFO credit-drop state=ends creator=1 fact={} cause=undone",
            super::logging::name(&e)
        )],
    );
    assert_eq!(status_of(&bc, &e), Some(BlockStatus::Connected));
    assert!(
        bc.vote_engine.accumulated_vote_of(1) > 0,
        "c credited on y6's side"
    );
    assert_eq!(votes_of(&bc), votes_of(&on_y), "as if only y6's branch");
    assert_eq!(bc.active_branch_value, on_y.active_branch_value);

    // The reverse switch: `e`'s branch, extended, wins back.
    super::logging::listen();
    credits_until_switched(&mut bc, &mut on_e, &e9, 600);
    super::logging::said(
        &["credit-drop"],
        &[std::format!(
            "INFO credit-drop state=starts creator=1 fact={}",
            super::logging::name(&e)
        )],
    );
    assert_eq!(head_of(&bc), head_of(&on_e));
    assert_eq!(status_of(&bc, &y_tip), Some(BlockStatus::Connected));
    assert_eq!(status_of(&bc, &e), Some(BlockStatus::Active));
    assert_eq!(votes_of(&bc), votes_of(&on_e), "the penalty once");
    assert_eq!(bc.active_branch_value, on_e.active_branch_value);
}

/// Record 25 (FR64): a switch that is refused in its replay leaves the fact
/// block of the old branch active, so no credit drop is told to end.
#[test]
fn an_abandoned_switch_ends_no_credit_drop() {
    // The blocks of `y6`'s branch up to the one that makes the node switch.
    let world = || {
        let (mut bc, a6, y6, _) = multi_member_world_on(2, false);
        let k7 = top_credits(&bc, &a6, &[1], 70);
        receive(&mut bc, &k7);
        let e = fact_on(&bc, &k7, &y6);
        receive(&mut bc, &e);
        assert_eq!(head_of(&bc), (8, e.view().hash()));
        receive(&mut bc, &y6);
        (bc, y6, e)
    };
    let (mut bc, y6, e) = world();
    let (mut on_y, ..) = multi_member_world_on(4, true);
    let mut branch = std::vec::Vec::new();
    while status_of(&bc, &e) == Some(BlockStatus::Active) {
        assert!(branch.len() < 8, "FR21 never moved the node");
        let prev = branch.last().unwrap_or(&y6);
        let top = on_y.vote_engine.top_creator().expect("a top");
        let targets: std::vec::Vec<u32> = (0..6).filter(|&n| n != top).collect();
        let next = top_credits(&on_y, prev, &targets, 400 + 100 * branch.len() as u64);
        for node in [&mut on_y, &mut bc] {
            assert_eq!(receive(node, &next), ReceiveBlockOutcome::AcceptedSilently);
        }
        branch.push(next);
    }

    // The same with a last block whose consumed votes are not its creator's.
    let (mut bc, ..) = world();
    let last = branch.pop().expect("a switching block");
    for block in &branch {
        receive(&mut bc, block);
    }
    let view = last.view();
    let (creator, votes) = (view.creator(), view.consumed_votes());
    let bad = reheader(&last, creator, votes + 1, creator, 0, key_of(creator));
    super::logging::listen();
    receive(&mut bc, &bad);
    let lines = super::logging::heard();
    let ended = lines.iter().any(|line| line.contains(" switch-end "));
    assert_eq!(ended, crate::logging::ON, "a switch began: {lines:?}");
    assert!(!lines.iter().any(|line| line.contains(" credit-drop ")));
    assert_eq!(head_of(&bc), (8, e.view().hash()), "back on the fact block");
}
