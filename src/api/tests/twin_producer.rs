//! Story 8.6 — the producer side of twin resolution (FR70, FR71; DEC-276,
//! DEC-277, DEC-445, DEC-474, DEC-477..484): the open-run creation gate, the
//! build-time detection and its creation term, the fact block in both forms,
//! the own round's accumulator and self-support, the twin run and the
//! round-0 evidence.
//!
//! The world is 6.13's [`twin_chain`]: node #1's `a3` on node #0's `a2` is
//! active, node #1's sibling `y` of `a3` is held as its twin, and the local
//! node #0 is the top at `a3`; the round's subgroup at `P = a2` without
//! `c = 1` is `[0]`.

use super::fact::*;
use super::fixtures::*;
use super::*;
use crate::approval::{node_value, twin_seed};
use moonblokz_chain_types::calculate_hash;

// --- AC2: no creation inside an open run ------------------------------------------------

/// AC2 (F6) — the local node's own round-0 fact block opens a run and resets
/// both votes, so the local node is the top again by the zero-vote tie: no
/// creation inside the run (the gate reopening after the evidence is the
/// end-to-end test's, AC8).
#[test]
fn no_creation_inside_the_nodes_own_run() {
    let (mut bc, _, a3, y) = twin_chain();
    assert!(
        matches!(bc.creation_gate(0), Some((_, _, 0))),
        "the top at a3 may create"
    );
    let e = fact_on(&bc, &a3, &y, &[0]);
    assert!(matches!(
        receive(&mut bc, &e),
        ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert_eq!(
        bc.vote_engine.top_creator(),
        Some(0),
        "top by the zero-vote tie"
    );
    assert_ne!(bc.active_open_run, NO_OPEN_RUN);
    assert_eq!(bc.creation_gate(0), None);
    assert_eq!(bc.creation_instant(0, Creation::Open), None);
}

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

// --- AC1: the build-time detection and its creation term --------------------------------

/// AC1 (DEC-478) — with `y` held as `a3`'s twin and the local node the top
/// at `a3`, the next block records `(1, 3, a2)`: the scan names `y` and
/// `a3`, and the creation term is due at once, though no transaction is
/// held.
#[test]
fn a_held_twin_makes_the_fact_block_due_at_once() {
    let (bc, _, a3, y) = twin_chain();
    let (head, f, rank) = bc.creation_gate(0).expect("the top at a3");
    assert_eq!(rank, 0, "the top");
    assert_eq!((head, f), (slot(&bc, &a3), 4));
    let due = bc.due_twin_fact(head, f).expect("a conflict to record");
    assert_eq!(
        (due.y, due.x, due.c, due.s),
        (slot(&bc, &y), slot(&bc, &a3), 1, 3)
    );
    assert_eq!(bc.creation_instant(77, Creation::Open), Some(77));
}

/// AC1 — without a twin nothing is due: the creation term waits for content.
#[test]
fn no_twin_no_fact_term() {
    let (bc, _, _, _) = two_creator_chain();
    let (head, f, rank) = bc.creation_gate(0).expect("the top at a3");
    assert_eq!(rank, 0, "the top");
    assert!(bc.due_twin_fact(head, f).is_none());
    assert_eq!(bc.creation_instant(77, Creation::Open), None);
}

/// AC1 (I-43 rule 4b) — a conflict whose fact block is already in the
/// window is not recorded again: after a peer's fact block for `(1, 3)` the
/// scan finds nothing.
#[test]
fn a_recorded_conflict_is_not_due_again() {
    let (mut bc, _, a3, y) = twin_chain();
    let e = fact_on(&bc, &a3, &y, &[0]);
    assert!(matches!(
        receive(&mut bc, &e),
        ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    let head = slot(&bc, &e);
    assert!(bc.due_twin_fact(head, 5).is_none());
}

/// AC1 (DEC-481) — the round boundary: on a chain whose head is 9, `y` at
/// `s = 3` is due at `f = 10 = s + H − 1` as a round; at head 10 it is due at
/// `f = 11 = s + H` penalty-only; past `s + H` the scan reaches below `f − H`
/// and finds nothing.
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

// --- AC3, AC5, AC7, AC8: the fact block, the own round, the evidence ----------------------

/// AC3 / AC5 / AC7 (DEC-477, DEC-479, DEC-284) — the tick builds the fact
/// block byte for byte as the consumer-side fixture does; it becomes the
/// head and opens the own round with members `[0]`; the opener supports its
/// own round on the next call (after the send) and, the package complete,
/// the following call builds the round-0 evidence. A peer that saw `y`
/// admits both; the evidence closes the run.
#[test]
fn the_tick_builds_the_fact_block_then_self_supports_then_closes_the_run() {
    let (mut bc, _, a3, y) = twin_chain();
    let expected = fact_on(&bc, &a3, &y, &[0]);
    let (fact, next) = super::creation::tick(&mut bc, 1_000);
    let fact = fact.expect("the fact block");
    assert_eq!(
        fact.view().serialized_bytes(),
        expected.view().serialized_bytes(),
        "byte for byte"
    );
    assert_eq!(head_of(&bc), (4, fact.view().hash()));
    assert_eq!(bc.active_open_run, 4, "the run opens at f");
    assert_eq!(bc.own_twin_round(), Some(slot(&bc, &fact)));
    assert_eq!(bc.approval.rank_of(0), Some(0));
    assert!(!bc.approval.holds_rank(0), "no support before the send");
    assert!(bc.self_support_due());
    assert_eq!(super::creation::at(next), Some(1_000), "self-support due");

    let (none, next) = super::creation::tick(&mut bc, 1_001);
    assert!(none.is_none(), "the self-support emits nothing");
    assert!(bc.approval.holds_rank(0) && bc.approval.is_complete());
    assert!(!bc.self_support_due());
    assert_eq!(
        super::creation::at(next),
        Some(1_001),
        "the evidence is due"
    );

    let (evidence, _) = super::creation::tick(&mut bc, 1_002);
    let evidence = evidence.expect("the round-0 evidence");
    assert_eq!(evidence.view().payload_type(), PAYLOAD_TYPE_APPROVAL);
    assert_eq!(head_of(&bc), (5, evidence.view().hash()));
    assert_eq!(bc.active_open_run, NO_OPEN_RUN, "the run is closed");

    let (mut peer, _, _, _) = twin_chain();
    assert!(matches!(
        receive(&mut peer, &fact),
        ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert_eq!(
        receive(&mut peer, &evidence),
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

/// [`twin_chain`] over [`LongStorage`] (room for the blocks above `a3`).
fn twin_chain_long() -> Chain16<LongStorage> {
    twin_chain_long_as(0)
}

/// [`twin_chain_long`] with the local node `local`; a node other than #0
/// receives node #0's genesis blocks.
fn twin_chain_long_as(local: u32) -> Chain16<LongStorage> {
    let storage = |key: u8| {
        let mut storage = LongStorage::new();
        storage
            .init([key; PRIVATE_KEY_SIZE], 0, [0u8; INIT_PARAMS_SIZE])
            .ok()
            .expect("the test backend initializes");
        storage
    };
    let mut g = local_node(0, storage(key_of(0)));
    let genesis = g
        .process_genesis(CURRENCY, window_config_builder(16).content())
        .ok()
        .expect("genesis succeeds");
    let mut bc = if local == 0 {
        g
    } else {
        let mut bc = local_node(local, storage(key_of(local)));
        for block in [&genesis.block_one, &genesis.block_zero] {
            assert_eq!(
                receive(&mut bc, block),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        bc
    };
    let a2 = alt(2, genesis.block_one.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 0, 8, false);
    for block in [&a2, &a3, &twin_y(&a2)] {
        assert_eq!(
            receive(&mut bc, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(head_of(&bc), (3, a3.view().hash()), "y is held");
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

/// AC1, DEC-500/501 — a node that is not the top makes no fact block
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
    assert_eq!(bc.creation_instant(now, Creation::Open), Some(expiry));
}

/// AC1 — the intake that stores `y` at the entitled node returns
/// `At(now)` with an empty mempool (the creation term, DEC-454).
#[test]
fn the_intake_storing_the_twin_returns_at_now() {
    let (mut bc, _, a2, _) = two_creator_chain();
    let y = twin_y(&a2);
    let (outcome, now, next) = receive_now(&mut bc, &y);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(bc.creation_instant(now, Creation::Open), Some(now));
    assert!(
        super::creation::at(next).is_some_and(|at| at <= now),
        "the intake's NextCall is due"
    );
}

/// AC1 (D5, DEC-481) — two round-capable conflicts: the lower `s` first.
/// On [`long_chain`]`(7)` node #1's blocks 3 and 5 each have a held twin;
/// the next block (8, node #0's) records `s = 3`.
#[test]
fn of_two_rounds_the_lower_sequence_is_recorded_first() {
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

/// AC1 (D5, DEC-481) — a penalty-only conflict at `s = f − H` beside a
/// round-capable one: the round is recorded; the penalty-only twin is
/// reclaimed unbuilt at the next head extension (DEC-481's residual). On
/// [`long_chain`]`(11)` node #0's block 4 and node #1's block 5 each have a
/// held twin; the next block is 12 = 4 + H.
#[test]
fn a_round_is_recorded_before_a_penalty_only_conflict() {
    let (mut bc, _, _) = long_chain(11);
    let y4 = alt(4, active_hash(&bc, 3), 0, 0, 1, 904, false);
    let y4 = real_on(&bc, &y4, 0, 1);
    let y5 = alt(5, active_hash(&bc, 4), 1, 1, 1, 905, false);
    for y in [&y4, &y5] {
        assert_eq!(receive(&mut bc, y), ReceiveBlockOutcome::AcceptedSilently);
    }
    let (head, f, _) = bc.creation_gate(0).expect("node #0 makes 12");
    assert_eq!(f, 12);
    let due = bc.due_twin_fact(head, f).expect("due");
    assert_eq!((due.c, due.s), (1, 5), "the round, not the penalty");
}

/// AC1 (M11) — a forged sibling stored unverified (as while collecting):
/// the tick's twin check deletes it, builds nothing, and the next root arms
/// no fact term (no loop).
#[test]
fn a_forged_twin_is_deleted_by_the_tick_and_arms_nothing_again() {
    let (mut bc, _, a2, _) = two_creator_chain();
    let forged = resign(&twin_y(&a2), 1, twin_y(&a2).view().consumed_votes(), 0x55);
    let a2i = slot(&bc, &a2);
    plant_child(&mut bc, &forged, a2i, false, true);
    let (head, f, _) = bc.creation_gate(0).expect("the top");
    assert!(
        bc.due_twin_fact(head, f).is_some(),
        "the scan verifies nothing"
    );
    let (block, _) = super::creation::tick(&mut bc, 100);
    assert!(block.is_none(), "nothing built");
    assert_eq!(status_of(&bc, &forged), None, "deleted");
    assert!(bc.due_twin_fact(head, f).is_none());
    assert_eq!(bc.creation_instant(100, Creation::Open), None, "no loop");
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
    let (block, _) = super::creation::tick(&mut bc, 100);
    let block = block.expect("the fact block");
    assert_eq!(verified(&bc, &y), Some(true), "bit 5 set by the tick");
    assert_eq!(
        block.view().serialized_bytes(),
        fact_on(&two_creator_chain().0, &a3, &y, &[0])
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

// --- AC3: the penalty-only form ---------------------------------------------------------

/// AC3 (DEC-475's late side) — a conflict alone at `f = s + H` is built
/// penalty-only (`m = 0`): node #0's own block 4 twinned, the next block 12
/// (node #0's). It opens no round and no run, and a FR72 filter names `c`.
#[test]
fn a_late_conflict_is_built_penalty_only_at_s_plus_h() {
    let (mut bc, _, head_hash) = long_chain(11);
    let y4 = real_on(&bc, &alt(4, active_hash(&bc, 3), 0, 0, 1, 904, false), 0, 1);
    assert_eq!(receive(&mut bc, &y4), ReceiveBlockOutcome::AcceptedSilently);
    let expected = fact_at(&bc, 11, head_hash, &y4, &[]);
    let (block, _) = super::creation::tick(&mut bc, 100);
    let block = block.expect("the penalty-only fact block");
    assert_eq!(
        block.view().serialized_bytes(),
        expected.view().serialized_bytes()
    );
    assert_eq!(head_of(&bc), (12, block.view().hash()));
    assert_eq!(bc.active_open_run, NO_OPEN_RUN, "no run");
    assert_eq!(bc.own_twin_round(), None, "no round");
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

/// AC4 — the own admission and a peer holding `y` with bit 5 verify no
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

/// AC4 (M8) — a peer holding `y` verified refuses a proof that differs from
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
    let oracle = fact_on(&bc, &a3, &y, &[0]);
    let view = oracle.view();
    for proof in [(&bad_signature, &payload_hash), (&header, &other_hash)] {
        let block = fact_form_raw(
            4,
            a3.view().hash(),
            (0, key_of(0), view.consumed_votes()),
            (0, 0),
            proof,
            vote_snapshot(bc.vote_engine.accumulated_vote_of(1)),
            0,
            &[0],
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

// --- AC6: the twin run holds its replays until complete ---------------------------------

/// AC6 (DEC-277 (a), M7) — with an obligation due, the own twin run holds
/// at every `now` while its package is incomplete; complete, it paces as a
/// deviation run; with no obligation, `Evidence` once complete.
#[test]
fn a_twin_run_holds_its_replays_until_the_package_is_complete() {
    let (mut bc, _, _, _) = twin_chain();
    let _ = super::creation::tick(&mut bc, 100)
        .0
        .expect("the fact block");
    for now in [0, 1_000, u64::MAX] {
        assert_eq!(
            bc.approval_step(4, Ok(TailObligation::SeedSource), 0, now),
            ApprovalStep::Hold
        );
    }
    assert_eq!(
        bc.approval_step(4, Ok(TailObligation::None), 0, 0),
        ApprovalStep::Hold
    );
    let _ = super::creation::tick(&mut bc, 101);
    assert!(bc.approval.is_complete());
    assert_eq!(
        bc.approval_step(4, Ok(TailObligation::SeedSource), 0, u64::MAX),
        ApprovalStep::Replay
    );
    assert_eq!(
        bc.approval_step(4, Ok(TailObligation::None), 0, 0),
        ApprovalStep::Evidence
    );
}

// --- AC17: a run takes only due replays and its evidence (DEC-484) ----------------------

/// AC17 (M15, M16) — inside the own twin run an ordinary block by the
/// proposer (normal form, zero vote) at a non-obligated position is refused
/// `RunContent`; the same block at an obligated position passes the rule
/// (the obligation declared through the seam: no obligated run position is
/// reachable before Epic 9, deferred to Story 9.2).
#[test]
fn a_twin_run_refuses_padding_at_a_non_obligated_position() {
    let world = || {
        let (mut bc, _, _, _) = twin_chain();
        let fact = super::creation::tick(&mut bc, 100)
            .0
            .expect("the fact block");
        let padding = real_on(
            &bc,
            &tx_block(5, fact.view().hash(), 0, votes_for(5, 1, 1, 555)),
            0,
            1,
        );
        (bc, padding)
    };
    let (mut bc, padding) = world();
    assert_eq!(
        receive(&mut bc, &padding),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(status_of(&bc, &padding), None, "not stored");
    let (mut bc, padding) = world();
    crate::approval::test_seams::set_run_positions_obligated();
    assert_eq!(
        receive(&mut bc, &padding),
        ReceiveBlockOutcome::AcceptedSilently,
        "an obligated position"
    );
}

/// AC17 (M15) — a deviation run refuses its proposer's padding at a
/// non-obligated position the same way (6.6's `proposer_chain`: `d`'s run
/// at 6, the proposer's normal-form block at 7).
#[test]
fn a_deviation_run_refuses_padding_at_a_non_obligated_position() {
    let (mut g, _, _, d, _) = proposer_chain(4);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(g.active_open_run, 6);
    let padding = normal_after(&g, &d, 4, 2);
    assert_eq!(
        receive(&mut g, &padding),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    crate::approval::test_seams::set_run_positions_obligated();
    assert_eq!(
        receive(&mut g, &padding),
        ReceiveBlockOutcome::AcceptedSilently,
        "an obligated position: the replay"
    );
}

// --- AC8: AR16 --------------------------------------------------------------------------

/// The tick sequence of the producer test: each tick's block bytes and
/// `NextCall` instant.
#[allow(clippy::type_complexity)]
fn producer_run() -> std::vec::Vec<(Option<std::vec::Vec<u8>>, Option<u64>)> {
    let (mut bc, _, _, _) = twin_chain();
    (0..4u64)
        .map(|i| {
            let (block, next) = super::creation::tick(&mut bc, 1_000 + i);
            (
                block.map(|b| b.view().serialized_bytes().to_vec()),
                super::creation::at(next),
            )
        })
        .collect()
}

/// AC8 (AR16) — the same events from identical construction inputs give
/// identical blocks and `NextCall` values; after the evidence the gate
/// opens again (AC2).
#[test]
fn the_producer_is_deterministic_and_the_gate_reopens() {
    let run = producer_run();
    assert_eq!(run, producer_run());
    assert!(run[0].0.is_some() && run[1].0.is_none() && run[2].0.is_some());
    let (mut bc, _, _, _) = twin_chain();
    for i in 0..3 {
        let _ = super::creation::tick(&mut bc, 1_000 + i);
    }
    assert_eq!(bc.active_open_run, NO_OPEN_RUN);
    assert!(bc.creation_gate(0).is_some(), "the gate is open again");
}

// --- AC10: the builder's members are the checker's ----------------------------------------

/// AC10 — on the Story 6.4 chain with `a6` (node #1's) and its twin `y6`,
/// `A` at `a5` without `c = 1` is `{0, 3, 4}`: the top's tick builds the
/// fact block byte for byte as the oracle `the_round_excludes_the_
/// equivocator_from_a` orders it (the seed sort, independent of the code).
#[test]
fn the_builder_carries_the_checkers_members() {
    let top = {
        let (_, mut l, [_, _, _, _, _, a5]) = support_chain(0);
        let a6 = real_on(
            &l,
            &tx_block(6, a5.view().hash(), 0, votes_for(6, 2, 1, 6_100)),
            1,
            key_of(1),
        );
        receive(&mut l, &a6);
        l.vote_engine.top_creator().expect("a top")
    };
    let (_, mut l, [_, _, _, _, _, a5]) = support_chain(top);
    let a6 = real_on(
        &l,
        &tx_block(6, a5.view().hash(), 0, votes_for(6, 2, 1, 6_100)),
        1,
        key_of(1),
    );
    assert_eq!(receive(&mut l, &a6), ReceiveBlockOutcome::AcceptedSilently);
    let y6 = resign(
        &tx_block(6, a5.view().hash(), 0, votes_for(6, 4, 1, 6_200)),
        1,
        a6.view().consumed_votes(),
        key_of(1),
    );
    assert_eq!(receive(&mut l, &y6), ReceiveBlockOutcome::AcceptedSilently);
    let seed = twin_seed(6, currency_after(&l, 5, &a5.view().hash()), 1, 0);
    let mut members = [0u32, 3, 4];
    members.sort_by_key(|&n| node_value(&seed, n));
    let expected = fact_on(&l, &a6, &y6, &members);
    let (block, _) = super::creation::tick(&mut l, 100);
    let block = block.expect("the fact block");
    let view = block.view();
    let Some(proof) = moonblokz_chain_types::TwinFactView::from_payload(view.payload()) else {
        panic!("a fact block");
    };
    assert_eq!(proof.m(), 3);
    assert_eq!(
        view.serialized_bytes(),
        expected.view().serialized_bytes(),
        "byte for byte, the members in the seed's order"
    );
}

// --- AC11: the hold is lifted by conflict key (DEC-474) -----------------------------------

/// AC11 (M9) — three twins `a3` (active), `y`, `z` of `(1, 3, a2)`: a
/// candidate on `z`'s branch carrying an approved round whose proof is `y`
/// lifts the hold, and FR21 decides (the 6.13 two-twin tests stay green).
#[test]
fn an_approved_round_proving_a_third_twin_lifts_the_hold() {
    let (mut bc, a2, a3, y) = twin_chain();
    let z = alt(3, a2.view().hash(), 1, 1, 3, 41, false);
    assert_eq!(receive(&mut bc, &z), ReceiveBlockOutcome::AcceptedSilently);
    let e_z = fact_with(
        4,
        z.view().hash(),
        0,
        key_of(0),
        vote_snapshot(1000),
        &y,
        0,
        &[0],
    );
    receive(&mut bc, &e_z);
    let head = slot(&bc, &e_z);
    assert!(
        !bc.approved_against(head, 3, slot(&bc, &a3)),
        "no approval yet"
    );
    let approval = approval_on(5, e_z.view().hash(), 4, &e_z, 1000, false);
    assert_eq!(
        receive(&mut bc, &approval),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(
        head_of(&bc),
        (5, approval.view().hash()),
        "the approval of y's conflict lifted the hold on z's branch"
    );
    assert_eq!(status_of(&bc, &a3), Some(BlockStatus::Connected));
}

// --- AC16: a fact block may prove a fact block (DEC-483) ----------------------------------

/// AC16 (M14) — the model's F16: the opener equivocates its round-opening
/// fact block — `e1` proving `y` and `e2` proving the third twin `z`, both
/// on `a3`. The opener's node builds `e1`, self-supports and builds its
/// evidence; a peer receives `e1` (and supports it), then `e2` (held as
/// `e1`'s twin, unsupported: the ring holds `(1, 3, 0)`), then the evidence.
/// At the peer, the top after the evidence, the scan finds the type-5 twin
/// and the tick builds a round-opening fact block proving `e2` — `A` at `a3`
/// without `c = 0` is `{1}` — admitted by its own core with the full I-43
/// check (Tier 1 accepts the type-5 proof).
#[test]
fn the_producer_records_a_twin_fact_block() {
    let (mut opener, a2, a3, _) = twin_chain();
    let z = alt(3, a2.view().hash(), 1, 1, 3, 41, false);
    let e2 = fact_on(&opener, &a3, &z, &[0]);
    let e1 = super::creation::tick(&mut opener, 100).0.expect("e1");
    assert_ne!(e1.view().hash(), e2.view().hash());
    let _ = super::creation::tick(&mut opener, 101);
    let evidence = super::creation::tick(&mut opener, 102)
        .0
        .expect("the evidence");

    let mut peer = twin_chain_long();
    assert!(matches!(
        receive(&mut peer, &e1),
        ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert_eq!(
        receive(&mut peer, &e2),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&peer), (4, e1.view().hash()), "e2 is held");
    assert_eq!(
        receive(&mut peer, &evidence),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let (head, f, _) = peer.creation_gate(0).expect("the top at the evidence");
    assert_eq!((head, f), (slot(&peer, &evidence), 6));
    let due = peer.due_twin_fact(head, f).expect("the type-5 twin");
    assert_eq!((due.c, due.s, due.y), (0, 4, slot(&peer, &e2)));
    // The peer's clock: past the evidence's acceptance (FR9 pacing).
    let now = unpaced_now(&mut peer);
    let (fact, _) = super::creation::tick(&mut peer, now);
    let fact = fact.expect("a fact block proving a fact block");
    let view = fact.view();
    let Some(proof) = moonblokz_chain_types::TwinFactView::from_payload(view.payload()) else {
        panic!("a fact block");
    };
    assert_eq!(
        proof.proof_header(),
        &e2.view().serialized_bytes()[..HEADER_SIZE]
    );
    assert_eq!(proof.m(), 1);
    assert_eq!(head_of(&peer), (6, view.hash()));
}

/// AC1 (715 (1)) — a twin pair stored before its parent arms nothing;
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
        assert_eq!(bc.creation_instant(now, Creation::Open), None, "P unknown");
    }
    assert_eq!(receive(&mut bc, &a2), ReceiveBlockOutcome::AcceptedSilently);
    release_held(&mut bc);
    assert_eq!(head_of(&bc).0, 3);
    let (head, f, _) = bc.creation_gate(0).expect("the top at the connected head");
    assert_eq!(f, 4);
    let due = bc.due_twin_fact(head, f).expect("the connected pair");
    assert_eq!((due.c, due.s), (1, 3));
    let now = unpaced_now(&mut bc);
    assert_eq!(bc.creation_instant(now, Creation::Open), Some(now));
}

/// AC4 — a peer holding `y` verified whose read of `y` fails falls back to
/// the full verification (a failed read is no match).
#[test]
fn a_failed_match_read_verifies_the_proof_in_full() {
    let (mut bc, _, a2, a3) = failing_two_creator_chain();
    let y = twin_y(&a2);
    assert_eq!(receive(&mut bc, &y), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(verified(&bc, &y), Some(true));
    let fact = fact_on(&bc, &a3, &y, &[0]);
    bc.storage.failing_slot = slot(&bc, &y);
    bc.storage.reads_left.set(0);
    assert_eq!(
        counted_proofs(|| assert_eq!(fact_reason(&mut bc, &fact), None)),
        (1, 1),
        "one failed match read, then the full check"
    );
}

// --- RD1: a round with no member falls through (DEC-487) ----------------------------------

/// Code review RD1 (DEC-487) — node #0's twin `a2′` of its own `a2` makes the
/// conflict `(0, 2, b1)` due at the local top #1, but the window at
/// `P = b1` holds only node #0's blocks, so the round has no member (I-43
/// rule 5) and no fact block is valid at `f`. The tick creates the ordinary
/// block instead; a fill that stays short returns its interval instant, not
/// `At(now)` on the unchanged state.
#[test]
fn a_memberless_round_falls_through_to_the_ordinary_block() {
    use super::creation::{INTERVAL, at, creator_chain, pay, submit_at};
    let (_, mut l, [_, b1, a2, ..]) = creator_chain(1, 80);
    let template = tx_block(2, b1.view().hash(), 0, |b| {
        b.add_node_transfer(&transfer_tx(2, 1, NODE_ONE_FUNDS - 1))
            .ok()
            .expect("add funding");
    });
    let twin = resign(&template, 0, a2.view().consumed_votes(), key_of(0));
    assert_eq!(
        receive(&mut l, &twin),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let (head, f, _) = l.creation_gate(0).expect("the local node is the top");
    let due = l.due_twin_fact(head, f).expect("the conflict is due");
    assert_eq!((due.c, due.s, f), (0, 2, 6));
    let h = l.verification_horizon().expect("H");
    assert!(f < 2 + h, "round-capable: f = {f}, H = {h}");

    let (_, next) = submit_at(&mut l, pay(10, TEST_TRANSFER_FEE, 1).as_bytes(), 20);
    assert_eq!(at(next), Some(20), "the fact term: due at once");
    let (block, next) = super::creation::tick(&mut l, 20);
    assert!(block.is_none(), "the fill is short before the interval");
    assert_eq!(at(next), Some(INTERVAL), "the fact term is not re-armed");
    let (block, _) = super::creation::tick(&mut l, INTERVAL);
    let block = block.expect("the ordinary block instead of the fact block");
    assert_eq!(block.view().sequence(), 6);
    assert_eq!(block.view().payload_type(), PAYLOAD_TYPE_TRANSACTION);
    assert_eq!(head_of(&l).1, block.view().hash());
}

/// Code review P2 — the self-support term reads the accumulator's
/// liveness in full: once an active evidence names a round at the own fact
/// block's position (a sibling's round approved, the own block displaced),
/// the term no longer arms, so a self-support that would be refused cannot
/// keep pre-empting the tick's other arms.
#[test]
fn an_active_evidence_at_the_own_position_ends_the_self_support_term() {
    let (mut bc, ..) = twin_chain();
    let e1 = super::creation::tick(&mut bc, 100)
        .0
        .expect("the own fact block");
    assert!(
        bc.self_support_due(),
        "precondition: the self-support is due"
    );
    let evidence = approval_on(5, e1.view().hash(), 4, &e1, 1000, false);
    plant(&mut bc, &evidence, true, true);
    let idx = slot(&bc, &evidence);
    assert!(bc.blocks.set_on_active_chain(idx, true));
    assert!(bc.own_twin_round().is_some(), "the RAM half still holds");
    assert!(!bc.self_support_due(), "the read half ends the round");
}

// --- RD2 (a): the multi-member round end to end ------------------------------------------

/// The `support_chain` world of [`the_builder_carries_the_checkers_members`]
/// with the local node `local`: node #1's `a6` active, its twin `y6` held,
/// the conflict `(1, 6, a5)` whose round 0 at `P = a5` has the members
/// `{0, 3, 4}`. Returns the node, `a6`, `y6` and the top at `a6`.
fn multi_member_world(local: u32) -> (SupportChain, Block, Block, u32) {
    multi_member_world_on(local, false)
}

/// [`multi_member_world`]; with `y_first` the node receives `y6` instead of
/// `a6` (a node on `y6`'s side; `a6` is not admitted).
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

/// What a node following only its `NextCall` does from its instant: up to
/// `limit` ticks, each at the later of the instant and `clock` (a past
/// instant calls back at once); the blocks it sends, with their instants,
/// and the last `NextCall`'s instant.
fn follow<S: StorageTrait>(
    bc: &mut Chain16<S>,
    mut instant: Option<u64>,
    clock: u64,
    limit: usize,
) -> (std::vec::Vec<(u64, Block)>, Option<u64>) {
    let mut sent = std::vec::Vec::new();
    for _ in 0..limit {
        let Some(at) = instant else {
            break;
        };
        let now = at.max(clock);
        let (block, after) = super::creation::tick(bc, now);
        instant = super::creation::at(after);
        if let Some(block) = block {
            sent.push((now, block));
        }
    }
    (sent, instant)
}

/// One run of AC8's event sequence: the proposer (#5, the top at `a6`, not a
/// member) and the members #3 and #0, all on `a6` with `y6` arriving; the
/// proposer's every step follows its `NextCall`. Returns every outcome and
/// `NextCall` instant in order, for AR16, and the three nodes.
fn twin_round_end_to_end() -> (
    std::vec::Vec<std::string::String>,
    [SupportChain; 3],
    (Block, Block),
) {
    use std::format;
    let mut log = std::vec::Vec::new();
    let (mut p, _, y6, top) = multi_member_world(5);
    assert_eq!(top, 5, "the proposer is the top at a6");
    let (mut q3, ..) = multi_member_world(3);
    let (mut q0, ..) = multi_member_world(0);
    // A held transaction: the branch stays frozen during the run (AC2).
    let tx = super::creation::pay(10, TEST_TRANSFER_FEE, 1);
    let clock = unpaced_now(&mut p);
    let (o, next) = super::creation::submit_at(&mut p, tx.as_bytes(), clock);
    log.push(format!("tx {o:?} {:?}", super::creation::at(next)));
    let (o, next) = p.receive_block(y6.view(), clock);
    let next = super::creation::at(next);
    log.push(format!("y6 {o:?} {next:?}"));
    assert_eq!(next.map(|at| at <= clock), Some(true), "due at once");
    let (sent, idle) = follow(&mut p, next, clock, 4);
    log.push(format!(
        "p {:?} {idle:?}",
        sent.iter()
            .map(|(t, b)| (*t, b.view().hash()))
            .collect::<std::vec::Vec<_>>()
    ));
    assert_eq!(
        sent.len(),
        1,
        "the fact block only: no ordinary block in the run"
    );
    let fact = sent.into_iter().next().expect("sent").1;
    assert_eq!(fact.view().payload_type(), PAYLOAD_TYPE_TWIN_FACT);
    // AC3 (DEC-281): `f = 7` is a clean slot (`H = 8`); the fact block is
    // built there and its members admit it.
    assert!(crate::api::evidence::is_clean_slot(
        fact.view().sequence(),
        p.verification_horizon()
    ));
    assert_eq!(
        p.approval.counts(),
        (3, 2, 0),
        "the opener is no member: nothing self-signed"
    );
    let mut supports = std::vec::Vec::new();
    for q in [&mut q3, &mut q0] {
        assert_eq!(
            q.receive_block(y6.view(), clock).0,
            ReceiveBlockOutcome::AcceptedSilently
        );
        let now = unpaced_now(q);
        let (o, next) = q.receive_block(fact.view(), now);
        log.push(format!("peer {o:?} {:?}", super::creation::at(next)));
        let ReceiveBlockOutcome::AcceptedAndSendSupport(support) = o else {
            panic!("a member supports the round: {o:?}");
        };
        supports.push(support);
    }
    let mut evidence = None;
    for (i, support) in supports.iter().enumerate() {
        let body = body_of(support);
        let now = clock + 10 + i as u64;
        let (o, next) = p.receive_support(SupportView::from_bytes(&body).expect("one body"), now);
        let next = super::creation::at(next);
        log.push(format!("support {o:?} {next:?}"));
        let (sent, idle) = follow(&mut p, next, now, 4);
        log.push(format!(
            "p {:?} {idle:?}",
            sent.iter()
                .map(|(t, b)| (*t, b.view().hash()))
                .collect::<std::vec::Vec<_>>()
        ));
        if i == 0 {
            assert!(
                sent.is_empty(),
                "one support of two: nothing yet, the run frozen"
            );
        } else {
            assert_eq!(sent.len(), 1, "the package complete: the evidence");
            evidence = sent.into_iter().next().map(|(_, block)| block);
        }
    }
    let evidence = evidence.expect("the evidence");
    assert_eq!(evidence.view().payload_type(), PAYLOAD_TYPE_APPROVAL);
    for q in [&mut q3, &mut q0] {
        let now = unpaced_now(q);
        let (o, next) = q.receive_block(evidence.view(), now);
        log.push(format!(
            "peer evidence {o:?} {:?}",
            super::creation::at(next)
        ));
        assert_eq!(o, ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(head_of(q).1, evidence.view().hash());
    }
    (log, [p, q3, q0], (fact, evidence))
}

/// AC8 (epics AC4; FR63), AC5 — the multi-member round end to end on three
/// nodes, the proposer following only its `NextCall`: the twin arrives →
/// `At(now)` → the fact block (the opener is no member: nothing self-signed)
/// → each member admits it and returns `AcceptedAndSendSupport` → the
/// proposer's `receive_support` → the second completes the package →
/// `At(now)` → the evidence → the members admit it. A transaction held all
/// along makes no ordinary block inside the run; after the evidence the
/// gate reopens. AR16: the same sequence twice gives identical outcomes and
/// `NextCall` instants.
#[test]
fn the_round_runs_end_to_end_on_next_call() {
    let (log, [p, ..], (fact, evidence)) = twin_round_end_to_end();
    assert_eq!(head_of(&p).1, evidence.view().hash());
    assert_eq!(
        p.active_open_run, NO_OPEN_RUN,
        "the run closed: the gate reopens"
    );
    // A node on `y6`'s side: `a6` arrives held as `y6`'s twin, the fact
    // block and the evidence connect above it; the approved round against
    // the active twin lifts the hold (DEC-474) and FR21 moves the node.
    let (mut q4, a6, y6, _) = multi_member_world_on(4, true);
    assert_eq!(head_of(&q4).1, y6.view().hash());
    for block in [&a6, &fact, &evidence] {
        let now = unpaced_now(&mut q4);
        let (o, _) = q4.receive_block(block.view(), now);
        assert!(
            matches!(
                o,
                ReceiveBlockOutcome::AcceptedSilently
                    | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
            ),
            "{o:?}"
        );
    }
    release_held(&mut q4);
    assert_eq!(
        head_of(&q4),
        (8, evidence.view().hash()),
        "the hold lifted, FR21 moved it"
    );
    let (again, ..) = twin_round_end_to_end();
    assert_eq!(log, again, "AR16: identical outcomes and NextCall instants");
}

/// AC5 — a ring already holding the round's `(c, s, 0)` before the own fact
/// block (the node supported the other side's opener first): no
/// self-support, no term; the run waits for the members' supports.
#[test]
fn a_ring_already_holding_the_round_makes_no_self_support() {
    use crate::approval::RING_KIND_TWIN;
    let (mut bc, ..) = twin_chain();
    assert!(bc.non_conflict.insert(RING_KIND_TWIN, 1, 3, 0));
    let (fact, next) = super::creation::tick(&mut bc, 100);
    assert!(fact.is_some(), "the fact block is built");
    assert!(!bc.self_support_due());
    assert_ne!(super::creation::at(next), Some(100), "no self-support term");
    let (block, _) = super::creation::tick(&mut bc, 101);
    assert!(block.is_none());
    assert_eq!(bc.approval.counts().2, 0, "nothing self-signed");
}

/// AC5 — a read failure in the self-support evaluation (the fact block's
/// round key) arms nothing, so it cannot loop; the next state-changing call
/// after the fault re-arms it.
#[test]
fn a_failed_self_support_read_arms_nothing() {
    let (mut bc, _, a2, _) = failing_two_creator_chain();
    let y = twin_y(&a2);
    assert_eq!(receive(&mut bc, &y), ReceiveBlockOutcome::AcceptedSilently);
    let fact = super::creation::tick(&mut bc, 100)
        .0
        .expect("the fact block");
    assert!(bc.self_support_due(), "precondition");
    bc.storage.failing_slot = slot(&bc, &fact);
    bc.storage.reads_left.set(0);
    assert!(!bc.self_support_due(), "a failed read arms nothing");
    let (block, next) = super::creation::tick(&mut bc, 101);
    assert!(block.is_none());
    assert_ne!(super::creation::at(next), Some(101), "no loop");
    assert_eq!(bc.approval.counts().2, 0);
    bc.storage.failing_slot = NONE_REF;
    assert!(
        bc.self_support_due(),
        "the fault gone, the term is due again"
    );
}

/// AC3 (M4's boundary pair, both halves built) — on [`long_chain`]`(11)` node
/// #1's block 5 twinned: `f = 12 = s + H − 1`, the last round-opening
/// position, so the local top #0 builds a round-opening block (round 0,
/// members `[0]`), byte-identical to the hand-built one. A peer that does not
/// hold the twin admits it with the full I-43 check: rule 3 verifies the
/// proof once (no verified match to skip it).
#[test]
fn a_conflict_at_s_plus_h_minus_one_is_built_round_opening() {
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
    let expected = fact_at(&bc, 11, head_hash, &y5, &[0]);
    let (block, _) = super::creation::tick(&mut bc, 100);
    let block = block.expect("the round-opening fact block");
    assert_eq!(
        block.view().serialized_bytes(),
        expected.view().serialized_bytes()
    );
    let Some(proof) = moonblokz_chain_types::TwinFactView::from_payload(block.view().payload())
    else {
        panic!("a fact block");
    };
    assert_eq!((proof.m(), proof.round()), (1, Some(0)));
    assert_ne!(bc.active_open_run, NO_OPEN_RUN, "a run");

    let (mut peer, ..) = long_chain(11);
    let mut outcome = None;
    let counts = counted_proofs(|| outcome = Some(receive(&mut peer, &block)));
    let outcome = outcome.expect("received");
    assert!(
        matches!(outcome, ReceiveBlockOutcome::AcceptedAndSendSupport(_)),
        "{outcome:?}"
    );
    assert_eq!(counts, (1, 0), "rule 3 verified, no match read");
    assert_eq!(head_of(&peer), (12, block.view().hash()));
}

/// AC3 — a peer admits the penalty-only form with the full I-43 check and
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

/// AC16 (F16, D7; DEC-483, DEC-474) — the cross-side half of the model's
/// F16 (`blocktreeTwinsAsBuilt` `factTwinsTypedTest`): the opener #0's two
/// round-opening fact blocks `e1` (proving `y`) and `e2` (proving `z`) at 4;
/// `e1`'s round is approved by its evidence at 5, and on that side the top
/// builds `g` at 6, a round-opening fact block proving `e2` (members `[1]`).
/// Node #1 on the same side admits `g` with the full I-43 check and
/// supports it; the producer's evidence at 7 closes `g`'s round. A node on
/// the other side (`e2` active, `e1` held as its twin) receives the
/// heavier side: the approved round against `e2` lifts the FR70 hold by
/// conflict key, and FR21 moves the node — the two sides converge.
#[test]
fn the_other_side_converges_on_the_fact_proving_fact_round() {
    let (mut opener, a2, a3, _) = twin_chain();
    let z = alt(3, a2.view().hash(), 1, 1, 3, 41, false);
    let e2 = fact_on(&opener, &a3, &z, &[0]);
    let e1 = super::creation::tick(&mut opener, 100).0.expect("e1");
    let _ = super::creation::tick(&mut opener, 101);
    let evidence = super::creation::tick(&mut opener, 102)
        .0
        .expect("the evidence");

    // The producer on e1's side builds g proving e2.
    let mut producer = twin_chain_long();
    for block in [&e1, &e2, &evidence] {
        receive_now(&mut producer, block);
    }
    let now = unpaced_now(&mut producer);
    let g = super::creation::tick(&mut producer, now)
        .0
        .expect("g, a fact block proving e2");
    assert_eq!(head_of(&producer), (6, g.view().hash()));

    // Node #1, g's one member, admits it with the full check and supports it.
    let mut one = twin_chain_long_as(1);
    for block in [&e1, &e2, &evidence] {
        receive_now(&mut one, block);
    }
    assert_eq!(head_of(&one), (5, evidence.view().hash()));
    let mut outcome = None;
    let counts = counted_proofs(|| outcome = Some(receive_now(&mut one, &g).0));
    let Some(ReceiveBlockOutcome::AcceptedAndSendSupport(support)) = outcome else {
        panic!("node #1 supports g's round: {outcome:?}");
    };
    assert_eq!(
        counts.0, 0,
        "e2 held verified at node #1: rule 3 skipped by the match"
    );
    let body = body_of(&support);
    let now = unpaced_now(&mut producer);
    let (_, next) =
        producer.receive_support(SupportView::from_bytes(&body).expect("one body"), now);
    let (sent, _) = follow(&mut producer, super::creation::at(next), now, 4);
    let approval = sent.into_iter().next().expect("g's evidence").1;
    assert_eq!(approval.view().payload_type(), PAYLOAD_TYPE_APPROVAL);
    assert_eq!(head_of(&producer), (7, approval.view().hash()));

    // The other side: e2 active, e1 its held twin.
    let mut other = twin_chain_long();
    receive_now(&mut other, &e2);
    assert_eq!(head_of(&other), (4, e2.view().hash()));
    for block in [&e1, &evidence, &g] {
        receive_now(&mut other, block);
        assert_eq!(
            head_of(&other).1,
            e2.view().hash(),
            "held: no approval against e2 yet"
        );
    }
    receive_now(&mut other, &approval);
    release_held(&mut other);
    assert_eq!(
        head_of(&other),
        (7, approval.view().hash()),
        "the hold lifted by conflict key, FR21 moved the node"
    );
}
