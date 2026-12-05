//! Story 6.12 — FR70 twin blocks: the twin check and the FR22 hold
//! (DEC-273). A twin is a sibling with the same creator; the hold keeps the
//! node on the twin it adopted first and lets an honest fork through.

use super::fixtures::*;
use super::*;
use crate::api::switch::Twin;

/// The switch toward `block` ran and its replay refused it: a forged-value
/// winner (a free header) is deleted with its descendants by the I-09 check,
/// so it is gone while the active head stayed. A held candidate is never
/// attempted and stays.
fn attempted<S: StorageTrait>(bc: &Chain16<S>, block: &Block) -> bool {
    status_of(bc, block).is_none()
}

/// On [`two_creator_chain`]: node #1's sibling of `a3` (node #1's), worth
/// the same 1100 but larger (three votes for node #0, one credit under
/// DEC-176) — FR21 ranks it
/// above `a3`, so only the hold keeps `a3`.
fn twin_of_a3(a2: &Block, salt: u64) -> Block {
    alt(3, a2.view().hash(), 1, 1, 3, salt, false)
}

/// Node #0's block on `a2` worth 0 (node #0 created `a2` and holds no
/// vote): the lower-valued block of an honest fork against `a3`. Node #1
/// tops the order at `a2`, so node #0's block there is its deviation
/// (I-10, Story 8.2).
fn node_zero_on_a2(a2: &Block, salt: u64) -> Block {
    zero_deviation(&alt(3, a2.view().hash(), 0, 0, 1, salt, false))
}

/// AC3 — a twin of the active block that outranks it is held: no switch,
/// the twin branch stays stored and valued, and extending it changes
/// nothing; the active chain keeps extending.
#[test]
fn a_twin_of_the_active_block_is_held() {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let x = twin_of_a3(&a2, 40);
    assert_eq!(receive(&mut bc, &x), ReceiveBlockOutcome::AcceptedSilently);
    let xi = slot(&bc, &x);
    assert_eq!(
        bc.switch_target([Some(xi), None]),
        Some(xi),
        "FR21 ranks the twin above the active branch"
    );
    assert_eq!(head_of(&bc), (3, a3.view().hash()), "held");
    assert_eq!(status_of(&bc, &x), Some(BlockStatus::Connected));
    assert_eq!(bc.chain_heads.branch_value_of(xi), Some(1100));

    // Extending the twin branch changes nothing: its first divergent block
    // is still the twin.
    let x4 = alt(4, x.view().hash(), 0, 3, 0, 21, false);
    assert_eq!(receive(&mut bc, &x4), ReceiveBlockOutcome::AcceptedSilently);
    let x4i = slot(&bc, &x4);
    assert_eq!(
        bc.switch_target([Some(x4i), None]),
        Some(x4i),
        "it outranks"
    );
    assert_eq!(head_of(&bc), (3, a3.view().hash()), "still held");
    assert_eq!(status_of(&bc, &x4), Some(BlockStatus::Connected));

    // The chain keeps extending (DEC-163: nothing is frozen).
    let a4 = alt(4, a3.view().hash(), 0, 0, 1, 9, false);
    assert_eq!(receive(&mut bc, &a4), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (4, a4.view().hash()));

    // Beside a deeper active block: with the head at #4, the twin `a3` lies
    // below it; the twin branch extended again outranks, and is held.
    let x5 = alt(5, x4.view().hash(), 1, 1, 0, 22, false);
    assert_eq!(receive(&mut bc, &x5), ReceiveBlockOutcome::AcceptedSilently);
    let x5i = slot(&bc, &x5);
    assert_eq!(
        bc.switch_target([Some(x5i), None]),
        Some(x5i),
        "it outranks"
    );
    assert_eq!(head_of(&bc), (4, a4.view().hash()), "held at depth");
}

/// AC3 positive control — an honest fork, a different creator at the
/// divergence point: the expected creator's late `a3` (node #1, 1100)
/// beats node #0's `d3` (worth 0), and the node switches.
#[test]
fn an_honest_fork_switches() {
    let (mut bc, _, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let d3 = node_zero_on_a2(&a2, 50);
    let a3 = alt(3, a2.view().hash(), 1, 1, 0, 8, false);
    for blk in [&a2, &d3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (3, d3.view().hash()));
    assert_eq!(receive(&mut bc, &a3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, a3.view().hash()), "switched");
    assert_eq!(status_of(&bc, &d3), Some(BlockStatus::Connected));
}

/// AC3 / D3 — a held candidate drops out and the next-ranked one is
/// compared. Built in collecting so neither side head is switched to on
/// arrival: at the Ready entry FR2 picks `d3` (the lowest tip hash), the
/// driver's best is node #0's forged twin `x` (5000), which the hold keeps,
/// and `a3` (node #1, 1100) is no candidate of that comparison. One
/// comparison of both then skips `x` and switches to `a3`.
#[test]
fn a_held_twin_yields_to_the_next_ranked_candidate() {
    let (_, b0, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 0, 8, false);
    let (d3, x) = (100..2000)
        .find_map(|salt| {
            let d3 = node_zero_on_a2(&a2, salt);
            let x = revalue(&node_zero_on_a2(&a2, salt + 5000), 5000);
            let lowest = d3.view().hash() < a3.view().hash() && d3.view().hash() < x.view().hash();
            lowest.then_some((d3, x))
        })
        .expect("a d3 with the lowest tip hash");
    let mut bc = new_unconfigured_test_chain();
    for blk in [&x, &a3, &d3, &a2, &b1, &b0] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert!(bc.is_ready());
    assert_eq!(
        head_of(&bc),
        (3, d3.view().hash()),
        "x held at the Ready entry"
    );
    assert_eq!(status_of(&bc, &x), Some(BlockStatus::Connected));
    assert_eq!(
        verified(&bc, &x),
        Some(true),
        "stored unverified while collecting, verified and marked by the hold's check"
    );
    let (xi, a3i) = (slot(&bc, &x), slot(&bc, &a3));
    assert_eq!(
        bc.switch_target([Some(xi), Some(a3i)]),
        Some(xi),
        "FR21 ranks the twin first"
    );
    bc.compare_and_switch([Some(xi), Some(a3i)], 0);
    assert_eq!(head_of(&bc), (3, a3.view().hash()), "the next-ranked won");
    assert!(!attempted(&bc, &x), "the held twin was never attempted");
}

/// FR70: blocks of one creator at one sequence on different parents are no
/// twins. Node #0's `h4` sits on node #0's `h3`, an honest fork of `a3`, and
/// shares creator and sequence with the active `a4`. Converted by Story 8.2
/// (AC7): node #1 tops the order at `a2`, so `h3` is node #0's deviation
/// (I-10) and `h4` a replay of its run, where a forged value is refused at
/// admission (Story 6.7 rule 1, `RunHeader`) — before any FR22 comparison.
/// The comparison this guarded (a forged same-creator winner past the first
/// divergent pair) needs a block past the run's bound `p + H` (#11), beyond
/// this harness's storage; the run's valid replay at the same place is
/// admitted beside `a4` and not held.
#[test]
fn same_creator_blocks_on_different_parents_are_not_held() {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let a4 = alt(4, a3.view().hash(), 0, 0, 1, 9, false);
    assert_eq!(receive(&mut bc, &a4), ReceiveBlockOutcome::AcceptedSilently);
    let h3 = node_zero_on_a2(&a2, 60);
    assert_eq!(receive(&mut bc, &h3), ReceiveBlockOutcome::AcceptedSilently);
    let template = tx_block(4, h3.view().hash(), 0, votes_for(4, 1, 1, 61));
    let forged = revalue(&template, 5000);
    assert_eq!(forged.view().creator(), a4.view().creator(), "precondition");
    // The reason the doc names: Tier 2's run header rule (review P5).
    let free = bc.blocks.next_free_index().expect("a free slot");
    assert!(matches!(
        bc.tier2_check(&forged.view(), free, slot(&bc, &h3)),
        Err(ProcessingError::Invalid {
            reason: ValidationReason::RunHeader,
            ..
        })
    ));
    assert_eq!(
        receive(&mut bc, &forged),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
        "a forged value inside the run"
    );
    assert_eq!(status_of(&bc, &forged), None);
    let h4 = revalue(&template, 0);
    assert_eq!(receive(&mut bc, &h4), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(status_of(&bc, &h4), Some(BlockStatus::Connected));
    assert_eq!(head_of(&bc), (4, a4.view().hash()));
}

/// AC2 — the check itself. An honest pair costs no verification (the
/// creators differ); an unverified twin is verified once, and the caller's
/// mark spares the next check; a forged sibling of the same claimed creator
/// is no twin but evidence (`Forged`). Exact counter deltas.
#[test]
fn the_twin_check_verifies_once_and_only_a_same_creator_sibling() {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let a3i = slot(&bc, &a3);
    let count = || BLOCK_SIGNATURE_VERIFICATIONS.with(|c| c.get());
    let a2i = slot(&bc, &a2);

    let honest = node_zero_on_a2(&a2, 70);
    plant_child(&mut bc, &honest, a2i, false, true);
    let before = count();
    assert_eq!(bc.twin_of(slot(&bc, &honest), a3i), Twin::No);
    assert_eq!(count() - before, 0, "the creators differ: nothing verified");

    let x = twin_of_a3(&a2, 71);
    plant_child(&mut bc, &x, a2i, false, true);
    let xi = slot(&bc, &x);
    let before = count();
    assert_eq!(bc.twin_of(xi, a3i), Twin::Yes { verified_now: true });
    assert_eq!(count() - before, 1);
    bc.blocks.mark_signature_verified(xi);
    let before = count();
    assert_eq!(
        bc.twin_of(xi, a3i),
        Twin::Yes {
            verified_now: false
        }
    );
    assert_eq!(count() - before, 0, "the mark spares the second check");

    // Node #1's claimed header signed with another key.
    let forged = headed(3, a2.view().hash(), 1, 0x42, 1100, 1, 0, |b| {
        votes_for(3, 0, 2, 72)(b)
    });
    plant_child(&mut bc, &forged, a2i, false, true);
    let before = count();
    assert_eq!(bc.twin_of(slot(&bc, &forged), a3i), Twin::Forged);
    assert_eq!(count() - before, 1);
}

/// AC2 — a read that fails is no evidence: the twin is held and nothing is
/// deleted. `a3` is read once to value the fork, then the twin check's read
/// fails; the switch is never attempted: the admission reads 4 blocks in
/// all, where an attempted switch would add the pre-pass's read of `x`
/// before its undo fails on `a3`.
#[test]
fn a_failed_read_holds_and_deletes_nothing() {
    let (mut bc, _, a2, a3) = failing_two_creator_chain();
    bc.storage.failing_slot = slot(&bc, &a3);
    bc.storage.reads_left.set(1);
    bc.storage.attempts.set(0);
    let x = twin_of_a3(&a2, 40);
    let reads = bc.storage.reads.get();
    assert_eq!(receive(&mut bc, &x), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, a3.view().hash()));
    assert_eq!(status_of(&bc, &x), Some(BlockStatus::Connected));
    assert_eq!(status_of(&bc, &a3), Some(BlockStatus::Active));
    assert_eq!(
        bc.storage.attempts.get(),
        2,
        "valued, then the twin check failed"
    );
    assert_eq!(
        bc.storage.reads.get() - reads,
        4,
        "no pre-pass, no undo: the switch was never attempted"
    );
}

/// AC2 — either read failing makes the check `Unknown` (held by the caller).
#[test]
fn the_twin_check_is_unknown_when_a_read_fails() {
    let (mut bc, _, a2, a3) = failing_two_creator_chain();
    let x = twin_of_a3(&a2, 40);
    let a2i = slot(&bc, &a2);
    plant_child(&mut bc, &x, a2i, false, true);
    let (xi, a3i) = (slot(&bc, &x), slot(&bc, &a3));
    assert_eq!(bc.twin_of(xi, a3i), Twin::Yes { verified_now: true });
    for failing in [a3i, xi] {
        bc.storage.failing_slot = failing;
        bc.storage.reads_left.set(0);
        assert_eq!(bc.twin_of(xi, a3i), Twin::Unknown);
    }
}

/// AC3 / D3 — bound first: a candidate whose divergence lies outside the
/// FR58 switch bound is not checked, so it costs no read (`switch_toward`
/// refuses it). On `W = 6`, `H = 3` the head moves to #5 (the window full,
/// as in [`full_w6_genesis`]); `x`, node #0's block on #1 beside the active
/// #2, is planted afterwards (`#1 + H < 5`; intake would discard it,
/// reclamation would release it).
#[test]
fn a_candidate_outside_the_switch_bound_costs_no_read() {
    let (mut bc, b1) = failing_genesis(6);
    let mut prev = b1.view().hash();
    for seq in 2..=5 {
        let next = transfer(seq, prev, 0, 5 + u64::from(seq));
        assert_eq!(
            receive(&mut bc, &next),
            ReceiveBlockOutcome::AcceptedSilently
        );
        prev = next.view().hash();
    }
    assert_eq!(head_of(&bc).0, 5);
    let x = transfer(2, b1.view().hash(), 0, 99);
    let b1i = slot(&bc, &b1);
    plant_child(&mut bc, &x, b1i, false, true);
    let xi = slot(&bc, &x);
    let reads = bc.storage.reads.get();
    assert!(!bc.twin_held(xi));
    assert_eq!(bc.storage.reads.get() - reads, 0, "nothing read");
}

/// AC2 (code review P2) — a local index fault is no evidence: when the walk
/// to the active branch's first divergent block meets a missing entry (here
/// `a4`, between the head `a5` and `a3`, removed from the table), the
/// candidate is held, not passed on to the switch.
#[test]
fn an_index_fault_holds() {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let a4 = alt(4, a3.view().hash(), 0, 0, 1, 9, false);
    let a5 = alt(5, a4.view().hash(), 1, 1, 0, 10, false);
    for blk in [&a4, &a5] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (5, a5.view().hash()));
    let x = twin_of_a3(&a2, 40);
    let a2i = slot(&bc, &a2);
    plant_child(&mut bc, &x, a2i, false, true);
    let (xi, a4i) = (slot(&bc, &x), slot(&bc, &a4));
    bc.blocks.delete(a4i);
    assert!(bc.twin_held(xi));
}

/// AC2 / P1 (code review) — a forged sibling of the active block's creator
/// (node #0's header, another key) stored unverified while collecting: at
/// the Ready entry the driver's best is that forgery; the twin check
/// verifies it once, finds it invalid under the shared-prefix key, and
/// deletes it as exact evidence (FR16). No switch, no walk, no second
/// verification.
#[test]
fn a_forged_sibling_is_deleted_by_the_twin_check() {
    let (_, b0, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let (d3, forged) = (100..2000)
        .find_map(|salt| {
            let d3 = node_zero_on_a2(&a2, salt);
            let forged = headed(3, a2.view().hash(), 0, 0x42, 5000, 0, 0, |b| {
                votes_for(3, 1, 1, salt + 5000)(b)
            });
            (d3.view().hash() < forged.view().hash()).then_some((d3, forged))
        })
        .expect("a d3 with the lower tip hash");
    let count = || BLOCK_SIGNATURE_VERIFICATIONS.with(|c| c.get());
    // The Ready entry's verifications on the same chain without the forgery.
    let control = {
        let mut bc = new_unconfigured_test_chain();
        for blk in [&d3, &a2, &b1] {
            assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
        }
        let before = count();
        assert_eq!(receive(&mut bc, &b0), ReceiveBlockOutcome::AcceptedSilently);
        count() - before
    };
    let mut bc = new_unconfigured_test_chain();
    for blk in [&forged, &d3, &a2, &b1] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    let before = count();
    assert_eq!(receive(&mut bc, &b0), ReceiveBlockOutcome::AcceptedSilently);
    assert!(bc.is_ready());
    assert_eq!(head_of(&bc), (3, d3.view().hash()));
    assert!(attempted(&bc, &forged), "deleted");
    assert_eq!(count() - before, control + 1, "the forgery verified once");
}

/// AC3 — the restart comparison holds too: FR2 resumes on `a3` (the lower
/// tip hash) and the driver's best, the larger twin, is not switched to.
/// Which twin a restart resumes on is FR2's choice (the lowest tip hash at
/// the highest sequence), not the first-adopted one: the operating model's
/// "until a restart" (§7.9).
#[test]
fn the_restart_comparison_holds_a_twin() {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let x = (40..400)
        .map(|salt| twin_of_a3(&a2, salt))
        .find(|x| x.view().hash() > a3.view().hash())
        .expect("a twin with a higher hash");
    assert_eq!(receive(&mut bc, &x), ReceiveBlockOutcome::AcceptedSilently);
    let mut restarted = restart(bc);
    let (outcome, _) = restarted.initialize_from_storage(0);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert_eq!(head_of(&restarted), (3, a3.view().hash()));
    assert_eq!(status_of(&restarted, &x), Some(BlockStatus::Connected));
}

/// AR16 (FR63): one stream — a twin, an extension of the active head, and
/// an honest fork whose second block shares creator and sequence with the
/// active head on another parent — gives the same outcomes, head, value and
/// entries on two fresh modules.
#[test]
fn twin_handling_is_replay_deterministic() {
    let (_, _, a2, a3) = two_creator_chain();
    let x = twin_of_a3(&a2, 40);
    let a4 = alt(4, a3.view().hash(), 0, 0, 1, 9, false);
    let h3 = node_zero_on_a2(&a2, 60);
    let h4 = revalue(&alt(4, h3.view().hash(), 0, 0, 1, 61, false), 5000);
    let stream = [&x, &a4, &h3, &h4];
    let run = || {
        let (mut bc, _, _, _) = two_creator_chain();
        let outcomes: std::vec::Vec<ReceiveBlockOutcome> =
            stream.iter().map(|block| receive(&mut bc, block)).collect();
        (
            outcomes,
            head_of(&bc),
            bc.active_branch_value,
            stream.map(|block| status_of(&bc, block)),
        )
    };
    let first = run();
    assert_eq!(first.1, (4, a4.view().hash()));
    assert_eq!(
        first.3,
        [
            Some(BlockStatus::Connected),
            Some(BlockStatus::Active),
            Some(BlockStatus::Connected),
            None
        ],
        "the twin held, the fork's forged block deleted"
    );
    assert_eq!(first, run());
}
