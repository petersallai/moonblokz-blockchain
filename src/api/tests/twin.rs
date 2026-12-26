//! Stories 6.12, 8.7 — FR70 twin blocks: the twin check (DEC-273) and FR21
//! deciding between twins (DEC-503). A twin is a sibling with the same
//! creator; there is no hold: FR22 compares a twin like any candidate, and
//! the producer's fact block carries the FR72 penalty (Story 8.6, 8.7).

use super::fixtures::*;
use super::*;
use crate::api::switch::Twin;

/// The switch toward `block` ran and its replay refused it: a forged-value
/// winner (a free header) is deleted with its descendants by the I-09 check,
/// so it is gone while the active head stayed.
fn attempted<S: StorageTrait>(bc: &Chain16<S>, block: &Block) -> bool {
    status_of(bc, block).is_none()
}

/// On [`two_creator_chain`]: node #1's sibling of `a3` (node #1's), worth
/// the same 1100 but larger (three votes for node #0, one credit under
/// DEC-176) — FR21 ranks it above `a3`.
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

/// AC1 (DEC-503; M1) — a twin of the active block that outranks it is
/// switched to like any candidate: FR21 decides, `a3` stays a side branch,
/// and the twin branch keeps extending.
#[test]
fn fr21_switches_to_the_heavier_twin() {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let x = twin_of_a3(&a2, 40);
    assert!(tip_rank(&x).outranks(&tip_rank(&a3)), "precondition");
    assert_eq!(receive(&mut bc, &x), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, x.view().hash()), "switched");
    assert_eq!(status_of(&bc, &a3), Some(BlockStatus::Connected));

    let x4 = alt(4, x.view().hash(), 0, 3, 0, 21, false);
    assert_eq!(receive(&mut bc, &x4), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (4, x4.view().hash()));
}

/// AC1 (DEC-503) — a twin FR21 ranks below the active block stays a side
/// branch, stored and valued; the producer's fact block is due against it
/// (`twin_producer.rs`).
#[test]
fn a_lighter_twin_stays_a_side_branch() {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let y = super::fact::twin_y(&a2);
    assert!(!tip_rank(&y).outranks(&tip_rank(&a3)), "precondition");
    assert_eq!(receive(&mut bc, &y), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, a3.view().hash()));
    assert_eq!(status_of(&bc, &y), Some(BlockStatus::Connected));
    assert_eq!(
        bc.chain_heads.branch_value_of(slot(&bc, &y)),
        Some(bc.active_branch_value)
    );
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

/// AC1 (DEC-503) — a forged-value twin is attempted and deleted on the
/// replay. The node is Ready on `d3` (node #0's deviation on `a2`, worth 0);
/// node #0's twin `x` claiming 5000 and node #1's `a3` (1100) are admitted
/// and connected without a comparison (`tier1_admit` judges and values a
/// side block but compares nothing). FR21 ranks `x` first, so the switch
/// toward it runs, and its replay's I-09 check refuses the forged value and
/// deletes it; the same call then switches to `a3` (DEC-574).
#[test]
fn a_forged_value_twin_is_attempted_and_deleted_on_the_replay() {
    let (_, b0, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 0, 8, false);
    let d3 = node_zero_on_a2(&a2, 100);
    let x = revalue(&node_zero_on_a2(&a2, 5100), 5000);
    let mut bc = new_unconfigured_test_chain();
    for blk in [&d3, &a2, &b1, &b0] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert!(bc.is_ready());
    assert_eq!(head_of(&bc), (3, d3.view().hash()));
    for blk in [&x, &a3] {
        bc.tier1_admit(&blk.view(), &blk.view().hash())
            .expect("admitted");
    }
    let (xi, a3i) = (slot(&bc, &x), slot(&bc, &a3));
    for blk in [&x, &a3] {
        assert_eq!(status_of(&bc, blk), Some(BlockStatus::Connected));
    }
    assert_eq!(
        bc.switch_target([Some(xi), Some(a3i)]),
        Some(xi),
        "FR21 ranks the twin first"
    );
    bc.compare_and_switch([Some(xi), Some(a3i)]);
    assert!(attempted(&bc, &x), "attempted and deleted on the replay");
    assert_eq!(head_of(&bc), (3, a3.view().hash()), "the next-ranked won");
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
/// admitted beside `a4`.
#[test]
fn same_creator_blocks_on_different_parents_are_no_twins() {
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

/// AC1 — a read that fails is no evidence: nothing is deleted. FR21 ranks
/// the twin `x` above `a3`, so the switch is attempted (no hold, DEC-503);
/// `a3`'s first read succeeds and every later one fails, so the switch
/// leaves the head and both twins as they were. The nine reads of the
/// receive, in order:
/// - `x`'s Tier 2 (`tier2_check` → `deviation_run_at` from `x`'s parent):
///   `a2`'s header, then `b1`'s, where the walk ends (no open run);
/// - `connect_judged_side_block` → `walk_side_branch`: `a3`, to value the
///   fork (attempt 1, the one success);
/// - FR22's switch toward `x`: `switch_signature_prepass` reads `x`, then
///   `undo_active_head` → `undo_committed_block` reads `a3` (attempt 2,
///   fails), and the switch stops;
/// - `settle_call`: `due_twin_fact` reads the twin `x`'s header, then
///   `a3`'s (fails, so no conflict), once through `settle_grace` →
///   `fact_due_direct` (attempt 3) and once through `next_call` →
///   `creation_instant` (attempt 4).
#[test]
fn a_failed_read_deletes_nothing() {
    let (mut bc, _, a2, a3) = failing_two_creator_chain();
    bc.storage.failing_slot = slot(&bc, &a3);
    bc.storage.reads_left.set(1);
    bc.storage.attempts.set(0);
    let x = twin_of_a3(&a2, 40);
    let reads = bc.storage.reads.get();
    logging::listen();
    assert_eq!(receive(&mut bc, &x), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, a3.view().hash()));
    logging::said(
        &["compare", "switch-end"],
        &[
            std::format!(
                "DEBUG compare tip={} value={} active={} result=taken",
                logging::name(&x),
                v(&x),
                bc.active_branch_value
            ),
            std::format!(
                "WARN switch-end from={} to={} ancestor={} undone=0 applied=0 \
                 result=abandoned cause=storage-read",
                logging::name(&a3),
                logging::name(&x),
                logging::name(&a2)
            ),
        ],
    );
    assert_eq!(status_of(&bc, &x), Some(BlockStatus::Connected));
    assert_eq!(status_of(&bc, &a3), Some(BlockStatus::Active));
    assert_eq!(
        bc.storage.attempts.get(),
        3,
        "a3: the fork walk, the undo, the root's one due_twin_fact scan (DEC-532)"
    );
    assert_eq!(
        bc.storage.reads.get() - reads,
        7,
        "a2 + b1 (Tier 2), a3 (walk), x + a3 (switch), x + a3 (the root's one scan, DEC-532)"
    );
}

/// AC2 — either read failing makes the check `Unknown`: no evidence either
/// way, so the producer builds nothing (DEC-452).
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

/// AC1 / 6.12 P1 (code review) — a forged sibling stored unverified: node
/// #1's header on `a2`, signed with another key. Node #1 was registered
/// inside the window, so its key is not branch-independent and intake stores
/// the side block without verifying it (DEC-157). It outranks `a3`, so the
/// switch toward it is attempted; its replay verifies the signature once,
/// finds it invalid under the shared-prefix key, and deletes it as exact
/// evidence (FR16). The head stays.
#[test]
fn a_forged_sibling_is_deleted_on_the_switch() {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let forged = headed(3, a2.view().hash(), 1, 0x42, 5000, 1, 0, |b| {
        votes_for(3, 1, 1, 5000)(b)
    });
    let count = || BLOCK_SIGNATURE_VERIFICATIONS.with(|c| c.get());
    let before = count();
    receive(&mut bc, &forged);
    assert_eq!(head_of(&bc), (3, a3.view().hash()));
    assert!(attempted(&bc, &forged), "deleted");
    assert_eq!(count() - before, 1, "the forgery verified once");
}

/// AC1, DEC-464 — a restart resumes on the twin FR21 chose before it: FR2
/// ranks the tree by FR21's order, so the larger twin `x` stays the head
/// and the other twin `a3` stays Connected.
#[test]
fn a_restart_resumes_on_the_fr21_best_twin() {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let x = twin_of_a3(&a2, 40);
    assert_eq!(receive(&mut bc, &x), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        head_of(&bc),
        (3, x.view().hash()),
        "FR21 before the restart"
    );
    let mut restarted = restart(bc);
    let (outcome, _) = restarted.initialize_from_storage(0);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert_eq!(head_of(&restarted), (3, x.view().hash()));
    assert_eq!(status_of(&restarted, &a3), Some(BlockStatus::Connected));
}

/// AR16 (FR63): one stream — a heavier twin (FR21 switches to it, DEC-503),
/// an extension of the old head (as heavy, but a smaller tip: a side
/// branch), and an honest fork whose second block shares creator and
/// sequence with the extension on another parent — gives the same outcomes,
/// head, value and entries on two fresh modules.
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
    assert_eq!(first.1, (3, x.view().hash()));
    assert_eq!(
        first.3,
        [
            Some(BlockStatus::Active),
            Some(BlockStatus::Connected),
            Some(BlockStatus::Connected),
            None
        ],
        "the twin active, the fork's forged block deleted"
    );
    assert_eq!(first, run());
}
