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

// --- AC2: no creation inside an open run ------------------------------------------------

/// AC2 (F6) — the local node's own round-0 fact block opens a run and resets
/// both votes, so the local node is the top again by the zero-vote tie: no
/// creation inside the run (the gate reopening after the evidence is the
/// end-to-end test's, AC8).
#[test]
fn no_creation_inside_the_nodes_own_run() {
    let (mut bc, _, a3, y) = twin_chain();
    assert!(bc.creation_gate().is_some(), "the top at a3 may create");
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
    assert_eq!(bc.creation_gate(), None);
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
