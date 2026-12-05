//! Story 8.2: the admission rule (`creator.rs` `admitted`) on a real chain.

use super::evidence::entry_of;
use super::*;
use crate::creator::admitted;

/// AC5 (F6) — an id above the registered-node watermark `w` ranks behind
/// every registered node: on Story 6.4's chain (`w = 5`; nodes 2, 3 and 4
/// hold vote 0) every registered node is admitted at `k = w`, the first id
/// above the watermark is not, and it is admitted only at `k = w + 1`, behind
/// the zero-vote registered nodes too.
#[test]
fn an_unregistered_id_is_admitted_only_behind_every_registered_node() {
    let (g, _, _) = support_chain(3);
    let engine = &g.vote_engine;
    let w = g.node_info.max_known_node_id();
    assert_eq!(w, 5, "precondition: nodes 0..=5 registered");
    for n in [2, 3, 4] {
        assert_eq!(engine.accumulated_vote_of(n), 0, "precondition: node {n}");
    }
    for n in 0..=w {
        assert!(admitted(engine, n, w), "node {n} at k = w");
    }
    assert!(!admitted(engine, w + 1, w), "w + 1 at k = w");
    assert!(admitted(engine, w + 1, w + 1), "w + 1 at k = w + 1");
    assert!(!admitted(engine, w + 2, w + 1), "w + 2 at k = w + 1");
    // The zero-vote registered nodes rank ahead of it at every step.
    for k in 0..=w {
        assert!(!admitted(engine, w + 1, k), "w + 1 at k = {k}");
    }
}

// --- AC1: I-10 at every Tier 3 site and in the FR3 pass (DEC-437) ---------

/// AC1 — Ready: node 5's normal-form child of the head (node 1 tops the
/// order at #5), correctly linked and signed with an exact I-09 header, is
/// refused for `CreatorNotTop` before its signature, not stored, the state
/// unchanged; the same payload by the top is accepted.
#[test]
fn a_ready_node_refuses_a_normal_form_block_by_a_non_top_creator() {
    let (mut g, _, blocks) = support_chain(3);
    let (replica, _, _) = support_chain(3);
    assert_eq!(g.vote_engine.top_creator(), Some(1), "precondition");
    let bad = normal_after(&g, &blocks[5], 5, 1);
    assert_eq!(
        bad.view().first_voted_node(),
        5,
        "precondition: normal form"
    );
    let signatures = BLOCK_SIGNATURE_VERIFICATIONS.with(|c| c.get());
    assert_eq!(
        step_reason(&mut g, &bad),
        Some(ValidationReason::CreatorNotTop)
    );
    assert_eq!(
        BLOCK_SIGNATURE_VERIFICATIONS.with(|c| c.get()),
        signatures,
        "the step refuses before the creator signature"
    );
    let free = g.blocks.next_free_index().expect("a free slot");
    assert_eq!(
        receive(&mut g, &bad),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(status_of(&g, &bad), None, "not stored");
    assert_eq!(g.blocks.next_free_index(), Some(free));
    super::forward::assert_same_state(&g, &replica, "the refusal");

    let good = normal_after(&g, &blocks[5], 1, 1);
    assert_eq!(step_reason(&mut g, &good), None);
    assert_eq!(
        receive(&mut g, &good),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&g), (6, good.view().hash()));
}

/// AC1 — FR44's expansion window: node 4's deviation at #6 is the active
/// head when the originally-top node 1's normal-form block at #6 arrives;
/// valued by FR21 above the deviation (worth 0), it is replayed through the
/// switch, where I-10 reads the parent's state (node 1 the top), and becomes
/// the head.
#[test]
fn the_top_nodes_late_block_beside_a_deviation_is_accepted() {
    let (mut g, _, blocks) = support_chain(3);
    let u6 = normal_after(&g, &blocks[5], 1, 1);
    let d = deviation_after(&g, &blocks[5], 4, 1);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&g), (6, d.view().hash()), "the deviation first");
    assert_eq!(receive(&mut g, &u6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&g), (6, u6.view().hash()), "switched to the top's");
    assert_eq!(status_of(&g, &u6), Some(BlockStatus::Active));
    assert_eq!(status_of(&g, &d), Some(BlockStatus::Connected));
}

/// AC1 — a genesis-anchored FR3 pass (`initialize_from_storage` over a store
/// holding #0) refuses a stored non-top normal-form block: FR5 deletes it and
/// the node is Ready on its parent; the same payload by the top is adopted.
#[test]
fn a_genesis_anchored_pass_refuses_a_non_top_normal_form_block() {
    for (creator, adopted) in [(5, false), (1, true)] {
        let (mut g, _, blocks) = support_chain(3);
        let block = normal_after(&g, &blocks[5], creator, 1);
        let idx = g.blocks.next_free_index().expect("a free slot");
        g.storage.save_block(idx, &block, false).ok().expect("save");
        let mut restarted = local_node(0, g.storage);
        restarted.initialize_from_storage(500);
        assert!(restarted.is_ready(), "creator {creator}");
        assert!(
            entry_of(&restarted, &blocks[0]).is_some(),
            "precondition: genesis-anchored"
        );
        let head = if adopted { &block } else { &blocks[5] };
        let seq = head.view().sequence();
        assert_eq!(
            head_of(&restarted),
            (seq, head.view().hash()),
            "creator {creator}"
        );
        assert_eq!(
            entry_of(&restarted, &block).is_some(),
            adopted,
            "creator {creator}: FR5 deletes the refused block"
        );
    }
}

// --- AC3: the creator id names a node (DEC-439) --------------------------

/// AC3 — Ready: a creator one above the watermark is `NodeIdOutOfRange`, a
/// creator at `max_node_count` (16) `NodeCountExceeded` — not
/// `UnseededActor` — refused before the signature.
#[test]
fn a_ready_node_refuses_a_creator_id_that_names_no_node() {
    let (mut g, _, blocks) = support_chain(3);
    let w = g.node_info.max_known_node_id();
    for (creator, reason) in [
        (w + 1, ValidationReason::NodeIdOutOfRange),
        (16, ValidationReason::NodeCountExceeded),
    ] {
        let template = tx_block(
            6,
            blocks[5].view().hash(),
            0,
            votes_to(6, 1, 1, u64::from(creator)),
        );
        let block = reheader(&template, creator, 0, creator, 0, 0x60);
        let signatures = BLOCK_SIGNATURE_VERIFICATIONS.with(|c| c.get());
        assert_eq!(step_reason(&mut g, &block), Some(reason), "{creator}");
        assert_eq!(
            BLOCK_SIGNATURE_VERIFICATIONS.with(|c| c.get()),
            signatures,
            "{creator}: the step refuses before the signature"
        );
    }
}
