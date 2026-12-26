//! Story 7.7: the late-node reset and hold on the blockchain's paths — the
//! evidence block's list with `u` first (DEC-344), the hold's exit read
//! (DEC-346) on the commit, the switch undo and the rewind.

use super::fact::LongStorage;
use super::*;
use crate::api::chain_config::late_hold_length_of;

/// A transaction block by `creator` on `prev` (the head of `g`) whose
/// transfers vote once for each of `targets`, worth its real value.
fn votes_after<S: StorageTrait>(
    g: &Chain16<S>,
    prev: &Block,
    creator: u32,
    targets: &[u32],
    salt: u64,
) -> Block {
    real_on(
        g,
        &votes_template(prev, targets, salt),
        creator,
        key_of(creator),
    )
}

/// The payload of [`votes_after`] under node #0's placeholder header.
fn votes_template(prev: &Block, targets: &[u32], salt: u64) -> Block {
    let seq = prev.view().sequence() + 1;
    let targets = targets.to_vec();
    tx_block(seq, prev.view().hash(), 0, move |b| {
        for (i, &target) in targets.iter().enumerate() {
            votes_to(seq, target, 1, salt + 1000 * i as u64)(b);
        }
    })
}

/// The top's next block on `chain` (`g`'s active chain, indexed by
/// sequence; I-10, Story 8.2): the replay its position owes
/// ([`owed_replay`]: no votes), else [`votes_after`]'s votes for `targets`.
fn top_next(g: &Chain16<LongStorage>, chain: &[Block], targets: &[u32], salt: u64) -> Block {
    let prev = chain.last().expect("a block");
    let seq = prev.view().sequence() + 1;
    let template = owed_replay(g, chain, seq, prev.view().hash())
        .unwrap_or_else(|| votes_template(prev, targets, salt));
    by_top(g, &template)
}

fn vote_of<S: StorageTrait>(bc: &Chain16<S>, node: u32) -> u32 {
    bc.vote_engine.accumulated_vote_of(node)
}

/// The block of `chain` at `seq` held by `bc`.
fn slot_of<S: StorageTrait>(bc: &Chain16<S>, chain: &[Block], seq: u32) -> u32 {
    let hash = chain[seq as usize].view().hash();
    bc.blocks.find(seq, &hash).expect("held")
}

/// Proposer 2's direct run on [`config_run_chain_crediting`] (`H = L = 8`)
/// whose #22 credits node 4, the creator of #16: its deviation `d@23`
/// (`u = 4`), its replays #24..=#26 of the chain-config #8..=#10 (#24's
/// liveness credit goes to `u`, the creator of `#24 − H`) and the evidence
/// `e@27` (a clean slot that owes nothing) it builds over them with the
/// whole package. Returns node #0 `g` and the proposer `l`, both at #26,
/// the chain #0..=#26, `e` and its signer count.
fn hold_run() -> (
    Chain16<LongStorage>,
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
    Block,
    usize,
) {
    let (mut g, mut l, mut chain) = config_run_chain_crediting(2, long_storage(2), 4);
    let d = deviation_after(&g, &chain[22], 2, 1);
    let replays = run_replays_by(2, &d);
    chain.push(d);
    chain.extend(replays);
    for block in &chain[23..] {
        for node in [&mut g, &mut l] {
            assert_eq!(receive(node, block), ReceiveBlockOutcome::AcceptedSilently);
        }
    }
    let d_idx = slot_of(&l, &chain, CONFIG_RUN_P);
    accumulate_package(&mut l, &chain[23], d_idx);
    let signers = usize::from(l.approval.counts().1);
    let e = l
        .build_evidence_block(l.active_chain_head_idx)
        .expect("the evidence");
    assert_eq!(e.view().sequence(), 27);
    assert_eq!(g.late_hold_length(), Some(8), "L = H = 8");
    (g, l, chain, e, signers)
}

/// AC4 / AC9 (DEC-344): `u` gains a credit inside its run (#24's liveness
/// credit: `u` created `#24 − H`); the evidence lists it first with that
/// credit's grown value and resets it with the other listed nodes; undoing
/// the evidence restores the projection exactly. (Node ids name slots
/// differently on two nodes, so a projection is compared with a replica of
/// the same node.) (Story 9.2: re-homed on real chain-config drops; the
/// DEC-484 seam is retired.)
#[test]
fn the_evidence_resets_u_with_its_run_credit_and_the_undo_restores_it() {
    roomy(|| {
        let (mut g, l, chain, e, signers) = hold_run();
        let (replica, _, _, _, _) = hold_run();
        let u = chain[23].view().first_voted_node();
        assert_eq!(u, 4);
        assert_eq!(chain[16].view().creator(), u, "u created #16");
        assert_eq!(
            g.liveness_candidate(slot_of(&g, &chain, 24), 24, 0),
            Ok(Some(u)),
            "#24 credits u"
        );
        let credited = vote_of(&g, u);
        assert!(credited > 0, "u credited inside its run");
        let late = evidence_of(&e, signers).late;
        let ids: std::vec::Vec<u32> = late.iter().map(|&(id, _)| id).collect();
        assert_eq!(ids, [4, 0, 1], "u first, then the late nodes");
        assert_eq!(
            late[0].1,
            g.vote_engine.grown(credited).expect("grows"),
            "u's value at the tip"
        );

        assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
        for n in [4, 0, 1] {
            assert_eq!(vote_of(&g, n), 0, "node {n} reset");
        }
        assert_eq!(g.undo_active_head(), Ok(()));
        assert!(g.vote_engine == l.vote_engine, "the votes and holds at #26");
        assert!(g.node_info == replica.node_info, "the projection at #26");
    });
}

/// AC5 / AC9 (DEC-337, DEC-346): the listed nodes, `u` (4) and node 1
/// included, get no credit at `e + 1 … e + L` (#28–#35) and one at
/// `e + L + 1` (#36); the unlisted nodes 3 and 5 are credited by every
/// block that votes — each block's creator is the top of its parent (I-10,
/// Story 8.2), so an unlisted node that did not create it is a control. The
/// replays #32 and #33 the top owes (for the dropped #16 and #17: the
/// canonical balance block, DEC-517 — it moves every seed, so #34's drop of
/// #18 owes nothing, Story 9.3 — and the chain-config block) carry no
/// votes, so there only the holds are checked. A second node that took the
/// same blocks agrees on every vote and hold. (Story 9.2: re-homed on real chain-config drops; the
/// DEC-484 seam is retired.)
#[test]
fn the_listed_nodes_are_held_for_l_blocks_after_the_evidence() {
    roomy(|| {
        let (mut g, mut l, mut chain, e, _) = hold_run();
        for node in [&mut g, &mut l] {
            assert_eq!(receive(node, &e), ReceiveBlockOutcome::AcceptedSilently);
        }
        chain.push(e);
        super::logging::listen();
        let mut voted = 0;
        for seq in 28..=36u32 {
            let block = top_next(&g, &chain, &[4, 1, 3, 5], u64::from(seq));
            let votes = block.view().payload_type() == PAYLOAD_TYPE_TRANSACTION;
            let controls: std::vec::Vec<(u32, u32)> = [3, 5]
                .into_iter()
                .filter(|&n| n != block.view().creator())
                .map(|n| (n, vote_of(&g, n)))
                .collect();
            assert!(!controls.is_empty());
            for node in [&mut g, &mut l] {
                assert_eq!(receive(node, &block), ReceiveBlockOutcome::AcceptedSilently);
            }
            let expected = if seq <= 35 { 0 } else { 1000 };
            assert_eq!(vote_of(&g, 4), expected, "u at {seq}");
            assert_eq!(vote_of(&g, 1), expected, "node 1 at {seq}");
            if votes {
                voted += 1;
                for (n, control) in controls {
                    assert!(vote_of(&g, n) > control, "the unlisted node {n} at {seq}");
                }
            }
            chain.push(block);
        }
        assert_eq!(voted, 7, "#28–#31 and #34–#36 vote");
        // The test, not the node, made the evidence, so the node does not know
        // that its approval ended well.
        assert!(super::logging::heard_of(" cause=run-bound"));
        assert!(g.vote_engine == l.vote_engine);
    });
}

/// AC6 / AC9 (DEC-346): undoing the exit block `e + L` (#35) restores the
/// hold it released, so the projection equals a replica that stopped at
/// #34; one more undo (#34) equals the votes at #33. (Story 9.2: re-homed
/// on real chain-config drops; the DEC-484 seam is retired.)
#[test]
fn undoing_the_exit_block_restores_the_hold() {
    roomy(|| {
        let (mut g, _, mut chain, e, _) = hold_run();
        let (mut l, _, _, _, _) = hold_run();
        for node in [&mut g, &mut l] {
            assert_eq!(receive(node, &e), ReceiveBlockOutcome::AcceptedSilently);
        }
        chain.push(e);
        for seq in 28..=35u32 {
            let block = top_next(&g, &chain, &[1], u64::from(seq));
            assert_eq!(
                receive(&mut g, &block),
                ReceiveBlockOutcome::AcceptedSilently
            );
            chain.push(block);
        }
        for block in &chain[28..34] {
            assert_eq!(
                receive(&mut l, block),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        let at_33 = engine_votes(&l);
        assert_eq!(
            receive(&mut l, &chain[34]),
            ReceiveBlockOutcome::AcceptedSilently
        );
        // `g` at #35 (released), `l` at #34 (held): undo #35.
        assert_eq!(head_of(&g).0, 35);
        assert_eq!(g.undo_active_head(), Ok(()));
        assert!(
            g.vote_engine == l.vote_engine,
            "the exit undone: held again"
        );
        assert!(g.node_info == l.node_info);
        assert_eq!(g.undo_active_head(), Ok(()));
        assert_eq!(engine_votes(&g), at_33);
    });
}

/// AC6 / AC9 (DEC-238, DEC-258, DEC-346): a second run whose rewind crosses
/// the first evidence's exit block. Proposer 2 deviates again at #35 — the
/// exit of `e@27`'s hold, a position that owes nothing — voting for the
/// held node 0, and builds its evidence at #36 (the next position, owing
/// nothing too); the evidence's rewind undoes #35 (the exit), steps at #34
/// and re-applies it. The late values it writes equal the live engine's at
/// the tip, and node #0 accepts the evidence. (Story 9.2: re-homed on real
/// chain-config drops — the deviation is the exit block, since the replays
/// #32–#34 leave no room for a run below it whose evidence lies above it;
/// the DEC-484 seam is retired.)
#[test]
fn a_rewind_across_the_exit_block_reproduces_the_live_engine() {
    roomy(|| {
        let (mut g, mut l, mut chain, e, _) = hold_run();
        for node in [&mut g, &mut l] {
            assert_eq!(receive(node, &e), ReceiveBlockOutcome::AcceptedSilently);
        }
        chain.push(e);
        // #30 (by the top) votes for the proposer, which then tops the order
        // and creates #31; #31 credits nodes 3 and 5, which create the
        // replays #32 and #33 while the proposer gains the liveness credits
        // of its own run blocks #24 and #25, so it tops again and creates
        // #34 (I-10, Story 8.2): reset there, every node is at 0, so the
        // held nodes 0 (`u`, the lowest id) and 1 rank above it and its next
        // late list names them. (Story 9.3: #34's drop of #18 owes nothing —
        // the canonical #32 moved every seed — so #34 votes, for the held
        // node 1, which gains no credit.)
        for (seq, targets) in [
            (28u32, &[3, 5][..]),
            (29, &[3, 5]),
            (30, &[2]),
            (31, &[3, 5]),
        ] {
            let block = top_next(&g, &chain, targets, u64::from(seq));
            for node in [&mut g, &mut l] {
                assert_eq!(receive(node, &block), ReceiveBlockOutcome::AcceptedSilently);
            }
            chain.push(block);
        }
        for seq in 32..=34u32 {
            let block = top_next(&g, &chain, &[1], u64::from(seq));
            for node in [&mut g, &mut l] {
                assert_eq!(receive(node, &block), ReceiveBlockOutcome::AcceptedSilently);
            }
            chain.push(block);
        }
        assert_eq!(
            chain[34].view().creator(),
            2,
            "precondition: the proposer at #34"
        );
        let prev = chain[34].view().hash();
        let d2 = deviation_on(&g, &tx_block(35, prev, 0, votes_to(35, 0, 1, 90)), 2);
        for node in [&mut g, &mut l] {
            assert_eq!(receive(node, &d2), ReceiveBlockOutcome::AcceptedSilently);
        }
        assert_eq!(d2.view().first_voted_node(), 0, "u = 0");
        assert_eq!(vote_of(&g, 0), 0, "node 0 still held at #35");
        let d2_at_g = g.blocks.find(35, &d2.view().hash()).expect("held");
        assert_eq!(
            g.hold_exit_slot(d2_at_g, 35, 0),
            Ok(Some(slot_of(&g, &chain, 27))),
            "d2 is the exit"
        );
        let d2_idx = l.blocks.find(35, &d2.view().hash()).expect("held");
        accumulate_package(&mut l, &d2, d2_idx);
        let r_eff = usize::from(l.approval.counts().1);
        let live = l.vote_engine.accumulated_vote_of(0);

        let e2 = l
            .build_evidence_block(l.active_chain_head_idx)
            .expect("the second evidence");
        assert_eq!(e2.view().sequence(), 36);
        assert!(
            g.vote_engine == l.vote_engine,
            "the rewind restored the engine"
        );
        let late = evidence_of(&e2, r_eff).late;
        let ids: std::vec::Vec<u32> = late.iter().map(|&(id, _)| id).collect();
        assert_eq!(
            ids,
            [0, 1],
            "the held nodes 0 and 1 rank above the proposer"
        );
        for (id, value) in late {
            assert_eq!(
                value,
                l.vote_engine
                    .grown(l.vote_engine.accumulated_vote_of(id))
                    .expect("grows"),
                "node {id}: the rewind's tip value is the live one"
            );
        }
        assert_eq!(live, 0);
        assert_eq!(receive(&mut g, &e2), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(head_of(&g).0, 36);
    });
}

/// AC6: an unreadable exit block is the node's own fault — the step refuses
/// before the engine runs and nothing changes. (Story 9.2: re-homed on real
/// chain-config drops — node #0 took the chain #0..=#26 over a failing
/// store, since past `W` a planted block's unwritten slot may still hold a
/// dropped block's bytes; the DEC-484 seam is retired.)
#[test]
fn an_unreadable_exit_block_is_local() {
    roomy(|| {
        let (_, _, chain, e, _) = hold_run();
        let mut g = peer_on(0, failing_long_storage(0), &chain);
        // An evidence block planted with its slot unwritten and its read
        // failing.
        plant(&mut g, &e, true, false);
        let planted = g.blocks.find(27, &e.view().hash()).expect("planted");
        g.storage.failing_slot = planted;
        let next = votes_after(&g, &chain[26], 3, &[5], 33);
        let head = g.active_chain_head_idx;
        let before = engine_votes(&g);
        let outcome = g.run_vote_step(&next.view(), head, false, None, Some(planted));
        assert!(matches!(outcome, VoteRun::Unread));
        assert_eq!(engine_votes(&g), before);
    });
}

/// AC6 / DEC-346: the exit is found in RAM — block `s − L` when it is an
/// evidence block, no exit for any other (so no read), none below `s = L`
/// or below a window-anchored pass's earliest block. (Story 9.2: re-homed
/// on real chain-config drops; the DEC-484 seam is retired.)
#[test]
fn the_exit_is_the_evidence_block_l_blocks_back() {
    roomy(|| {
        let (mut g, _, mut chain, e, _) = hold_run();
        assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
        let e_idx = g.active_chain_head_idx;
        chain.push(e);
        for seq in 28..=35u32 {
            let block = top_next(&g, &chain, &[3], u64::from(seq));
            assert_eq!(
                receive(&mut g, &block),
                ReceiveBlockOutcome::AcceptedSilently
            );
            chain.push(block);
        }
        let head = g.active_chain_head_idx;
        assert_eq!(g.hold_exit_slot(head, 35, 0), Ok(Some(e_idx)), "s − L = 27");
        let r_idx = slot_of(&g, &chain, 26);
        let at_34 = g.blocks.get(head).expect("head").parent_ref();
        assert_eq!(
            g.hold_exit_slot(at_34, 34, 0),
            Ok(None),
            "#26 is no evidence"
        );
        assert_ne!(r_idx, e_idx);
        assert_eq!(g.hold_exit_slot(head, 35, 28), Ok(None), "below the anchor");
        assert_eq!(g.hold_exit_slot(head, 3, 0), Ok(None), "s < L");
    });
}

/// AC9: `L = min(H, 255)` — the hold count's `u8` holds every build's
/// count, and `H > 255` holds for 255 blocks.
#[test]
fn the_hold_length_is_capped_at_255() {
    for (h, l) in [(3, 3), (50, 50), (255, 255), (256, 255), (u32::MAX, 255)] {
        assert_eq!(late_hold_length_of(h), l, "H = {h}");
    }
}

/// AC5: a hold count out of range is the node's own state (an exit for a
/// hold it never opened), never evidence against the block; an arithmetic
/// overflow of a vote still is.
#[test]
fn a_hold_count_fault_is_not_evidence() {
    assert!(!is_evidence(&ProcessingError::Vote(
        VoteEngineError::HoldCountOutOfRange
    )));
    assert!(is_evidence(&ProcessingError::Vote(
        VoteEngineError::AccumulatedVoteOverflow
    )));
}

/// DEC-205 — a held block's vote step is run and undone at intake; when the
/// undo cannot read the hold's exit block (#27 for #35), the engine is not
/// trusted and the node re-enters Collecting. An unreadable exit at the apply
/// is a plain local fault.
#[test]
fn a_failed_undo_of_a_held_blocks_votes_reenters_collecting() {
    roomy(|| {
        let (mut g, _, mut chain, e, _) = hold_run();
        assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
        chain.push(e);
        for seq in 28..=34u32 {
            let block = top_next(&g, &chain, &[3], u64::from(seq));
            assert_eq!(
                receive(&mut g, &block),
                ReceiveBlockOutcome::AcceptedSilently
            );
            chain.push(block);
        }
        let next = top_next(&g, &chain, &[3], 35);
        assert_eq!(
            receive(&mut g, &next),
            ReceiveBlockOutcome::AcceptedSilently
        );
        let mut reentered = 0;
        for reads in 0..4 {
            let mut l = peer_on(1, failing_long_storage(1), &chain);
            l.storage.failing_slot = slot_of(&l, &chain, 27);
            l.storage.reads_left.set(reads);
            l.storage.failures_left.set(1);
            let exits = counted(&READY_EXITS);
            let now = l.t_accept;
            logging::listen();
            let (outcome, _) = l.receive_block(next.view(), now);
            assert!(
                matches!(outcome, ReceiveBlockOutcome::Deferred { .. }),
                "held"
            );
            let faulted = logging::heard_of("from=ready to=collecting cause=vote-fault head=");
            if counted(&READY_EXITS) > exits {
                reentered += 1;
                assert!(faulted, "reads {reads}");
                // The acquisition paces nothing: the stored #35 is the head.
                assert_eq!(head_of(&l), (35, next.view().hash()));
                assert_eq!(engine_votes(&l), engine_votes(&g));
            }
        }
        assert_eq!(reentered, 1);
    });
}
