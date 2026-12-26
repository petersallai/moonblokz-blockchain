//! Tests of `api/switch.rs`.

use super::*;

// ===================================================================
// Story 6.2 — FR22 re-evaluation, FR28 two-stage scoring, I-09, D6
// ===================================================================

/// The FR22 decision observed through the FR23 switch (Story 6.3): a
/// winner with a forged value (a free header, [`valued`]) is attempted,
/// refused by the replay's I-09 check and deleted with its descendants —
/// the block is gone while the active head stayed.
fn attempted<S: StorageTrait>(bc: &Chain16<S>, block: &Block) -> bool {
    status_of(bc, block).is_none()
}

/// AC10.1 / AC10.2 / AC2; Story 6.3 AC11.1 — trigger (i): a side
/// extension that outranks the active branch is switched to; a lower one
/// is not. The honest fork goes through approval evidence ([`evidence_fork`],
/// Story 8.2 review D6): proposer 4's deviation `d6` stays below the top's
/// active `n6`, and its evidence `e7` makes it win, judged in the replay. A
/// forged-value fork by the top from an older active block (#5) is attempted
/// and deleted.
#[test]
fn fr22_side_extension_and_fork_that_outrank_switch() {
    let (mut bc, blocks, n6, d6, e7) = evidence_fork();
    assert_eq!(receive(&mut bc, &n6), ReceiveBlockOutcome::AcceptedSilently);
    let n6i = slot(&bc, &n6);
    let base = bc.active_branch_value - v(&n6);
    // `d6`: a deviation beside the top's normal block, worth less (DEC-156),
    // so it stays below the active tip.
    assert_eq!(receive(&mut bc, &d6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(status_of(&bc, &d6), Some(BlockStatus::Connected));
    assert_eq!(head_of(&bc), (6, n6.view().hash()), "a lower side tip");
    // EXTEND past the active value: `e7` counts its supporters' vote sum.
    let lifted = v(&d6) + block_value::<16>(&e7.view());
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    assert_eq!(receive(&mut bc, &e7), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (7, e7.view().hash()), "switched");
    assert_eq!(
        counted(&AGGREGATE_VERIFICATIONS),
        verified + 1,
        "the replay judged the evidence"
    );
    assert_eq!(
        bc.active_open_run, NO_OPEN_RUN,
        "the evidence closed the run"
    );
    assert_eq!(bc.active_branch_value, base + lifted);
    assert_eq!(status_of(&bc, &n6), Some(BlockStatus::Connected));
    assert_eq!(status_of(&bc, &d6), Some(BlockStatus::Active));
    assert_eq!(
        bc.chain_heads.branch_value_of(n6i),
        Some(base + v(&n6)),
        "the old head keeps the old active value (FR21 (iv))"
    );
    // The comparison itself (AC4): the active head and no candidate.
    assert_eq!(
        bc.switch_target([Some(bc.active_chain_head_idx), None]),
        None
    );
    assert_eq!(bc.switch_target([None, None]), None);
    // FORK from an older active block (#5) with a forged value: the top's
    // `f6` beside the active `d6` (an honest fork against the active branch,
    // FR70; against the side `n6`, by the same node #1, it is a twin, which
    // FR21 compares like any candidate, DEC-503). The comparison picks it,
    // the replay refuses it (I-09), and the active chain stays.
    let forged = u32::try_from(base + lifted + 1000).expect("a header value");
    let f6 = valued_by(6, blocks[5].view().hash(), forged, 22, 1, key_of(1));
    assert_eq!(receive(&mut bc, &f6), ReceiveBlockOutcome::AcceptedSilently);
    assert!(attempted(&bc, &f6));
    assert_eq!(head_of(&bc), (7, e7.view().hash()));
}

/// AC10.1 / D4 — an honest tie ([`tie_fork`]): node #0's `g3` ties the
/// active `d3` at value 0 as the smaller tip and stays below it; node #1's
/// `g4` on it outranks, and the switch lands on `g4` (Story 8.2 review D6:
/// the tie-break-decided honest switch beside [`evidence_fork`]'s
/// value-decided one).
#[test]
fn fr22_an_honest_tie_switches_once_the_loser_outranks() {
    let (mut bc, _, d3, g3, g4) = tie_fork_chain(20);
    assert_eq!(v(&g3), v(&d3));
    assert_eq!(receive(&mut bc, &g3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(status_of(&bc, &g3), Some(BlockStatus::Connected));
    assert_eq!(head_of(&bc), (3, d3.view().hash()), "the smaller tip");
    assert!(v(&g3) + v(&g4) > v(&d3));
    assert_eq!(receive(&mut bc, &g4), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (4, g4.view().hash()), "switched");
    assert_eq!(status_of(&bc, &d3), Some(BlockStatus::Connected));
}

/// AC10.1 / D4 — on an equal value the larger tip wins: a smaller side
/// tip is not compared up whatever its hash, a larger one is (its forged
/// value is then refused by the replay, Story 6.3).
#[test]
fn fr22_equal_value_goes_to_the_larger_tip() {
    // The active tip `a3` carries two transactions.
    let (mut bc, _, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 2, 8, false);
    for blk in [&a2, &a3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    let tip = a3.view();
    for lower_hash in [true, false] {
        // Open-ended: the tip's hash follows the scheme's keys, and a tip
        // near either end leaves few siblings on that side.
        let smaller = (100..100_000)
            .map(|amount| valued(3, a2.view().hash(), 1100, amount))
            .find(|blk| (blk.view().hash() < tip.hash()) == lower_hash)
            .expect("a one-transaction sibling");
        assert!(smaller.view().len() < tip.len());
        assert_eq!(
            receive(&mut bc, &smaller),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert!(
            !attempted(&bc, &smaller),
            "smaller, lower hash: {lower_hash}"
        );
    }
    let larger = revalue(
        &tx_block(3, a2.view().hash(), 0, votes_for(3, 0, 3, 500)),
        1100,
    );
    assert!(larger.view().len() > tip.len());
    assert_eq!(
        receive(&mut bc, &larger),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert!(attempted(&bc, &larger));
    assert_eq!(head_of(&bc), (3, a3.view().hash()));
}

/// AC10.1 / D4 — on an equal value and size the lower tip hash wins,
/// whatever the creators: node #0's side tip loses to node #1's active
/// tip when its hash is higher (the old creator criterion would pick it).
/// The winner's forged value is refused by the replay (Story 6.3).
#[test]
fn fr22_tie_goes_to_the_lower_hash_not_the_creator() {
    for want_lower in [true, false] {
        let (mut bc, _, a2, a3) = two_creator_chain();
        let tip = a3.view();
        let side = (100..100_000)
            .map(|amount| valued(3, a2.view().hash(), 1100, amount))
            .find(|blk| {
                let view = blk.view();
                view.len() == tip.len() && (view.hash() < tip.hash()) == want_lower
            })
            .expect("a same-size sibling");
        assert_eq!(
            receive(&mut bc, &side),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(
            attempted(&bc, &side),
            want_lower,
            "lower hash: {want_lower}"
        );
        assert_eq!(head_of(&bc), (3, a3.view().hash()));
    }
}

/// AC10.3 / AC10.4 / AC9 — trigger (ii): orphan side heads connected by
/// their parent's arrival; of two, the higher-ranked is the target, in
/// any arrival order. Trigger (v): a Tier 2 deletion's retarget onto a
/// Connected block that outranks. Each target's forged value is refused
/// by the replay (Story 6.3), which deletes it and nothing below it. The
/// side branch grows from [`tie_fork`]'s `a2` (Story 8.2, I-10).
#[test]
fn fr22_connected_orphans_and_the_retarget_reach_the_seam() {
    let run = |order: &[usize]| {
        // Node #0's `m3` ties the active `d3` as the smaller tip; `p4` and
        // `q4` are by `m3`'s top, node #1 (I-10), at forged values: `p4`
        // ties the active value as a smaller tip, `q4` outranks it.
        let (mut bc, a2, d3, _, _) = tie_fork_chain(30);
        let m3 = alt(3, a2.view().hash(), 0, 0, 1, 33, false);
        let p4 = valued_by(4, m3.view().hash(), 0, 31, 1, NODE_ONE_KEY);
        let q4 = valued_by(4, m3.view().hash(), 2000, 32, 1, NODE_ONE_KEY);
        for &i in order {
            let blk = [&m3, &p4, &q4][i];
            assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
        }
        assert_eq!(head_of(&bc), (3, d3.view().hash()));
        (
            attempted(&bc, &q4),
            attempted(&bc, &p4),
            status_of(&bc, &m3),
        )
    };
    for order in [[1, 2, 0], [2, 1, 0], [0, 1, 2]] {
        assert_eq!(
            run(&order),
            (true, false, Some(BlockStatus::Connected)),
            "order {order:?}"
        );
    }

    // The retarget: `bad6` waits for `p5`, so `p5`'s own entry merges
    // away; the driver deletes `bad6` and values the entry it retargets
    // onto `p5`, which the comparison then picks.
    let (mut bc, mint, _) = utxo_side_fixture();
    let p5 = valued(5, mint.view().hash(), 5000, 30);
    let bad6 = revalue(&side_spend(6, p5.view().hash(), 0, 61), 5);
    for blk in [&bad6, &p5] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(status_of(&bc, &bad6), None, "deleted");
    assert!(attempted(&bc, &p5));
}

/// AC10.5 / AC10.11 — Ready entry compares the side heads it values: a
/// mesh join through FR3 onto `#0..#4` with a heavier side fork `f3`, and
/// again after a restart, whose rebuild also marks the active blocks'
/// signatures verified. `f3`'s forged value is refused by the replay each
/// time (Story 6.3); the restart resurrects its lazily freed bytes (R3).
#[test]
fn fr22_ready_entry_and_restart_compare_side_heads() {
    let (_, b0, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 1, 8, false);
    let a4 = alt(4, a3.view().hash(), 0, 1, 0, 9, false);
    let f3 = valued(3, a2.view().hash(), 5000, 20);
    let mut mesh = new_unconfigured_test_chain();
    for blk in [&f3, &a4, &a3, &a2, &b1, &b0] {
        assert_eq!(
            receive(&mut mesh, blk),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert!(mesh.is_ready());
    assert_eq!(head_of(&mesh), (4, a4.view().hash()));
    assert!(attempted(&mesh, &f3));

    let mut restarted = restart(mesh);
    let _ = restarted.initialize_from_storage(0);
    assert!(restarted.is_ready());
    assert_eq!(head_of(&restarted), (4, a4.view().hash()));
    assert!(attempted(&restarted, &f3));
    for blk in [&a2, &a3, &a4] {
        let idx = slot(&restarted, blk);
        assert!(
            restarted
                .blocks
                .get(idx)
                .is_some_and(|entry| entry.is_signature_verified()),
            "the rebuild marked #{}",
            blk.view().sequence()
        );
    }
}

/// AC10.6 / AC3 / D3; Story 6.14 D4 / D6 — on the matured W6 window
/// `[100, 105]` with `H = 3` below it, a heavier side branch shorter than
/// the window is not admissible: the horizon is not counted (DEC-209).
/// Extended to cover the window it is, and the switch now runs — there is
/// no completeness horizon (DEC-211) — so the replay refuses the branch
/// and deletes it; the active chain stays. The late case:
/// once the head has moved on, a branch at the old head sequence waits for
/// its own extension. Side blocks are transfers, clean on the slot #104
/// (Story 6.7 D8). Each side branch is an honest fork (Story 6.12, FR70):
/// its first block is node #7's beside node #0's active block, signed with
/// node #7's fixture key, which is not the key the segment seeded for it
/// (#99 lists every node with the universal key, Story 9.3), so the replay
/// refuses it.
#[test]
fn fr22_admissibility_follows_the_w6_window() {
    let (mut bc, [_, _, b102, _, _, b105]) = valued_w6();
    let s103 = valued_by(103, b102.view().hash(), 999, 6, 7, key_of(7));
    assert_eq!(
        bc.receive_block(s103.view(), 0).0,
        ReceiveBlockOutcome::AcceptedSilently
    );
    let si = slot(&bc, &s103);
    assert!(bc.chain_heads.branch_value_of(si) > Some(bc.active_branch_value));
    assert_eq!(
        bc.switch_target([Some(si), None]),
        None,
        "segment [100, 103] < W; the horizon below it is not counted"
    );
    let s104 = valued(104, s103.view().hash(), 1, 7);
    assert_eq!(
        bc.receive_block(s104.view(), 0).0,
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(
        bc.switch_target([Some(slot(&bc, &s104)), None]),
        None,
        "segment [100, 104] < W"
    );
    let s105 = valued(105, s104.view().hash(), 1, 10);
    assert_eq!(
        bc.receive_block(s105.view(), 0).0,
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert!(
        [&s103, &s104, &s105].iter().all(|blk| bc
            .blocks
            .find(blk.view().sequence(), &blk.view().hash())
            .is_none()),
        "attempted, refused by the replay and deleted"
    );
    assert_eq!(
        bc.blocks.get(bc.active_chain_head_idx).map(|e| *e.hash()),
        Some(b105.view().hash()),
        "the active chain stays"
    );

    // The late case (D3; AC10.10): the head moved on to #106, so a branch
    // at #105 is one short until it reaches #106.
    let (mut bc, [_, _, _, _, b104, b105]) = valued_w6();
    let b106 = real_on(&bc, &w6_config_anchor_block(106, b105.view().hash()), 0, 1);
    extend_active_head(&mut bc, &b106, 0);
    assert_eq!(bc.active_snake_chain_window(), Ok((101, 106)));
    let n105 = valued_by(105, b104.view().hash(), 500, 8, 7, key_of(7));
    assert_eq!(
        bc.receive_block(n105.view(), 0).0,
        ReceiveBlockOutcome::AcceptedSilently
    );
    let n5 = slot(&bc, &n105);
    assert_eq!(
        bc.switch_target([Some(n5), None]),
        None,
        "not admissible yet"
    );
    // #106 drops the chain-config #100: the branch replays it (DEC-515).
    let n106 = revalue(&w6_config_anchor_block(106, n105.view().hash()), 9);
    assert_eq!(
        bc.receive_block(n106.view(), 0).0,
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert!(
        bc.blocks.find(105, &n105.view().hash()).is_none(),
        "admissible at #106: attempted and deleted"
    );
    assert_eq!(
        bc.blocks.get(bc.active_chain_head_idx).map(|e| *e.hash()),
        Some(b106.view().hash())
    );
}

/// AC10.7 / AC7 — the non-triggers compare nothing. A winning fork whose
/// switch hit a local fault (its own block cannot be read back by the
/// replay; Story 6.3 AC6: kept, nothing deleted) stays a side head that
/// would be attempted if compared — its forged value would be refused and
/// deleted. Active extensions, direct and by continuation, leave it
/// alone; a zero-valued side block compares only itself. The fork is
/// honest (Story 6.12, FR70): node #0's `f3` beside node #1's `a3`; the
/// switch's pre-pass reads `f3` once, and its replay then fails to read it.
#[test]
fn fr22_non_triggers_compare_nothing() {
    let (mut bc, b1) = failing_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 1, 8, false);
    for blk in [&a2, &a3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    let f3 = valued(3, a2.view().hash(), 5000, 20);
    // `f3` is valued from the view in hand; the switch's pre-pass reads it
    // once, then its replay must read it back.
    bc.storage.failing_slot = bc.blocks.next_free_index().expect("a free slot");
    bc.storage.reads_left.set(1);
    bc.storage.attempts.set(0);
    let carry_reads =
        crate::approval::test_seams::counted(&crate::approval::test_seams::CARRY_FORWARD_READS);
    assert_eq!(receive(&mut bc, &f3), ReceiveBlockOutcome::AcceptedSilently);
    bc.storage.failing_slot = NONE_REF;
    assert_eq!(
        bc.storage.attempts.get(),
        4,
        "the pre-pass, then the replay failed, then the end-of-root twin \
         scan's creator read, shared by the origin's arming (DEC-501 (a)) and \
         the creation term (Story 8.6, DEC-478: the local node is the top; \
         DEC-532: one scan per root), and FR12 support's read of `f3` (below \
         `W` nothing is owed, so a transaction block must carry no \
         carry-forward: DEC-550 as amended by the 9.5 review)"
    );
    assert_eq!(
        crate::approval::test_seams::counted(&crate::approval::test_seams::CARRY_FORWARD_READS),
        carry_reads + 1,
        "the fourth read is support's carry-forward read"
    );
    assert_eq!(status_of(&bc, &f3), Some(BlockStatus::Connected), "kept");
    assert_eq!(head_of(&bc), (3, a3.view().hash()));
    let a4 = alt(4, a3.view().hash(), 0, 1, 1, 9, false);
    let a5 = alt(5, a4.view().hash(), 1, 1, 0, 10, false);
    for blk in [&a5, &a4] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    // Story 8.4 D3 (DEC-456): small stored children wait for the tick.
    release_held(&mut bc);
    assert_eq!(head_of(&bc), (5, a5.view().hash()));
    let fi = slot(&bc, &f3);
    let fv = bc.chain_heads.branch_value_of(fi).expect("valued");
    assert!(fv > bc.active_branch_value, "it would still win");
    assert!(!attempted(&bc, &f3), "active extensions compare nothing");
    // A side block worth 0 (a replay-like value, FR22 (b)) is an ordinary
    // trigger (i): it cannot win, and it does not compare `f3`.
    let zero = valued(4, a3.view().hash(), 0, 23);
    assert_eq!(
        receive(&mut bc, &zero),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert!(!attempted(&bc, &zero), "a zero-valued side block");
    assert!(!attempted(&bc, &f3));
}

/// AC10.8 / D4 — the comparison reads nothing: a value-and-size tie is
/// decided by hash while the active tip's slot fails every read. The
/// tying block extends a Connected side head, which is valued with no
/// read either (Story 6.1 D4). The switch the comparison then calls must
/// read that tip to undo it: a local failure, kept with nothing deleted
/// (Story 6.3 AC6). The fork is honest (Story 6.12, FR70): node #0's `g3`
/// beside node #1's `a3`, below the failing tip `a4`.
#[test]
fn fr22_comparison_reads_nothing() {
    let (mut bc, b1) = faulty_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 1, 8, false);
    let a4 = alt(4, a3.view().hash(), 0, 1, 0, 9, false);
    let g3 = valued(3, a2.view().hash(), 5, 20);
    for blk in [&a2, &a3, &a4, &g3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert!(!attempted(&bc, &g3));
    let tip = a4.view();
    let tie = u32::try_from(bc.active_branch_value - v(&g3)).expect("small");
    let side = (100..100_000)
        .map(|amount| valued(4, g3.view().hash(), tie, amount))
        .find(|blk| blk.view().len() == tip.len() && blk.view().hash() < tip.hash())
        .expect("a same-size extension with a lower hash");
    bc.storage.failing_read_slot = slot(&bc, &a4);
    assert_eq!(
        receive(&mut bc, &side),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let si = slot(&bc, &side);
    assert_eq!(
        bc.chain_heads.branch_value_of(si),
        Some(bc.active_branch_value)
    );
    assert_eq!(
        bc.switch_target([Some(si), None]),
        Some(si),
        "decided without a read"
    );
    assert_eq!(status_of(&bc, &side), Some(BlockStatus::Connected), "kept");
    assert_eq!(head_of(&bc), (4, a4.view().hash()));
}

/// AC10.13, the pacing interaction (Story 8.4 D3): the continuation never
/// promotes a small pending child with no child of its own (left Stored by
/// a read fault) — the FR9 release does, on the tick — so a fork that
/// outranks the active branch without it is attempted at its intake. The
/// negative check itself is [`fr22_compares_after_the_continuation_promotes_a_full_child`].
#[test]
fn fr22_compares_after_the_continuation() {
    let (mut bc, mint) = faulty_utxo_genesis();
    // The genesis's clean #3 is worth 1 100 below the fork point.
    let base = bc.active_branch_value;
    // Node #1, the top at #5 (the mint credited it, I-10): its five votes
    // for node #0 are one credit (the per-target cap, DEC-176), so node #0
    // tops the order at #6.
    let b5 = real_on(
        &bc,
        &tx_block(5, mint.view().hash(), 0, votes_by(5, 1, 0, 5, 7)),
        1,
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
    let tx = utxo_tx(6, &[(4, 1, 40 + CX_FEE)], None, &[Err((1, 40))]);
    let c6 = resign(
        &complex_tx_block(6, b5.view().hash(), 0, 0, &[&tx]),
        0,
        vote_snapshot(1000),
        1,
    );
    bc.storage.failing_read_slot = slot(&bc, &mint);
    assert_eq!(receive(&mut bc, &c6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        status_of(&bc, &c6),
        Some(BlockStatus::Stored),
        "a local failure"
    );
    bc.storage.failing_read_slot = NONE_REF;

    // Above `b5` (`I(1000)` = 1 100), below `b5` + `c6` (2 200).
    let x = valued(5, mint.view().hash(), 1500, 40);
    assert_eq!(receive(&mut bc, &x), ReceiveBlockOutcome::AcceptedSilently);
    // Story 8.4 D3 (DEC-456): `c6` is small, so the continuation leaves it
    // to the FR9 release; the comparison at the end of `x`'s admission sees
    // `b5` alone (1 100), attempts `x`, whose replay refuses it.
    assert!(attempted(&bc, &x), "compared against the head without c6");
    assert_eq!(status_of(&bc, &x), None, "refused at its replay");
    assert_eq!(status_of(&bc, &c6), Some(BlockStatus::Stored), "held");
    release_held(&mut bc);
    assert_eq!(head_of(&bc), (6, c6.view().hash()), "the release");
    assert_eq!(bc.active_branch_value, base + v(&b5) + v(&c6));
}

/// AC10.13 (first negative check), restored by code review P7 — the
/// comparison runs after the continuation: a fork that outranks the active
/// branch at its intake but not once the same admission's continuation
/// promotes a pending child (left Stored by a read fault) does not switch.
/// ID 20 at 1 % makes `c6` full, so pacing never holds it.
#[test]
fn fr22_compares_after_the_continuation_promotes_a_full_child() {
    let mut builder = window_config_builder(16);
    builder
        .add_literal(parameter::BLOCK_FILL_THRESHOLD_PERCENT, &[1])
        .ok()
        .expect("a one-byte literal is well-formed");
    let (mut bc, mint) = faulty_utxo_genesis_with(0, builder);
    // The genesis's clean #3 is worth 1 100 below the fork point.
    let base = bc.active_branch_value;
    let b5 = real_on(
        &bc,
        &tx_block(5, mint.view().hash(), 0, votes_by(5, 1, 0, 5, 7)),
        1,
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
    let tx = utxo_tx(6, &[(4, 1, 40 + CX_FEE)], None, &[Err((1, 40))]);
    let c6 = resign(
        &complex_tx_block(6, b5.view().hash(), 0, 0, &[&tx]),
        0,
        vote_snapshot(1000),
        1,
    );
    bc.storage.failing_read_slot = slot(&bc, &mint);
    assert_eq!(receive(&mut bc, &c6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        status_of(&bc, &c6),
        Some(BlockStatus::Stored),
        "a local failure"
    );
    bc.storage.failing_read_slot = NONE_REF;
    let pacing = bc.pacing().expect("configured");
    assert!(!bc.is_held_child(slot(&bc, &c6), pacing), "c6 is full");

    // Above `b5` (`I(1000)` = 1 100), below `b5` + `c6` (2 200).
    let x = valued(5, mint.view().hash(), 1500, 40);
    assert_eq!(receive(&mut bc, &x), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (6, c6.view().hash()), "the continuation ran");
    assert_eq!(bc.active_branch_value, base + v(&b5) + v(&c6));
    let xv = bc
        .chain_heads
        .branch_value_of(slot(&bc, &x))
        .expect("x is a valued side head");
    assert!(xv < bc.active_branch_value);
    assert!(!attempted(&bc, &x));
}

/// AC10.9 / AC5 — I-09 at Ready intake: each inconsistent vote header is
/// `Rejected(InvalidEvidence)` with nothing stored; the correct deviation
/// is accepted and penalizes the top; the credits it gave the top and
/// itself are wiped. Node #1 (1000: three votes, one credit, DEC-176) is the
/// top after `a2`.
#[test]
fn i09_vote_headers_are_verified_at_ready_intake() {
    let (mut bc, _, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 3, 7, true);
    assert_eq!(receive(&mut bc, &a2), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(bc.vote_engine.top_creator(), Some(1));
    let prev = a2.view().hash();
    let refused = [
        // A normal block counting its own credit (the old definition).
        headed(
            3,
            prev,
            1,
            NODE_ONE_KEY,
            1100 + 1000,
            1,
            0,
            votes_for(3, 1, 1, 40),
        ),
        // A normal block with a wrong value.
        headed(
            3,
            prev,
            1,
            NODE_ONE_KEY,
            2000,
            1,
            0,
            votes_by(3, 1, 0, 1, 41),
        ),
        // The normal form with a deviation field (Tier 1 form).
        headed(
            3,
            prev,
            1,
            NODE_ONE_KEY,
            1100,
            1,
            5,
            votes_by(3, 1, 0, 1, 42),
        ),
        // A deviation naming a node that is not the top.
        headed(3, prev, 0, 1, 0, 5, 10, votes_by(3, 1, 0, 1, 43)),
        // A deviation with a wrong snapshot of the top (its pre-interest value).
        headed(3, prev, 0, 1, 0, 1, 1000, votes_by(3, 1, 0, 1, 44)),
        // A deviation counting its own credit (AR-005).
        headed(3, prev, 0, 1, 1000, 1, 1100, votes_by(3, 1, 0, 1, 45)),
        // A deviation above the top's snapshot (Tier 1 form).
        headed(3, prev, 0, 1, 4000, 1, 1100, votes_by(3, 1, 0, 1, 46)),
    ];
    for (i, bad) in refused.iter().enumerate() {
        let free = bc.blocks.next_free_index();
        assert_eq!(
            receive(&mut bc, bad),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
            "case {i}"
        );
        assert_eq!(
            bc.blocks.next_free_index(),
            free,
            "case {i}: nothing stored"
        );
    }
    let d3 = headed(3, prev, 0, 1, 0, 1, 1100, |b| {
        votes_by(3, 1, 0, 1, 47)(b);
        votes_for(3, 1, 1, 48)(b);
    });
    assert_eq!(receive(&mut bc, &d3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, d3.view().hash()));
    assert_eq!(bc.vote_engine.accumulated_vote_of(1), 0, "the penalty");
    assert_eq!(bc.vote_engine.accumulated_vote_of(0), 0, "the reset");
}

/// AC10.9 — in the FR3 pass an inconsistent vote header is evidence: a
/// mesh join deletes it and goes Ready on the valid prefix.
#[test]
fn i09_mismatch_in_the_fr3_pass_is_deleted() {
    let (_, b0, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 3, 7, true);
    let prev = a2.view().hash();
    let bad = [
        // A wrong normal value.
        headed(
            3,
            prev,
            1,
            NODE_ONE_KEY,
            2000,
            1,
            0,
            votes_by(3, 1, 0, 1, 50),
        ),
        // A deviation naming a node that is not the top.
        headed(3, prev, 0, 1, 0, 2, 10, votes_by(3, 1, 0, 1, 51)),
        // A deviation with a wrong snapshot of the top (its pre-interest value).
        headed(3, prev, 0, 1, 0, 1, 1000, votes_by(3, 1, 0, 1, 52)),
        // A deviation counting its own credit (AR-005).
        headed(3, prev, 0, 1, 1000, 1, 1100, votes_by(3, 1, 0, 1, 53)),
    ];
    for (i, bad3) in bad.iter().enumerate() {
        let mut mesh = new_unconfigured_test_chain();
        for blk in [bad3, &a2, &b1, &b0] {
            assert_eq!(
                receive(&mut mesh, blk),
                ReceiveBlockOutcome::AcceptedSilently,
                "case {i}"
            );
        }
        assert!(mesh.is_ready(), "case {i}");
        assert_eq!(head_of(&mesh), (2, a2.view().hash()), "case {i}");
        assert!(
            mesh.blocks.find(3, &bad3.view().hash()).is_none(),
            "case {i}: deleted"
        );
    }
}

/// AC6 — the header vote form is Tier 1 in every phase: a Collecting node
/// refuses a malformed header and stores nothing.
#[test]
fn header_vote_form_is_refused_while_collecting() {
    let mut bc = new_unconfigured_test_chain();
    assert!(!bc.is_ready());
    for bad in [
        headed(5, [0x33; 32], 0, 1, 10, 1, 5, votes_for(5, 0, 1, 60)),
        headed(5, [0x33; 32], 0, 1, 0, 0, 7, votes_for(5, 0, 1, 61)),
    ] {
        let free = bc.blocks.next_free_index();
        assert_eq!(
            receive(&mut bc, &bad),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
        );
        assert_eq!(bc.blocks.next_free_index(), free, "nothing stored");
    }
}

/// AC10.11 / D6 — branch-independent keys beyond node #0: a node seeded at
/// or below `S_tail` (by its seed-source block's sequence) and a node whose
/// seed source was released are judged at intake; a node seeded inside the
/// window is not. A direct head extension by the top and a good orphan by
/// node #0 are stored marked.
#[test]
fn branch_independent_keys_beyond_node_zero() {
    let (mut bc, b0, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    assert_eq!(receive(&mut bc, &a2), ReceiveBlockOutcome::AcceptedSilently);
    let key = |byte: u8| {
        *Crypto::new([byte; PRIVATE_KEY_SIZE])
            .ok()
            .expect("key")
            .public_key()
            .serialize()
    };
    // Test seeding (white box): node 5 at #0, which is `S_tail`; node 6
    // with its source released; node 7 at #2, inside the window.
    let (b0i, a2i) = (slot(&bc, &b0), slot(&bc, &a2));
    bc.node_info.seed_node(5, &key(0x55), 0, b0i);
    bc.node_info
        .seed_node(6, &key(0x56), 0, SEED_SOURCE_RELEASED);
    bc.node_info.seed_node(7, &key(0x57), 0, a2i);
    // Worth 0, below the larger active tip `a2` (also 0): these intake
    // tests do not reach a chain switch (Story 6.3).
    let side = |creator: u32, signer: u8, salt: u64| {
        resign(&valued(2, b1.view().hash(), 0, salt), creator, 0, signer)
    };
    for (creator, salt) in [(5, 30), (6, 31)] {
        let free = bc.blocks.next_free_index();
        assert_eq!(
            receive(&mut bc, &side(creator, 0x66, salt)),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
            "node {creator}: forged"
        );
        assert_eq!(bc.blocks.next_free_index(), free);
        let good = side(creator, 0x50 + creator as u8, salt + 10);
        assert_eq!(
            receive(&mut bc, &good),
            ReceiveBlockOutcome::AcceptedSilently
        );
        let gi = slot(&bc, &good);
        assert!(
            bc.blocks.get(gi).is_some_and(|e| e.is_signature_verified()),
            "node {creator}: marked"
        );
    }
    let inside = side(7, 0x66, 40);
    assert_eq!(
        receive(&mut bc, &inside),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let ii = slot(&bc, &inside);
    assert!(
        bc.blocks
            .get(ii)
            .is_some_and(|e| !e.is_signature_verified())
    );

    // A direct head extension by the top, node #1 (I-10), and a good orphan
    // by node #0, each marked.
    let a3 = alt(3, a2.view().hash(), 1, 1, 0, 41, false);
    assert_eq!(receive(&mut bc, &a3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, a3.view().hash()));
    let orphan = transfer(9, [0x44; 32], 0, 5);
    assert_eq!(
        receive(&mut bc, &orphan),
        ReceiveBlockOutcome::AcceptedSilently
    );
    for blk in [&a3, &orphan] {
        let idx = slot(&bc, blk);
        assert!(
            bc.blocks
                .get(idx)
                .is_some_and(|e| e.is_signature_verified())
        );
    }
}

/// AC10.10 / FR28 — the two-stage scoring end to end. With `av(u) = 1000`
/// above `av(x) = 0`: an active deviation `d` loses to the late normal block
/// `n` of the top creator; with `n` active first, `d` does not win. The
/// credits `d` carries do not count. With `av(u) = av(x) = 0` the values
/// tie and the FR21 tie-break decides.
#[test]
fn fr28_two_stage_scoring_end_to_end() {
    let setup = |out: u32| {
        let (mut bc, _, b1) = ready_genesis(16);
        let a2 = alt(2, b1.view().hash(), 0, 0, out, 7, true);
        assert_eq!(receive(&mut bc, &a2), ReceiveBlockOutcome::AcceptedSilently);
        (bc, a2)
    };
    let deviation = |a2: &Block| {
        headed(
            3,
            a2.view().hash(),
            0,
            1,
            0,
            1,
            1100,
            votes_for(3, 1, 2, 60),
        )
    };
    let normal = |a2: &Block| alt(3, a2.view().hash(), 1, 3, 0, 61, false);

    let (mut bc, a2) = setup(3);
    let (d, n) = (deviation(&a2), normal(&a2));
    assert_eq!(receive(&mut bc, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        head_of(&bc),
        (3, d.view().hash()),
        "the deviation is active at once"
    );
    assert_eq!(receive(&mut bc, &n), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(v(&n), 1100);
    assert_eq!(
        head_of(&bc),
        (3, n.view().hash()),
        "the late normal block wins: switched (Story 6.3)"
    );
    assert_eq!(status_of(&bc, &d), Some(BlockStatus::Connected));

    let (mut bc, a2) = setup(3);
    let (d, n) = (deviation(&a2), normal(&a2));
    assert_eq!(receive(&mut bc, &n), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(receive(&mut bc, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(status_of(&bc, &d), Some(BlockStatus::Connected));
    assert_eq!(
        head_of(&bc),
        (3, n.view().hash()),
        "the deviation does not overtake"
    );

    // The tie: the all-zero state, node #0 on top; node #1 deviates. Both
    // are worth 0 and carry one transaction, so the hash decides: pinned
    // for each order of the two hashes. The pair comes from two small
    // pools, so neither order hangs on where one block's hash happens to
    // fall (every block is signed, and signing is slow in a debug build).
    let prev = setup(0).1.view().hash();
    let ds: [Block; 4] = core::array::from_fn(|i| {
        headed(
            3,
            prev,
            1,
            NODE_ONE_KEY,
            0,
            0,
            0,
            votes_for(3, 1, 1, 60 + i as u64),
        )
    });
    // Node #0's blocks vote for node #1 (node #1 is unfunded here, and node
    // #0 may not vote for itself, DEC-190): the credit lands after `n`'s own
    // value, its creator's pre-state snapshot, so the tie stands.
    let ns: [Block; 8] = core::array::from_fn(|i| {
        let template = tx_block(3, prev, 0, votes_for(3, 1, 1, 71 + i as u64));
        resign(&template, 0, vote_snapshot(0), 1)
    });
    for n_lower in [true, false] {
        let (mut bc, a2) = setup(0);
        assert_eq!(a2.view().hash(), prev);
        assert_eq!(bc.vote_engine.top_creator(), Some(0));
        let (d, n) = ds
            .iter()
            .flat_map(|d| ns.iter().map(move |n| (d, n)))
            .find(|(d, n)| {
                n.view().len() == d.view().len() && (n.view().hash() < d.view().hash()) == n_lower
            })
            .expect("a same-size deviation and normal block in this order");
        assert_eq!(receive(&mut bc, d), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(receive(&mut bc, n), ReceiveBlockOutcome::AcceptedSilently);
        let winner = if n_lower { n } else { d };
        assert_eq!(
            head_of(&bc),
            (3, winner.view().hash()),
            "n has the lower hash: {n_lower}"
        );
    }
}

/// AC10.11 / AC6 / D6 — Ready intake: a bad creator signature under a
/// branch-independent key is refused before the write, for a fork and for
/// an orphan; a good one is stored marked verified; a key that is not
/// branch-independent (node #1, registered inside the window) is not
/// judged and carries no mark. The header vote form is refused at Tier 1.
#[test]
fn ready_intake_checks_branch_independent_signatures() {
    let (mut bc, _, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    assert_eq!(receive(&mut bc, &a2), ReceiveBlockOutcome::AcceptedSilently);
    let forged_fork = resign(&valued(3, b1.view().hash(), 500, 20), 0, 500, 0x66);
    let forged_orphan = resign(&transfer(9, [0x55; 32], 0, 5), 0, 0, 0x66);
    let bad_form = headed(3, b1.view().hash(), 0, 1, 10, 1, 5, votes_for(3, 0, 1, 21));
    for bad in [&forged_fork, &forged_orphan, &bad_form] {
        let free = bc.blocks.next_free_index();
        assert_eq!(
            receive(&mut bc, bad),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
        );
        assert_eq!(bc.blocks.next_free_index(), free, "nothing stored");
    }
    let good = valued(3, b1.view().hash(), 500, 22);
    assert_eq!(
        receive(&mut bc, &good),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let gi = slot(&bc, &good);
    assert!(bc.blocks.get(gi).is_some_and(|e| e.is_signature_verified()));
    // Node #1 on a branch forked below its registration: its key is not
    // branch-independent, so a bad signature is not judged at intake.
    // Worth 0, below the larger active tip `a2`: no chain switch (Story
    // 6.3), which would refuse it (node #1 is registered in `a2`).
    let unjudged = resign(&valued(2, b1.view().hash(), 0, 23), 1, 0, 0x66);
    assert_eq!(
        receive(&mut bc, &unjudged),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let ui = slot(&bc, &unjudged);
    assert!(
        bc.blocks
            .get(ui)
            .is_some_and(|e| !e.is_signature_verified())
    );
    assert!(!BlockEntry::<TEST_UTXO_BYTES>::new([0; 32], NONE_REF, 1).is_signature_verified());
}

/// AC10.11 / D6 — verify once: a Stored child marked verified is promoted
/// by the continuation without its signature being checked again (here a
/// bad one, so a re-check would delete it); unmarked, it is deleted. The
/// freed slot's next occupant starts unmarked.
#[test]
fn a_verified_block_is_not_verified_again() {
    for marked in [true, false] {
        let (mut bc, _, b1) = ready_genesis(16);
        let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
        let bad3 = resign(
            &alt(3, a2.view().hash(), 1, 1, 0, 8, false),
            1,
            vote_snapshot(1000),
            0x66,
        );
        assert_eq!(
            receive(&mut bc, &bad3),
            ReceiveBlockOutcome::AcceptedSilently
        );
        let bi = slot(&bc, &bad3);
        assert!(
            bc.blocks
                .get(bi)
                .is_some_and(|e| !e.is_signature_verified())
        );
        if marked {
            assert!(bc.blocks.mark_signature_verified(bi));
        }
        assert_eq!(receive(&mut bc, &a2), ReceiveBlockOutcome::AcceptedSilently);
        // Story 8.4 D3 (DEC-456): small stored children wait for the tick.
        release_held(&mut bc);
        if marked {
            assert_eq!(head_of(&bc), (3, bad3.view().hash()), "not re-verified");
        } else {
            assert_eq!(head_of(&bc), (2, a2.view().hash()));
            assert_eq!(status_of(&bc, &bad3), None, "verified, refused, deleted");
            assert_eq!(bc.blocks.next_free_index(), Some(bi));
            let next = resign(&valued(3, [0x66; 32], 0, 24), 1, 0, NODE_ONE_KEY);
            assert_eq!(
                receive(&mut bc, &next),
                ReceiveBlockOutcome::AcceptedSilently
            );
            assert!(
                bc.blocks
                    .get(bi)
                    .is_some_and(|e| !e.is_signature_verified())
            );
        }
    }
}

// ===================================================================
// Story 6.3 — FR23 reversible chain switch
// ===================================================================

/// AC10 / AC11 — `a`'s derived state equals `b`'s for every block `b`
/// holds (matched by sequence and hash, since slots differ): `node_info`,
/// the vote engine, the active value and the window, and per block its
/// status, chain flag and available-UTXO bits, ignoring the one-way
/// signature mark (DEC-157). Every block only `a` holds is off the active
/// chain with no bit set (no phantom bits, 6.11).
pub(super) fn assert_same_projection<S: StorageTrait, T: StorageTrait>(
    a: &Chain16<S>,
    b: &Chain16<T>,
    what: &str,
) {
    // `node_info` per node: seed sources are slots, so they are compared
    // as the blocks they name.
    let source =
        |bc_blocks: &BlockTable<TEST_MAX_BLOCKS, TEST_UTXO_BYTES>, src: Option<u32>| match src {
            Some(idx) if idx != SEED_SOURCE_RELEASED => {
                bc_blocks.get(idx).map(|e| Some((e.sequence(), *e.hash())))
            }
            other => Some(other.map(|_| (u32::MAX, [0u8; 32]))),
        };
    assert_eq!(
        a.node_info.max_known_node_id(),
        b.node_info.max_known_node_id(),
        "{what}: watermark"
    );
    for node in 0..16u32 {
        assert_eq!(
            a.node_info.balance_of(node),
            b.node_info.balance_of(node),
            "{what}: balance {node}"
        );
        assert_eq!(
            a.node_info.public_key_of(node),
            b.node_info.public_key_of(node),
            "{what}: key {node}"
        );
        assert_eq!(
            source(&a.blocks, a.node_info.seed_source_of(node)),
            source(&b.blocks, b.node_info.seed_source_of(node)),
            "{what}: seed source {node}"
        );
    }
    assert!(a.vote_engine == b.vote_engine, "{what}: votes");
    assert_eq!(
        a.active_branch_value, b.active_branch_value,
        "{what}: value"
    );
    let hash_of = |bc_blocks: &BlockTable<TEST_MAX_BLOCKS, TEST_UTXO_BYTES>, idx: u32| {
        bc_blocks.get(idx).map(|e| *e.hash())
    };
    assert_eq!(
        hash_of(&a.blocks, a.active_chain_head_idx),
        hash_of(&b.blocks, b.active_chain_head_idx),
        "{what}: head"
    );
    assert_eq!(
        hash_of(&a.blocks, a.snake_chain_tail_idx),
        hash_of(&b.blocks, b.snake_chain_tail_idx),
        "{what}: tail"
    );
    // `chain_heads`, by head block: every entry `b` holds is in `a` with
    // the same connection, the same anchor block and — for a Connected
    // side head — the same value (FR19 event (iii), no demotion, FR21
    // (iv)). An entry only `a` holds names a side head off the chain. The
    // active head's own entry is skipped: it carries no value (DEC-144),
    // and it exists only while the head has no side child.
    type Entry = Option<((u32, [u8; 32]), bool, Option<[u8; 32]>, Option<u64>)>;
    let entries = |bc_blocks: &BlockTable<TEST_MAX_BLOCKS, TEST_UTXO_BYTES>,
                   heads: &ChainHeadsTable<4>| {
        let mut out: [Entry; 4] = [None; 4];
        for (slot, (head, anchor)) in heads.occupied_heads().enumerate() {
            let entry = bc_blocks.get(head).expect("an entry names a block");
            if entry.status() == BlockStatus::Active {
                continue;
            }
            let connected = (0..4).any(|s| heads.connected_head_at(s) == Some(head));
            let value = if entry.status() == BlockStatus::Connected {
                heads.branch_value_of(head)
            } else {
                None
            };
            out[slot] = Some((
                (entry.sequence(), *entry.hash()),
                connected,
                bc_blocks.get(anchor).map(|e| *e.hash()),
                value,
            ));
        }
        out
    };
    let (ha, hb) = (
        entries(&a.blocks, &a.chain_heads),
        entries(&b.blocks, &b.chain_heads),
    );
    for eb in hb.iter().flatten() {
        assert!(
            ha.iter().flatten().any(|ea| ea == eb),
            "{what}: chain_heads entry #{} missing or different",
            (eb.0).0
        );
    }
    for ea in ha.iter().flatten() {
        if !hb.iter().flatten().any(|eb| eb.0 == ea.0) {
            let ((seq, hash), ..) = *ea;
            assert!(
                a.blocks
                    .find(seq, &hash)
                    .and_then(|i| a.blocks.get(i))
                    .is_some_and(|e| !e.is_on_active_chain()),
                "{what}: an extra entry #{seq} names a side head"
            );
        }
    }
    let mut matched = [false; 16];
    for idx in 0..16u32 {
        let Some(eb) = b.blocks.get(idx) else {
            continue;
        };
        let ai = a
            .blocks
            .find(eb.sequence(), eb.hash())
            .unwrap_or_else(|| panic!("{what}: #{} missing", eb.sequence()));
        matched[ai as usize] = true;
        let ea = a.blocks.get(ai).expect("found");
        assert_eq!(
            ea.status(),
            eb.status(),
            "{what}: status of #{}",
            eb.sequence()
        );
        assert_eq!(
            ea.is_on_active_chain(),
            eb.is_on_active_chain(),
            "{what}: flag of #{}",
            eb.sequence()
        );
        for bit in 0..TEST_UTXO_BYTES * 8 {
            assert_eq!(
                a.blocks.utxo_available(ai, bit),
                b.blocks.utxo_available(idx, bit),
                "{what}: bit {bit} of #{}",
                eb.sequence()
            );
        }
    }
    for idx in 0..16u32 {
        if let Some(ea) = a.blocks.get(idx)
            && !matched[idx as usize]
        {
            assert!(
                !ea.is_on_active_chain(),
                "{what}: extra #{} off chain",
                ea.sequence()
            );
            assert_eq!(
                a.blocks.has_available_utxo(idx),
                Some(false),
                "{what}: extra #{} holds no bit",
                ea.sequence()
            );
        }
    }
}

/// Story 6.12: [`zero_tip_chain`] on a [`FaultyStorage`] node, disarmed.
fn faulty_zero_tip_chain() -> (Chain16<FaultyStorage>, Block, Block, Block) {
    let (mut bc, b1) = faulty_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let a3 = zero_tip(&a2);
    for blk in [&a2, &a3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    (bc, b1, a2, a3)
}

/// Story 6.12 (FR70): node #0's block at #3 on `a2`, worth 0 (node #0
/// created `a2`), voting for node #1 — a deviation, since `a2` made node #1
/// the top (I-10, [`zero_deviation`]). As the active tip in place of node
/// #1's `a3`, it makes node #1's blocks at #3 honest (different-creator)
/// forks that outrank it by value at depth 1 — a sibling by `a3`'s own
/// creator would be an FR70 twin, which FR22 holds.
fn zero_tip(a2: &Block) -> Block {
    zero_deviation(&alt(3, a2.view().hash(), 0, 0, 1, 8, false))
}

/// Story 6.12: [`two_creator_chain`] with [`zero_tip`] as the tip `z3`.
pub(super) fn zero_tip_chain() -> (TestChain, Block, Block, Block) {
    let (mut bc, _, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let z3 = zero_tip(&a2);
    for blk in [&a2, &z3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(bc.active_branch_value, 0);
    (bc, b1, a2, z3)
}

/// Story 6.12: [`zero_tip_chain`] on a [`FailingReadStorage`] node, unarmed.
fn failing_zero_tip_chain() -> (Chain16<FailingReadStorage>, Block, Block, Block) {
    let (mut bc, b1) = failing_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let z3 = zero_tip(&a2);
    for blk in [&a2, &z3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    (bc, b1, a2, z3)
}

/// Story 8.2 (I-10): an honest depth-two fork. `a2` (node #0's) registers
/// node #1 with no credit, so both hold 0 and node #0 tops the order at #3
/// by its lower id. Node #1's deviation `d3` (two transactions, worth 0) and
/// node #0's normal-form `g3` (one, worth 0, crediting node #1) tie on value,
/// and the larger `d3` outranks (FR22 D4); `g4`, node #1's — the top once
/// `g3` credited it — is worth `I(1000)`, so `g3`, `g4` outranks `d3`.
/// Neither node #1 block needs funds: node #0 casts every vote. Under I-10
/// a branch that loses at the fork and wins one block later is honest only
/// on such a vote tie or through approval evidence ([`evidence_fork`]); the
/// tests whose switch must be honest use the latter (Story 8.2 review D6),
/// [`fr22_an_honest_tie_switches_once_the_loser_outranks`] this one. Returns
/// `a2`, `d3`, `g3` and `g4`.
pub(super) fn tie_fork(salt: u64) -> (Block, Block, Block, Block) {
    let (_, _, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 0, salt, true);
    let d3 = reheader(
        &tx_block(3, a2.view().hash(), 0, votes_for(3, 1, 2, salt + 1)),
        1,
        0,
        0,
        0,
        NODE_ONE_KEY,
    );
    let g3 = alt(3, a2.view().hash(), 0, 0, 1, salt + 2, false);
    let g4 = alt(4, g3.view().hash(), 1, 1, 0, salt + 3, false);
    assert!(g3.view().len() < d3.view().len());
    (a2, d3, g3, g4)
}

/// Story 8.2 review D6 (b): an honest depth-2 switch through approval
/// evidence. On Story 6.4's chain ([`support_chain`]) node #1, the top at
/// #5, creates the normal `n6`; proposer 4 deviates beside it (`d6`, worth
/// its own snapshot, below `n6`: a deviation is never worth more, DEC-156),
/// collects two supports and builds its evidence `e7` on `d6`, worth its
/// supporters' vote sum, so the branch `d6`, `e7` outranks `n6`. Returns
/// node #0's builder `g` at #5 (the observer, which has seen none of them),
/// Story 6.4's blocks, `n6`, `d6` and `e7`.
fn evidence_fork() -> (SupportChain, [Block; 6], Block, Block, Block) {
    let (g, mut l, blocks, d6, d_idx) = proposer_chain(4);
    assert_eq!(g.vote_engine.top_creator(), Some(1));
    let n6 = normal_after(&g, &blocks[5], 1, 60);
    accumulate(&mut l, &d6, d_idx, 2);
    let e7 = l.build_evidence_block(d_idx).expect("the evidence");
    assert!(v(&d6) < v(&n6), "the deviation is below the normal block");
    assert!(
        v(&d6) + block_value::<16>(&e7.view()) > v(&n6),
        "the evidence lifts it"
    );
    (g, blocks, n6, d6, e7)
}

/// [`tie_fork`]'s genesis node with `a2` and `d3` received: `d3` is the
/// active tip, worth 0.
fn tie_fork_chain(salt: u64) -> (TestChain, Block, Block, Block, Block) {
    let (mut bc, _, _) = ready_genesis(16);
    let (a2, d3, g3, g4) = tie_fork(salt);
    for blk in [&a2, &d3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (3, d3.view().hash()));
    (bc, a2, d3, g3, g4)
}

/// Story 6.12 (FR70): [`full_w6_genesis`] whose `b3` registers node #1
/// (node #0's block; #2 is a clean slot, Story 6.7 D8). `b3`'s funding
/// credits node #1, the top at #4 (I-10, Story 8.2): `b4` is node #1's, its
/// node-#0 transfer voting for its creator; `b5` is node #0's (node #0 tops
/// the order again), voting for node #1, so node #1 is the top at #6 and its
/// block there is an honest fork beside node #0's deviation. Returns `b3`
/// and `b5`.
pub(super) fn full_w6_genesis_with_node_one() -> (Chain16<W6Storage>, Block, Block) {
    let (mut bc, _, b3) = w6_node_one_prefix();
    // Node #0's transfers vote for node #1, which `b3` registered (node #0
    // may not vote for itself then, DEC-190).
    let b4 = real_on(
        &bc,
        &transfer_vote(4, b3.view().hash(), 0, 9, 1),
        1,
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &b4), ReceiveBlockOutcome::AcceptedSilently);
    let b5 = real_on(&bc, &transfer_vote(5, b4.view().hash(), 0, 10, 1), 0, 1);
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(bc.active_snake_chain_window(), Ok((0, 5)));
    assert_eq!(bc.vote_engine.top_creator(), Some(1));
    (bc, b3, b5)
}

/// [`full_w6_genesis_with_node_one`]'s prefix whose `b4` is node #0's
/// deviation from the top node #1 (I-10, Story 8.2), worth 0, the head: a
/// branch of node #1's from `b3` is an honest fork beside it that outranks
/// it. Returns `b3` and `b4`. (Story 9.2: `b4`'s run holds no block above
/// it — its first position #5 is a clean slot owing nothing, where only its
/// evidence may sit (DEC-484), and the two-node chain has no supporter for
/// one — so the run block `b5` the DEC-484 seam admitted is gone.)
pub(super) fn w6_node_one_deviation() -> (Chain16<W6Storage>, Block, Block) {
    let (mut bc, _, b3) = w6_node_one_prefix();
    let b4 = deviation_on(&bc, &transfer_vote(4, b3.view().hash(), 0, 9, 1), 0);
    assert_eq!(receive(&mut bc, &b4), ReceiveBlockOutcome::AcceptedSilently);
    assert!(crate::api::evidence::is_clean_slot(
        5,
        bc.verification_horizon()
    ));
    let b5 = transfer_vote(5, b4.view().hash(), 0, 10, 1);
    assert_eq!(
        receive(&mut bc, &b5),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
        "a run block at a position owing nothing"
    );
    assert_eq!(bc.active_snake_chain_window(), Ok((0, 4)));
    (bc, b3, b4)
}

/// The prefix of [`full_w6_genesis_with_node_one`]: `#0, #1, b2, b3`, the
/// head at `b3`. Returns `b2` and `b3`.
pub(super) fn w6_node_one_prefix() -> (Chain16<W6Storage>, Block, Block) {
    let (mut bc, _, b1) = ready_genesis_w6();
    let b2 = transfer(2, b1.view().hash(), 0, 7);
    // `b3` registers node #1 and funds it, so node #1 can cast the votes for
    // node #0 (node #0 may not vote for itself once node #1 exists, DEC-190).
    let reg = registration_tx(2, 0, 1, NODE_ONE_KEY);
    let funding = transfer_tx(3, 1, NODE_ONE_FUNDS);
    let b3 = tx_block(3, b2.view().hash(), 0, |b| {
        b.add_registration(&reg).ok().expect("add registration");
        b.add_node_transfer(&funding).ok().expect("add funding");
    });
    for block in [&b2, &b3] {
        assert_eq!(
            receive(&mut bc, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    (bc, b2, b3)
}

/// Story 6.12: the canonical balance block by node #0 (worth 0) at `seq`
/// on `prev` from `state` ([`balance_snapshot`]).
pub(super) fn seeding_balance_block<S: StorageTrait>(
    state: &Chain16<S>,
    seq: u32,
    prev: [u8; 32],
) -> Block {
    balance_snapshot(state, seq, prev)
}

/// The prefix `a2`, `c3` below a fork at #4, for the tests whose fork
/// carries a block that is not clean: #3 is the clean slot (DEC-502,
/// `s ≡ K − 1 (mod K)`, `K = clean_slot_spacing(TEST_H)` = 4), so the fork
/// moves up past it. `a2` (node #0's) registers node #1 unfunded, so node #0
/// tops the order at #3; `c3`, node #0's transfer there, funds node #1 and
/// votes for it. Node #1 tops the order at #4 at `I(1000)` and node #0 holds
/// 0 — the vote state `alt(2, …, 1, …, true)` gives at #3.
fn slot_prefix_node_one_top(b1: &Block) -> (Block, Block) {
    let a2 = alt(2, b1.view().hash(), 0, 0, 0, 7, true);
    let c3 = transfer(3, a2.view().hash(), 1, NODE_ONE_FUNDS);
    (a2, c3)
}

/// [`slot_prefix_node_one_top`] with node #0 on top: `a2` registers and
/// funds node #1 and votes for it; `c3` is node #1's block on the clean slot
/// #3 (worth `I(1000)`), node #0's vote for node #1 in it wiped by the
/// creator reset. Both hold 0 at #4 and node #0 tops the order by its lower
/// id — the vote state [`tie_fork`]'s `a2` gives at #3.
fn slot_prefix_node_zero_top(b1: &Block, salt: u64) -> (Block, Block) {
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, salt, true);
    let c3 = alt(3, a2.view().hash(), 1, 1, 0, salt + 1, false);
    (a2, c3)
}

/// `s3`: node #1's block at #3 on `a2`, worth 1100, larger than `a3` (three
/// credits for node #0). Beside node #0's [`zero_tip`] it is an honest fork
/// that wins by value (Story 6.12); beside node #1's `a3` it would be a
/// twin (FR70).
fn heavier_sibling(a2: &Block) -> Block {
    alt(3, a2.view().hash(), 1, 1, 3, 40, false)
}

/// AC11.1 / AC10 — depth 1 and depth 2: the switch lands on the state a
/// fresh node derives on the new chain alone; the abandoned blocks are
/// Connected, off the chain, with no bit; the old head keeps the old
/// active value; the replayed blocks carry the signature mark. Both forks
/// are honest (Story 6.12, FR70): node #1's `s3` beside node #0's `z3`,
/// and proposer 4's deviation `d6` lifted by its evidence `e7` beside the
/// top's `n6` ([`evidence_fork`], Story 8.2 review D6).
#[test]
fn fr23_switch_matches_a_fresh_node_on_the_new_chain() {
    let (mut bc, _, a2, a3) = zero_tip_chain();
    let s3 = heavier_sibling(&a2);
    assert_eq!(receive(&mut bc, &s3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, s3.view().hash()));
    assert_eq!(status_of(&bc, &a3), Some(BlockStatus::Connected));
    assert_eq!(bc.chain_heads.branch_value_of(slot(&bc, &a3)), Some(0));
    assert!(
        bc.blocks
            .get(slot(&bc, &s3))
            .is_some_and(|e| e.is_signature_verified())
    );
    let (mut fresh, _, b1) = ready_genesis(16);
    for blk in [&a2, &s3] {
        assert_eq!(
            receive(&mut fresh, blk),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_same_projection(&bc, &fresh, "depth 1");
    let _ = b1; // the fresh node's own genesis

    // Depth 2: `d6` stays below the active `n6`; `e7` makes it win.
    let (mut bc, blocks, n6, d6, e7) = evidence_fork();
    for blk in [&n6, &d6, &e7] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (7, e7.view().hash()));
    assert_eq!(status_of(&bc, &n6), Some(BlockStatus::Connected));
    assert!(
        [&d6, &e7].iter().all(|blk| bc
            .blocks
            .get(slot(&bc, blk))
            .is_some_and(|e| e.is_signature_verified())),
        "the replayed blocks carry the mark"
    );
    let mut fresh = local_node(3, local_storage(3));
    for blk in [&blocks[1], &blocks[0]]
        .into_iter()
        .chain(&blocks[2..])
        .chain([&d6, &e7])
    {
        assert_eq!(
            receive(&mut fresh, blk),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(head_of(&fresh), (7, e7.view().hash()));
    assert_same_projection(&bc, &fresh, "depth 2");
}

/// AC2 — the committed-block undo is the exact inverse of the per-block
/// step, for every block kind: applied as a head extension and undone,
/// the node equals a replica that never saw the block; genesis #1 undone and
/// re-applied equals itself.
/// `bc`'s slot of the block `replica`'s window tail names.
fn replica_tail<S: StorageTrait, T: StorageTrait>(bc: &Chain16<S>, replica: &Chain16<T>) -> u32 {
    let tail = replica
        .blocks
        .get(replica.snake_chain_tail_idx)
        .expect("a tail");
    bc.blocks
        .find(tail.sequence(), tail.hash())
        .expect("the same tail block")
}

#[test]
fn fr23_undo_inverts_every_block_kind() {
    // Two W6 nodes in one frame (the balance case): a roomy stack.
    roomy(undo_inverts_every_block_kind);
}

fn undo_inverts_every_block_kind() {
    fn check<S: StorageTrait, T: StorageTrait>(
        mut bc: Chain16<S>,
        replica: &Chain16<T>,
        block: &Block,
        what: &str,
    ) {
        assert_eq!(
            receive(&mut bc, block),
            ReceiveBlockOutcome::AcceptedSilently,
            "{what}"
        );
        assert_eq!(head_of(&bc).1, block.view().hash(), "{what}: applied");
        let idx = bc.active_chain_head_idx;
        assert_eq!(bc.undo_active_head(), Ok(()), "{what}: undone");
        // The window tail is not the step's: an extension that drops a block
        // (the balance case) advanced it, and the switch tracks the tail
        // itself (its virtual tail), not the undo. Restored here so the
        // comparison is the step's.
        bc.snake_chain_tail_idx = replica_tail(&bc, replica);
        assert_eq!(
            bc.blocks.get(idx).map(|e| e.status()),
            Some(BlockStatus::Connected)
        );
        assert_same_projection(&bc, replica, what);
    }
    // A registration (node #0's `a2`).
    let (bc, _, b1) = ready_genesis(16);
    let (replica, _, _) = ready_genesis(16);
    check(
        bc,
        &replica,
        &alt(2, b1.view().hash(), 0, 0, 1, 7, true),
        "registration",
    );
    // A transfer crediting its creator a fee (node #1's `a3`).
    let (bc, _, a2, _) = {
        let (mut bc, _, b1) = ready_genesis(16);
        let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
        assert_eq!(receive(&mut bc, &a2), ReceiveBlockOutcome::AcceptedSilently);
        (bc, (), a2, ())
    };
    let replica = {
        let (mut replica, _, _) = ready_genesis(16);
        assert_eq!(
            receive(&mut replica, &a2),
            ReceiveBlockOutcome::AcceptedSilently
        );
        replica
    };
    check(
        bc,
        &replica,
        &alt(3, a2.view().hash(), 1, 1, 2, 8, false),
        "creator credit",
    );
    // A balance block — node #0's canonical replay at #6 on `W = 6`, owed
    // since #6 drops #0, node #0's seed source (a balance block below `W` is
    // invalid, DEC-519): undone, node #0's seed source moves back to #0.
    let (bc, b5) = full_w6_genesis();
    let (replica, _) = full_w6_genesis();
    let snapshot = snapshot_block(&bc, 6, b5.view().hash());
    check(bc, &replica, &snapshot, "balance");
    // A deviation (node #0 on node #1's top rank, fr28's `d`).
    let setup = || {
        let (mut bc, _, b1) = ready_genesis(16);
        let a2 = alt(2, b1.view().hash(), 0, 0, 3, 7, true);
        assert_eq!(receive(&mut bc, &a2), ReceiveBlockOutcome::AcceptedSilently);
        (bc, a2)
    };
    let ((bc, a2), (replica, _)) = (setup(), setup());
    let d = headed(
        3,
        a2.view().hash(),
        0,
        1,
        0,
        1,
        1100,
        votes_for(3, 1, 2, 60),
    );
    check(bc, &replica, &d, "deviation");
    // A complex block spending a UTXO into two outputs.
    let (bc, mint) = faulty_utxo_genesis();
    let (replica, _) = faulty_utxo_genesis();
    let tx = utxo_tx(5, &[(4, 0, 60 + CX_FEE)], None, &[Ok(30), Ok(30)]);
    // By the top, node #1 (the mint credited it, I-10).
    let utxo = by_top(&bc, &complex_tx_block(5, mint.view().hash(), 0, 0, &[&tx]));
    check(bc, &replica, &utxo, "utxo");
    // A complex block paying its creator a fee (60 in, 50 out).
    let (bc, mint) = faulty_utxo_genesis();
    let (replica, _) = faulty_utxo_genesis();
    let tx = utxo_tx(5, &[(4, 0, 60 + CX_FEE)], None, &[Ok(50)]);
    let fee = by_top(&bc, &complex_tx_block(5, mint.view().hash(), 0, 0, &[&tx]));
    check(bc, &replica, &fee, "utxo fee");

    // Genesis #1: undone, then re-applied by the same step.
    let (mut bc, _, b1) = ready_genesis(16);
    let (replica, _, _) = ready_genesis(16);
    let idx = slot(&bc, &b1);
    assert_eq!(bc.undo_active_head(), Ok(()));
    let tail = bc.snake_chain_tail_idx;
    match bc.apply_stored_child(idx, tail) {
        ChildStep::Applied {
            advance: None,
            value,
            creator,
            ..
        } => bc.promote_replayed(idx, value, creator),
        _ => panic!("genesis #1 re-applies"),
    }
    assert_same_projection(&bc, &replica, "genesis #1");
}

/// AC11.3 / FR39 — the replay resolves UTXO references against the chain
/// it builds: a shared output the abandoned branch spent is spendable on
/// the new one, and the abandoned branch's outputs leave no bit; an
/// output that exists only on the abandoned branch is unresolvable, so
/// the block spending it is refused, the original chain restored and the
/// block deleted.
#[test]
fn fr23_replay_resolves_utxo_against_the_new_chain() {
    // `o5`: node #0 spends (4, 0) into one output, a deviation from the top
    // node #1 (I-10), worth 0. Node #1's blocks at #5 are honest forks of it
    // (Story 6.12, FR70).
    let spend = |outputs: &[Result<u64, (u32, u64)>]| {
        let tx = utxo_tx(5, &[(4, 0, 60 + CX_FEE)], None, outputs);
        move |mint: &Block| complex_tx_block(5, mint.view().hash(), 0, 0, &[&tx])
    };
    let (mut bc, mint) = faulty_utxo_genesis();
    let o5 = deviation_on(&bc, &spend(&[Ok(60)])(&mint), 0);
    assert_eq!(receive(&mut bc, &o5), ReceiveBlockOutcome::AcceptedSilently);
    let (mi, oi) = (slot(&bc, &mint), slot(&bc, &o5));
    assert_eq!(bc.blocks.utxo_available(mi, 0), Some(false));
    assert_eq!(bc.blocks.utxo_available(oi, 0), Some(true));
    // `n5`, node #1's, spends the same (4, 0) into two outputs: worth 1100.
    let n5 = resign(
        &spend(&[Ok(30), Ok(30)])(&mint),
        1,
        vote_snapshot(1000),
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &n5), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (5, n5.view().hash()));
    let ni = slot(&bc, &n5);
    assert_eq!(bc.blocks.utxo_available(mi, 0), Some(false), "spent by n5");
    assert_eq!(bc.blocks.utxo_available(mi, 1), Some(true));
    assert_eq!(
        bc.blocks.has_available_utxo(oi),
        Some(false),
        "o5 holds no bit"
    );
    assert_eq!(bc.blocks.utxo_available(ni, 0), Some(true));
    assert_eq!(bc.blocks.utxo_available(ni, 1), Some(true));

    // An output only the abandoned branch holds ([`tie_fork`]'s shape, Story
    // 8.2, above the clean slot #3, [`slot_prefix_node_zero_top`]): node #1's
    // deviation `o4` mints (4, 0); node #0's `x4` beside it holds no output
    // and ties its value 0 as the smaller tip; `x5`, node #1's (credited by
    // `x4`), spends (4, 0), so `x4`, `x5` outranks only with a reference the
    // new branch cannot resolve.
    let (_, _, b1) = ready_genesis(16);
    let (a2, c3) = slot_prefix_node_zero_top(&b1, 80);
    let mint_tx = utxo_tx_vote(1, 4, &[], Some((0, 60 + 2 * CX_FEE)), &[Ok(60 + CX_FEE)]);
    let o4 = reheader(
        &tx_block(4, c3.view().hash(), 0, |b| {
            b.add_complex_transaction(&mint_tx).ok().expect("mint");
            votes_for(4, 1, 1, 81)(b);
        }),
        1,
        0,
        0,
        0,
        NODE_ONE_KEY,
    );
    let x4 = alt(4, c3.view().hash(), 0, 0, 1, 82, false);
    assert!(x4.view().len() < o4.view().len());
    let tx = utxo_tx(5, &[(4, 0, 60 + CX_FEE)], None, &[Ok(60)]);
    let x5 = resign(
        &complex_tx_block(5, x4.view().hash(), 0, 0, &[&tx]),
        1,
        vote_snapshot(1000),
        NODE_ONE_KEY,
    );
    let (mut bc, _, _) = ready_genesis(16);
    let (mut replica, _, _) = ready_genesis(16);
    for node in [&mut bc, &mut replica] {
        for blk in [&a2, &c3, &o4] {
            assert_eq!(receive(node, blk), ReceiveBlockOutcome::AcceptedSilently);
        }
    }
    for blk in [&x5, &x4] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (4, o4.view().hash()), "restored");
    assert_eq!(status_of(&bc, &x5), None, "refused and deleted");
    assert_eq!(status_of(&bc, &x4), Some(BlockStatus::Connected));
    assert_eq!(
        bc.chain_heads.branch_value_of(slot(&bc, &x4)),
        Some(brute_value(&bc, slot(&bc, &x4)))
    );
    assert_same_projection(&bc, &replica, "restored after a bad reference");
}

/// AC11.4 / D4; Story 9.3 — switching over a balance block restores each
/// listed owner's previous seed source. On `W = 6` with node #1 (registered
/// by `b3`), #6 drops #0, node #0's seed source, so both blocks at #6 are
/// the canonical balance replay listing nodes #0 and #1 (a balance block
/// below `W` is invalid, DEC-519): node #0's deviation `s6` beside the top
/// node #1 (worth 0), and node #1's normal `n6`, an honest fork (Story 6.12,
/// FR70) that wins by value. The switch undoes `s6` — the backward scan
/// restores node #0's source #0 and node #1's `b3` — and applies `n6`,
/// which moves both onto it; a fresh node on the same blocks agrees. A node
/// no block names is released.
#[test]
fn fr23_seed_sources_are_restored_by_the_backward_scan() {
    let (mut bc, b3, b5) = full_w6_genesis_with_node_one();
    let b0i = bc.node_info.seed_source_of(0).expect("node #0 seeded");
    let b3i = slot(&bc, &b3);
    assert_eq!(bc.node_info.seed_source_of(1), Some(b3i));
    let replay = seeding_balance_block(&bc, 6, b5.view().hash());
    let s6 = deviation_on(&bc, &replay, 0);
    let n6 = real_on(&bc, &replay, 1, NODE_ONE_KEY);
    assert_eq!(receive(&mut bc, &s6), ReceiveBlockOutcome::AcceptedSilently);
    let s6i = slot(&bc, &s6);
    assert_eq!(bc.node_info.seed_source_of(0), Some(s6i));
    assert_eq!(bc.node_info.seed_source_of(1), Some(s6i));
    assert_eq!(receive(&mut bc, &n6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (6, n6.view().hash()));
    let n6i = slot(&bc, &n6);
    assert_eq!(bc.node_info.seed_source_of(0), Some(n6i));
    assert_eq!(bc.node_info.seed_source_of(1), Some(n6i));
    // What the undo of `n6` would restore: the scan from its parent.
    let mut out = [NONE_REF; 2];
    assert_eq!(
        bc.previous_seed_sources(slot(&bc, &b5), &[0, 1], &mut out),
        Ok(())
    );
    assert_eq!(out, [b0i, b3i], "below n6: #0 and b3");
    let (mut fresh, _, _) = full_w6_genesis_with_node_one();
    assert_eq!(
        receive(&mut fresh, &n6),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_same_projection(&bc, &fresh, "seed sources");
    // No block below names node 9: released.
    let mut out = [NONE_REF];
    assert_eq!(
        bc.previous_seed_sources(bc.active_chain_head_idx, &[9], &mut out),
        Ok(())
    );
    assert_eq!(out, [SEED_SOURCE_RELEASED]);
}

/// AC11.5 / DEC-147 — registration-key uniqueness on the new branch: a key
/// the shared chain registered is refused at the replay; a key only the
/// abandoned branch registered is free. Both forks are honest (Story 6.12,
/// FR70): node #1's blocks at #4 beside node #0's. A registration is not
/// clean, so the forks sit above the clean slot #3 (DEC-502,
/// [`slot_prefix_node_one_top`]).
#[test]
fn fr23_replay_checks_key_uniqueness_on_the_new_branch() {
    // Node #0's `z4` beside the top node #1: a deviation, worth 0 (the
    // shape of [`zero_tip`]).
    let chain = || {
        let (mut bc, _, b1) = ready_genesis(16);
        let (a2, c3) = slot_prefix_node_one_top(&b1);
        let z4 = zero_deviation(&alt(4, c3.view().hash(), 0, 0, 1, 8, false));
        for blk in [&a2, &c3, &z4] {
            assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
        }
        (bc, c3, z4)
    };
    let ((mut bc, c3, z4), (replica, _, _)) = (chain(), chain());
    let dup = resign(
        &tx_block(4, c3.view().hash(), 0, |b| {
            b.add_registration(&registration_tx(3, 0, 2, NODE_ONE_KEY))
                .ok()
                .expect("add registration");
        }),
        1,
        vote_snapshot(1000),
        NODE_ONE_KEY,
    );
    assert!(dup.view().len() > z4.view().len());
    assert_eq!(
        receive(&mut bc, &dup),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(
        status_of(&bc, &dup),
        None,
        "a duplicate key on its own branch"
    );
    assert_same_projection(&bc, &replica, "duplicate key");

    // The abandoned branch's node #0 block `k4` registers node #2 with a
    // key; node #1's sibling `n4` registers it with the same key.
    let (mut bc, _, b1) = ready_genesis(16);
    let (a2, c3) = slot_prefix_node_one_top(&b1);
    let registering = |salt: u64| {
        move |b: &mut BlockBuilder| {
            b.add_registration(&registration_tx(3, 0, 2, key_of(2)))
                .ok()
                .expect("add registration");
            votes_by(4, 1, 0, 1, salt)(b);
        }
    };
    // Node #0's, beside the top node #1: a deviation (I-10, Story 8.2).
    let k4 = zero_deviation(&tx_block(4, c3.view().hash(), 0, registering(99)));
    for blk in [&a2, &c3, &k4] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    let n4 = resign(
        &tx_block(4, c3.view().hash(), 0, registering(98)),
        1,
        vote_snapshot(1000),
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &n4), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        head_of(&bc),
        (4, n4.view().hash()),
        "the abandoned key is free"
    );
}

/// AC11.6 / AC6 — exact evidence at the first, a middle and the last new
/// block: the original chain is restored exactly, the offender goes with
/// its descendants, and the entry retargeted onto its parent carries the
/// parent's value. The new branch is an honest fork (Story 6.12, FR70):
/// node #0's `g3` beside node #1's `d3` ([`tie_fork`]). Its valid rest `g3`
/// ties `d3` on value and loses on size, so the restored chain stays; the
/// rest `g3`, `g4` wins, and the retry (DEC-574) ends on it, equal to a node
/// that never saw the offender.
#[test]
fn fr23_evidence_restores_and_deletes_the_offender() {
    for bad in 0..3 {
        let (mut bc, _, d3, g3, g4) = tie_fork_chain(50);
        let (mut replica, _, _, _, _) = tie_fork_chain(50);
        let forge = |i: usize, block: Block, creator: u32, key: u8| {
            if i == bad {
                resign(&block, creator, block.view().consumed_votes() + 7, key)
            } else {
                block
            }
        };
        let x3 = forge(0, g3, 0, 1);
        let x4 = if bad == 0 {
            alt(4, x3.view().hash(), 1, 1, 0, 53, false)
        } else {
            forge(1, g4, 1, NODE_ONE_KEY)
        };
        let x5 = forge(2, alt(5, x4.view().hash(), 0, 1, 1, 54, false), 0, 1);
        let blocks = [&x3, &x4, &x5];
        for blk in [&x5, &x4, &x3] {
            assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
        }
        let kept = if bad == 2 {
            for blk in [&x3, &x4] {
                assert_eq!(
                    receive(&mut replica, blk),
                    ReceiveBlockOutcome::AcceptedSilently
                );
            }
            BlockStatus::Active
        } else {
            BlockStatus::Connected
        };
        let head = if bad == 2 { &x4 } else { &d3 };
        assert_eq!(
            head_of(&bc),
            (head.view().sequence(), head.view().hash()),
            "bad #{}",
            bad + 3
        );
        for (i, blk) in blocks.iter().enumerate() {
            if i >= bad {
                assert_eq!(status_of(&bc, blk), None, "bad #{}: deleted", bad + 3);
            } else {
                assert_eq!(status_of(&bc, blk), Some(kept));
            }
        }
        if bad == 1 {
            let pi = slot(&bc, blocks[bad - 1]);
            assert_eq!(
                bc.chain_heads.branch_value_of(pi),
                Some(brute_value(&bc, pi)),
                "bad #{}: the retarget's value",
                bad + 3
            );
        }
        assert_same_projection(&bc, &replica, "after evidence");
    }
}

/// AC11.6 / AC6 — local failures restore with no deletion: a read in the
/// backward walk, in the forward replay (a UTXO output below the common
/// ancestor) and in the seed-source scan. The candidate switches at its
/// next trigger. A save never happens: the switch writes nothing. Every
/// fork is honest (Story 6.12, FR70): node #1's block beside node #0's tip.
#[test]
fn fr23_local_failures_keep_the_candidate() {
    // Backward walk: `z3` reads once (`s3`'s FORK valuation), then fails
    // for the undo (no FR70 hold reads it since Story 8.7, DEC-503).
    let (mut bc, _, a2, z3) = failing_zero_tip_chain();
    let s3 = alt(3, a2.view().hash(), 1, 1, 0, 8, false);
    bc.storage.failing_slot = slot(&bc, &z3);
    bc.storage.reads_left.set(1);
    logging::listen();
    assert_eq!(receive(&mut bc, &s3), ReceiveBlockOutcome::AcceptedSilently);
    logging::said(
        &["switch-end"],
        &[std::format!(
            "WARN switch-end from={} to={} ancestor={} undone=0 applied=0 result=abandoned \
             cause=storage-read",
            logging::name(&z3),
            logging::name(&s3),
            logging::name(&a2)
        )],
    );
    assert_eq!(head_of(&bc), (3, z3.view().hash()));
    assert_eq!(status_of(&bc, &s3), Some(BlockStatus::Connected), "kept");
    assert_eq!(bc.storage.attempts.get(), 2, "valued, then the undo failed");
    bc.storage.failing_slot = NONE_REF;
    let si = slot(&bc, &s3);
    assert_eq!(
        bc.switch_toward(si),
        SwitchOutcome::Switched,
        "at the next try"
    );
    assert_eq!(head_of(&bc), (3, s3.view().hash()));

    // No durable write (AC7): `s3`'s switch is kept once (the switch cannot
    // read it back: a local fault, which keeps it), then runs with every
    // save failing.
    let (mut bc, _, a2, z3) = faulty_zero_tip_chain();
    let s3 = alt(3, a2.view().hash(), 1, 1, 0, 8, false);
    bc.storage.failing_read_slot = bc.blocks.next_free_index().expect("a free slot");
    assert_eq!(receive(&mut bc, &s3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, z3.view().hash()), "kept");
    bc.storage.failing_read_slot = NONE_REF;
    bc.storage.fail_saves = true;
    let si = slot(&bc, &s3);
    assert_eq!(bc.switch_toward(si), SwitchOutcome::Switched);
    assert_eq!(head_of(&bc), (3, s3.view().hash()));
    bc.storage.fail_saves = false;

    // Forward replay: `n6` spends from the mint, which cannot be read. The
    // fork sits above node #1's `b5` (worth 1 100, crediting node #0); `o6`
    // is node #1's deviation from the top node #0 (I-10, Story 8.2), worth 0,
    // and `n6`, node #0's, outranks it.
    let (mut bc, mint) = faulty_utxo_genesis();
    let b5 = real_on(
        &bc,
        &tx_block(5, mint.view().hash(), 0, votes_by(5, 1, 0, 1, 7)),
        1,
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
    let o6 = deviation_on(
        &bc,
        &tx_block(6, b5.view().hash(), 0, votes_by(6, 1, 0, 1, 8)),
        1,
    );
    assert_eq!(receive(&mut bc, &o6), ReceiveBlockOutcome::AcceptedSilently);
    let tx = utxo_tx_vote(1, 6, &[(4, 0, 60 + CX_FEE)], None, &[Ok(60)]);
    let n6 = resign(
        &complex_tx_block(6, b5.view().hash(), 0, 0, &[&tx]),
        0,
        vote_snapshot(1000),
        1,
    );
    bc.storage.failing_read_slot = slot(&bc, &mint);
    assert_eq!(receive(&mut bc, &n6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (6, o6.view().hash()), "kept");
    // Its Tier 2 resolves the UTXO source, which cannot be read: no
    // verdict, so it stays Stored (local).
    assert_eq!(status_of(&bc, &n6), Some(BlockStatus::Stored));
    bc.storage.failing_read_slot = NONE_REF;
    // `n6`'s spend credited node #1, the top at #7.
    let n7 = resign(
        &tx_block(7, n6.view().hash(), 0, votes_for(7, 1, 1, 10)),
        1,
        vote_snapshot(1000),
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &n7), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        head_of(&bc),
        (7, n7.view().hash()),
        "switched at the next trigger"
    );

    // Seed-source scan: #0 cannot be read. On `W = 6` with node #1 (Story
    // 9.3: a balance block below `W` is invalid, DEC-519), #6 drops #0,
    // node #0's seed source: node #0's canonical replay `s6`, a deviation
    // beside the top node #1 (I-10, Story 8.2), moves both seeds onto itself;
    // node #1's replay `n6` is the heavier fork. Undoing `s6` scans for node
    // #0's previous seed source, #0, which cannot be read: kept.
    let (src, _, b5) = full_w6_genesis_with_node_one();
    let prefix: std::vec::Vec<Block> = (2..=5).map(|s| active_block_at(&src, s)).collect();
    let (mut bc, _) = faulty_genesis(W6);
    for blk in &prefix {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (5, b5.view().hash()), "the same prefix");
    let replay = seeding_balance_block(&src, 6, b5.view().hash());
    let s6 = deviation_on(&bc, &replay, 0);
    let n6 = real_on(&bc, &replay, 1, NODE_ONE_KEY);
    assert!(v(&n6) > v(&s6), "precondition: n6 outranks s6");
    assert_eq!(receive(&mut bc, &s6), ReceiveBlockOutcome::AcceptedSilently);
    bc.storage.failing_read_slot = 0;
    assert_eq!(receive(&mut bc, &n6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (6, s6.view().hash()), "kept");
    assert_eq!(status_of(&bc, &n6), Some(BlockStatus::Connected));
    assert_eq!(bc.node_info.seed_source_of(0), Some(slot(&bc, &s6)));
}

/// AC11.6 / AC6, DEC-205 — a restore failure: `a23`'s re-read fails
/// while the original chain is re-applied, and the node re-enters
/// collecting over the retained tree. A transient fault: the re-entry
/// reaches `Ready` again in the same call, on `a23`, equal to a node that
/// never saw the forgery. A persistent one: the re-entry's pass fails
/// locally, the node stays collecting with nothing of the original chain
/// deleted, and the next admission after the fault clears it brings the
/// node back to `Ready`. The forgeries are the top node #3's, honest forks
/// beside node #0's deviation `a23` (Story 6.12, FR70), claiming a snapshot
/// above node #3's vote (FR6). (Story 9.2: re-homed on real chain-config
/// drops — [`config_run_chain_on`] over [`failing_long_storage`], `a23` at
/// the clean slot #23, and the admission `a24` node #0's run replay of the
/// chain-config #8; the DEC-484 seam is retired.)
#[test]
fn fr23_restore_failure_reenters_collecting() {
    roomy(|| {
        let mut fresh = None;
        for transient in [true, false] {
            let (g, mut bc, blocks) = config_run_chain_on(2, failing_long_storage(2));
            let fresh = fresh.get_or_insert_with(|| peer_of(2, &blocks));
            let prev = blocks[22].view().hash();
            let a23 = deviation_after(&g, &blocks[22], 0, 1);
            assert_eq!(
                receive(&mut bc, &a23),
                ReceiveBlockOutcome::AcceptedSilently
            );
            if transient {
                assert_eq!(receive(fresh, &a23), ReceiveBlockOutcome::AcceptedSilently);
            }
            let forgery = |snapshot: u32| {
                let honest = by_top(&g, &tx_block(23, prev, 0, votes_to(23, 1, 1, 2023)));
                assert!(
                    snapshot > honest.view().consumed_votes(),
                    "a forged snapshot"
                );
                resign(&honest, 3, snapshot, key_of(3))
            };
            let forged = forgery(2000);
            assert_eq!(
                receive(&mut bc, &forged),
                ReceiveBlockOutcome::AcceptedSilently
            );
            assert_eq!(status_of(&bc, &forged), None, "attempted once, deleted");
            // A second forgery, now with `a23` readable twice only: the FORK
            // valuation and the undo; the restore's re-read fails.
            let forged = forgery(2001);
            bc.storage.failing_slot = slot(&bc, &a23);
            bc.storage.reads_left.set(2);
            bc.storage
                .failures_left
                .set(if transient { 1 } else { u32::MAX });
            logging::listen();
            assert_eq!(
                receive(&mut bc, &forged),
                ReceiveBlockOutcome::AcceptedSilently
            );
            assert_eq!(
                status_of(&bc, &forged),
                None,
                "the offender is still deleted"
            );
            logging::said(
                &["switch-end"],
                &[std::format!(
                    "WARN switch-end from={} to={} ancestor={} undone=1 applied=0 \
                     result=restore-failed cause=vote-header-mismatch",
                    logging::name(&a23),
                    logging::name(&forged),
                    logging::name(&blocks[22])
                )],
            );
            assert!(logging::heard_of(
                "phase from=ready to=collecting cause=switch-restore"
            ));
            if transient {
                // `a23`'s third read (no fourth in the switch) failed.
                assert_eq!(bc.storage.failures_left.get(), 0, "the fault fired");
                assert!(bc.is_ready(), "re-entered ready in the same call");
                assert_eq!(head_of(&bc), (CONFIG_RUN_P, a23.view().hash()));
                assert_same_projection(&bc, fresh, "re-entered on a23");
                continue;
            }
            assert!(!bc.is_ready(), "the re-entry's pass failed locally");
            for blk in blocks[2..].iter().chain([&a23]) {
                assert_eq!(
                    status_of(&bc, blk),
                    Some(BlockStatus::Stored),
                    "#{}",
                    blk.view().sequence()
                );
            }
            bc.storage.failing_slot = NONE_REF;
            let a24 = run_replay_by(0, CONFIG_RUN_P + 1, a23.view().hash());
            assert_eq!(
                receive(&mut bc, &a24),
                ReceiveBlockOutcome::AcceptedSilently
            );
            assert!(bc.is_ready());
            assert_eq!(head_of(&bc), (CONFIG_RUN_P + 1, a24.view().hash()));
            assert_eq!(receive(fresh, &a24), ReceiveBlockOutcome::AcceptedSilently);
            assert_same_projection(&bc, fresh, "ready again on a24");
        }
    });
}

/// AC11.7 / D3 — on W6 (`#0, #1, b2..=b4`, tail not advanced) the new
/// branch from `b3` crosses `W`: its replay advances a virtual tail past
/// #0, #1, `b2` and finally `b3`, the common ancestor. The failing case:
/// #8's header breaks FR6 at Tier 3 (its snapshot is one above its
/// creator's vote at #7) after the virtual tail passed #0 and #1, and the
/// original branch is restored exactly, #0 still retained; or #9's does,
/// after the virtual tail passed the common ancestor `b3` itself. The blocks
/// are admitted without a comparison and the switch is called directly, so
/// the restored state is seen before the retry (DEC-574); the comparison
/// then takes the valid rest. (Story 9.2: it
/// was `n7` skipping #1's chain-config replay, which DEC-515 now refuses at
/// Tier 2, before any switch.) The success case: the commit moves #0, #1, `b2` and
/// `b3`, the common ancestor, out of the window, and with it releases the
/// abandoned branch — the release a failure after it could not have
/// undone. The branch is `W` blocks long, so it runs on the fourteen-slot
/// storage ([`full_w6_genesis`]).
///
/// Rebased by Story 6.12 (FR70): the branch is an honest fork — node #1's
/// `n4` beside node #0's `b4` — so node #1 is registered in `b3` (#2 is a
/// clean slot) and the fork moves up from `b2` to `b3`.
///
/// (Story 9.2: the active branch ends at `b4`, node #0's deviation — its
/// run's block `b5` at the clean slot #5, which owes nothing, stood there
/// only under the retired DEC-484 seam ([`w6_node_one_deviation`]).)
#[test]
fn fr23_tail_advances_wait_for_the_commit() {
    // `n4` is node #1's, every other block node #0's; all are worth 0
    // but `n5` (`n4`'s transfer credits node #0), so the branch outranks.
    // `n6` replays #0 (node #0's seed source) and re-seeds node #1, so
    // `b3` holds no obligation when `n9` drops it; `n8` drops `b2`, which
    // holds none either, and `n9` is larger than `b4`. #5 and #8 are clean
    // slots.
    let branch = |forged: Option<u32>| {
        let (mut fresh, _, b3) = w6_node_one_prefix();
        let n4 = real_on(
            &fresh,
            &tx_block(4, b3.view().hash(), 0, votes_by(4, 1, 0, 1, 54)),
            1,
            NODE_ONE_KEY,
        );
        assert_eq!(
            receive(&mut fresh, &n4),
            ReceiveBlockOutcome::AcceptedSilently
        );
        // `n4`'s transfer credits node #0 once.
        let n5 = real_on(
            &fresh,
            &tx_block(5, n4.view().hash(), 0, votes_by(5, 1, 0, 1, 55)),
            0,
            1,
        );
        assert_eq!(
            receive(&mut fresh, &n5),
            ReceiveBlockOutcome::AcceptedSilently
        );
        let n6 = seeding_balance_block(&fresh, 6, n5.view().hash());
        let n7 = w6_config_anchor_block(7, n6.view().hash());
        for blk in [&n6, &n7] {
            assert_eq!(
                receive(&mut fresh, blk),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        // #7's liveness credit (DEC-178) goes to `n4`'s creator: node #1
        // tops the order at #8, and `n8` credits node #0 (I-10).
        let n8 = by_top(
            &fresh,
            &tx_block(8, n7.view().hash(), 0, votes_by(8, 1, 0, 3, 53)),
        );
        assert_eq!(
            receive(&mut fresh, &n8),
            ReceiveBlockOutcome::AcceptedSilently
        );
        let n9 = by_top(
            &fresh,
            &tx_block(9, n8.view().hash(), 0, votes_by(9, 1, 0, 3, 57)),
        );
        match forged {
            None => return std::vec![n4, n5, n6, n7, n8, n9],
            Some(9) => {
                let creator = n9.view().creator();
                let s9 = resign(
                    &n9,
                    creator,
                    n9.view().consumed_votes() + 1,
                    key_of(creator),
                );
                return std::vec![n4, n5, n6, n7, n8, s9];
            }
            Some(10) => {
                assert_eq!(
                    receive(&mut fresh, &n9),
                    ReceiveBlockOutcome::AcceptedSilently
                );
                assert_eq!(fresh.active_snake_chain_window(), Ok((4, 9)), "past `b3`");
                let n10 = by_top(
                    &fresh,
                    &tx_block(10, n9.view().hash(), 0, votes_by(10, 1, 0, 1, 61)),
                );
                let creator = n10.view().creator();
                let s10 = resign(
                    &n10,
                    creator,
                    n10.view().consumed_votes() + 1,
                    key_of(creator),
                );
                return std::vec![n4, n5, n6, n7, n8, n9, s10];
            }
            Some(_) => {}
        }
        // `n8` with a forged snapshot (one above its creator's vote at #7),
        // and `n9`'s header above it (the switch never applies it).
        let creator = n8.view().creator();
        let s8 = resign(
            &n8,
            creator,
            n8.view().consumed_votes() + 1,
            key_of(creator),
        );
        let s9 = resign(
            &tx_block(9, s8.view().hash(), 0, votes_by(9, 1, 0, 3, 57)),
            n9.view().creator(),
            n9.view().consumed_votes(),
            key_of(n9.view().creator()),
        );
        std::vec![n4, n5, n6, n7, s8, s9]
    };
    for forged in [Some(8), Some(9), Some(10), None] {
        let (mut bc, _, b4) = w6_node_one_deviation();
        let (replica, _, _) = w6_node_one_deviation();
        let blocks = branch(forged);
        assert!(blocks[5].view().len() > b4.view().len());
        let Some(bad) = forged else {
            for blk in blocks.iter().rev() {
                assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
            }
            assert_eq!(head_of(&bc), (9, blocks[5].view().hash()));
            assert_eq!(bc.active_snake_chain_window(), Ok((4, 9)));
            assert_eq!(status_of(&bc, &b4), None, "released with b3's forks");
            let (mut fresh, _, _) = w6_node_one_prefix();
            for blk in &blocks {
                assert_eq!(
                    receive(&mut fresh, blk),
                    ReceiveBlockOutcome::AcceptedSilently
                );
            }
            assert_same_projection(&bc, &fresh, "committed");
            // Story 6.4 AC9 3c: the deferred advances' decrements.
            assert_active_set_matches(&bc, "committed with advances");
            continue;
        };
        for blk in &blocks {
            bc.tier1_admit(&blk.view(), &blk.view().hash())
                .expect("admitted");
        }
        let tip = slot(&bc, blocks.last().expect("a tip"));
        assert_eq!(bc.switch_toward(tip), SwitchOutcome::Deleted);
        assert_eq!(head_of(&bc), (4, b4.view().hash()), "restored");
        assert_eq!(bc.active_snake_chain_window(), Ok((0, 4)));
        let rest = (bad - 4) as usize;
        for (i, blk) in blocks.iter().enumerate() {
            assert_eq!(
                status_of(&bc, blk),
                (i < rest).then_some(BlockStatus::Connected),
                "bad #{bad}: #{}",
                i + 4
            );
        }
        assert_same_projection(&bc, &replica, "restored after the advances");
        // Story 6.4 AC9 3c: the unwound virtual advances.
        assert_active_set_matches(&bc, "restored after the advances");

        let last = &blocks[rest - 1];
        bc.compare_and_switch([Some(slot(&bc, last)), None]);
        assert_eq!(head_of(&bc), (bad - 1, last.view().hash()), "the rest");
        let (mut fresh, _, _) = w6_node_one_prefix();
        for blk in &blocks[..rest] {
            assert_eq!(
                receive(&mut fresh, blk),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        assert_same_projection(&bc, &fresh, "the rest committed");
    }
}

/// AC11.8 / DEC-204; Story 6.14 AC4 — once the tail has advanced, a heavier
/// admissible fork inside `H` is switched toward in place: its replayed
/// block at #6 is bound against the dropped block the horizon retained
/// (#0, node #0's seed source), and skipping that replay is exact
/// evidence. The fork is deleted and the original chain restored. The
/// fork `s6` is node #1's, an honest fork beside node #0's deviation `r6`
/// (Story 6.12, FR70; I-10, Story 8.2); node #1 is registered in `b3`.
#[test]
fn fr23_replay_binds_against_the_horizon() {
    let (mut bc, _, b5) = full_w6_genesis_with_node_one();
    let (mut replica, _, _) = full_w6_genesis_with_node_one();
    // Node #0's replay of #0, beside the top node #1: a deviation (I-10).
    let r6 = deviation_on(&bc, &snapshot_block(&bc, 6, b5.view().hash()), 0);
    for node in [&mut bc, &mut replica] {
        assert_eq!(receive(node, &r6), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(bc.active_snake_chain_window(), Ok((1, 6)));
    assert_eq!(
        bc.blocks.get(bc.horizon_root()).map(|e| e.sequence()),
        Some(0),
        "#0 is retained below the tail"
    );
    let (at_b5, _, _) = full_w6_genesis_with_node_one();
    let s6 = real_on(
        &at_b5,
        &tx_block(6, b5.view().hash(), 0, votes_for(6, 0, 3, 60)),
        1,
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &s6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(status_of(&bc, &s6), None, "the skipped replay deleted it");
    assert_eq!(head_of(&bc), (6, r6.view().hash()));
    assert_same_projection(&bc, &replica, "restored");
}

/// AC11.9 / D5 — the pre-pass: a bad signature by a creator registered at
/// or below the common ancestor is deleted before anything is touched (no
/// undo, no restore, no read of the old branch); one by a creator
/// registered above it is refused by the replay instead, which restores
/// and deletes it.
///
/// Rebased by Story 6.4 (D3): a forged sibling whose parent is an active
/// block (`a2`) is now caught by Tier 1 at intake, measured against the key
/// at its parent, so the pre-pass case uses a forged block on a side block
/// (`s3`), whose parent is off the active chain and keeps the tail bound.
///
/// Rebased by Story 6.12 (FR70): both new branches are honest forks — node
/// #0's `s3` and `k3` beside node #1's `a3`. Story 8.7 (DEC-503) removed the
/// FR22 twin check's read of `a3`'s header.
///
/// Rebased by Story 8.2 (I-10): the old tip is node #1's deviation `d3`
/// ([`tie_fork`]), beside which node #0, the top at #3, creates `s3`; node
/// #2's deviation from the top node #1 carries the bad signature, so I-10
/// passes and the replay judges it.
///
/// Rebased by DEC-502: `k4` registers node #2, which is not clean, so the
/// second case forks at #4 above the clean slot #3
/// ([`slot_prefix_node_zero_top`]): node #1's deviation `a4` is the old tip,
/// node #0, the top at #4, creates `k4`, and node #2's `n5` is the
/// deviation.
#[test]
fn fr23_signature_prepass() {
    let (mut bc, b1) = failing_genesis(16);
    let (a2, a3, s3, _) = tie_fork(20);
    assert_eq!(a2.view().previous_hash(), b1.view().hash());
    for blk in [&a2, &a3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    let forged_sibling = resign(&heavier_sibling(&a2), 1, vote_snapshot(1000), 0x66);
    assert_eq!(
        receive(&mut bc, &forged_sibling),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
        "Tier 1 judges it against the key at its active parent"
    );
    assert_eq!(receive(&mut bc, &s3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, a3.view().hash()), "a smaller tip");
    let bad = resign(
        &alt(4, s3.view().hash(), 1, 1, 0, 41, false),
        1,
        vote_snapshot(1000),
        0x66,
    );
    bc.storage.failing_slot = slot(&bc, &a3);
    bc.storage.reads_left.set(0);
    logging::listen();
    assert_eq!(
        receive(&mut bc, &bad),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(status_of(&bc, &bad), None, "deleted by the pre-pass");
    // Found before the walk: no switch began.
    logging::said(
        &["switch", "switch-end", "deleted"],
        &[std::format!(
            "DEBUG deleted first={} count=1 cause=forged",
            logging::name(&bad)
        )],
    );
    assert!(logging::heard_of("result=forged"));
    assert_eq!(head_of(&bc), (3, a3.view().hash()));
    assert_eq!(
        bc.storage.attempts.get(),
        0,
        "the fork already exists at s3: the pre-pass reads nothing of the \
         old branch"
    );
    bc.storage.failing_slot = NONE_REF;

    // `k4` (node #0's, the top at #4) registers node #2 above the common
    // ancestor `c3` and credits it; node #2's deviation `n5` from the top
    // node #1 carries a bad signature.
    let (_, _, b1) = ready_genesis(16);
    let (a2, c3) = slot_prefix_node_zero_top(&b1, 20);
    let tip = || {
        let (mut bc, _, _) = ready_genesis(16);
        let a4 = reheader(
            &tx_block(4, c3.view().hash(), 0, votes_for(4, 1, 4, 70)),
            1,
            0,
            0,
            0,
            NODE_ONE_KEY,
        );
        for blk in [&a2, &c3, &a4] {
            assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
        }
        (bc, a4)
    };
    let ((mut bc, a4), (replica, _)) = (tip(), tip());
    let k4 = tx_block(4, c3.view().hash(), 0, |b| {
        b.add_registration(&registration_tx(3, 0, 2, key_of(2)))
            .ok()
            .expect("add registration");
        votes_for(4, 2, 1, 71)(b);
    });
    assert!(
        k4.view().len() < a4.view().len(),
        "the active tip outranks it"
    );
    let n5 = reheader(
        &tx_block(5, k4.view().hash(), 0, votes_for(5, 0, 3, 56)),
        2,
        vote_snapshot(1000),
        1,
        vote_snapshot(1000),
        0x66,
    );
    logging::listen();
    for blk in [&n5, &k4] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (4, a4.view().hash()));
    assert_eq!(status_of(&bc, &n5), None, "refused by the replay");
    assert!(logging::heard_of(&std::format!(
        "support state=withheld block={} cause=unverified",
        logging::name(&n5)
    )));
    let k4i = slot(&bc, &k4);
    assert!(
        bc.blocks
            .get(k4i)
            .is_some_and(|e| e.is_signature_verified())
    );
    assert_same_projection(&bc, &replica, "after the replay's refusal");
}

/// AC10 — the same block set in three admission orders ends on the same
/// head with the same derived state, through zero, one or two switches.
/// The fork goes through approval evidence ([`evidence_fork`], Story 8.2
/// review D6): the top's `n6` beside proposer 4's deviation `d6`, which only
/// its evidence `e7` lifts above `n6`; in the second order `e7` arrives
/// first, an orphan connected by `d6`.
#[test]
fn fr23_admission_order_does_not_change_the_outcome() {
    let (_, blocks, n6, d6, e7) = evidence_fork();
    let orders = [[&n6, &d6, &e7], [&e7, &d6, &n6], [&d6, &n6, &e7]];
    let run = |order: &[&Block; 3]| {
        let mut bc = local_node(3, local_storage(3));
        for blk in [&blocks[1], &blocks[0]]
            .into_iter()
            .chain(&blocks[2..])
            .chain(order.iter().copied())
        {
            assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
        }
        assert_eq!(head_of(&bc), (7, e7.view().hash()));
        bc
    };
    let first = run(&orders[0]);
    for (i, order) in orders.iter().enumerate().skip(1) {
        let other = run(order);
        assert_same_projection(&other, &first, if i == 1 { "order 2" } else { "order 3" });
    }
}

/// AC11.6 / AC6, DEC-205 — a restore failure while undoing the replayed
/// prefix: the walk stops on the new branch at `x3`, the offender `x4`
/// is deleted, and the node re-enters collecting over the retained tree.
/// The fault is transient, so the re-entry reaches `Ready` again in the
/// same call, and its comparison leaves the node equal to one fed the
/// same blocks without the offender, whichever tip FR2 picked. The new
/// branch is an honest fork (Story 6.12, FR70): node #0's `x3` beside node
/// #1's `a3` ([`tie_fork`]); `x3` alone loses to `a3` on size, so the retry
/// (DEC-574) adds no walk and `x3`'s last read is the restore's.
#[test]
fn fr23_restore_failure_on_the_new_branch_reenters_collecting() {
    let (a2, a3, x3, _) = tie_fork(70);
    let x4 = valued_by(4, x3.view().hash(), 2000, 71, 1, NODE_ONE_KEY);
    let ready_on_a3 = || {
        let (mut bc, _) = failing_genesis(16);
        for blk in [&a2, &a3] {
            assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
        }
        bc
    };
    // Count `x3`'s reads on a replica, then fail its last one: the
    // restore's undo.
    let reads = {
        let mut replica = ready_on_a3();
        assert_eq!(
            receive(&mut replica, &x4),
            ReceiveBlockOutcome::AcceptedSilently
        );
        replica.storage.failing_slot = replica.blocks.next_free_index().expect("a free slot");
        replica.storage.reads_left.set(1000);
        logging::listen();
        assert_eq!(
            receive(&mut replica, &x3),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(
            head_of(&replica),
            (3, a3.view().hash()),
            "the replica restored fully"
        );
        // An undone switch names no head; `x3` is in the new branch, `x4`
        // is what it failed on.
        logging::said::<&str>(&["head"], &[]);
        let names = std::format!(
            "from={} to={} ancestor={}",
            logging::name(&a3),
            logging::name(&x4),
            logging::name(&a2)
        );
        logging::said(
            &["compare", "switch", "deleted", "switch-end"],
            &[
                std::format!(
                    "DEBUG compare tip={} value=2000 active=0 result=taken",
                    logging::name(&x4)
                ),
                std::format!("INFO switch {names}"),
                std::format!(
                    "DEBUG deleted first={} count=1 cause=invalid:vote-header-mismatch",
                    logging::name(&x4)
                ),
                std::format!(
                    "WARN switch-end {names} undone=1 applied=1 result=abandoned cause=vote-header-mismatch"
                ),
                std::format!(
                    "DEBUG compare tip={} value=0 active=0 result=lower",
                    logging::name(&x3)
                ),
            ],
        );
        replica.storage.attempts.get()
    };
    let (_, b0, _) = ready_genesis(16);
    let mut bc = ready_on_a3();
    assert_eq!(receive(&mut bc, &x4), ReceiveBlockOutcome::AcceptedSilently);
    bc.storage.failing_slot = bc.blocks.next_free_index().expect("a free slot");
    bc.storage.reads_left.set(reads - 1);
    bc.storage.failures_left.set(1);
    logging::listen();
    assert_eq!(receive(&mut bc, &x3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        bc.storage.failures_left.get(),
        0,
        "the restore's undo failed"
    );
    // The head from before the call is given up, not where the walk stopped.
    assert!(logging::heard_of(&std::format!(
        "from=ready to=collecting cause=switch-restore head={} given_up={} ",
        logging::name(&b0),
        logging::name(&a3)
    )));
    assert_eq!(status_of(&bc, &x4), None, "the offender is deleted");
    assert!(bc.is_ready(), "re-entered ready in the same call");
    let (mut fresh, _, _) = ready_genesis(16);
    for blk in [&a2, &a3, &x3] {
        assert_eq!(
            receive(&mut fresh, blk),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(head_of(&bc), head_of(&fresh));
    assert_same_projection(&bc, &fresh, "re-entered without the offender");
}

/// AC10 — switch, then restart: FR2 picks the sequence-3 tip with the
/// lower hash, `a3`, so only the restart's comparison can bring the head
/// back to the heavier `s3` — node #1's, an honest fork beside node #0's
/// `a3` (Story 6.12, FR70).
#[test]
fn fr23_switch_survives_a_restart() {
    let (mut bc, _, a2, a3) = zero_tip_chain();
    let s3 = (40..400)
        .map(|salt| alt(3, a2.view().hash(), 1, 1, 3, salt, false))
        .find(|s| s.view().hash() > a3.view().hash())
        .expect("a heavier sibling with a higher hash");
    assert_eq!(receive(&mut bc, &s3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, s3.view().hash()));
    let mut restarted = restart(bc);
    let _ = restarted.initialize_from_storage(0);
    assert!(restarted.is_ready());
    assert_eq!(head_of(&restarted), (3, s3.view().hash()));
}

/// Story 7.1 (AC2, DEC-259) — a side block's input signatures are Tier 3:
/// `n5`, node #1's fork spending the mint's (4, 0) with a foreign-key input
/// signature, passes Tier 2 and is stored; the switch toward it verifies the
/// input at the replay, refuses it, deletes it and restores `o5`.
#[test]
fn a_side_blocks_input_signature_is_verified_at_the_switch_replay() {
    // A foreign-key UTXO input, then (review patch) a foreign-key balance input.
    let foreign = Crypto::new([2u8; PRIVATE_KEY_SIZE]).ok().expect("key");
    for (inputs, balance) in [
        (&[(4, 0, 60 + CX_FEE)][..], None),
        (&[][..], Some((0, 60 + CX_FEE))),
    ] {
        let (mut bc, mint) = faulty_utxo_genesis();
        let (mut replica, _) = faulty_utxo_genesis();
        let o5_tx = utxo_tx(5, &[(4, 0, 60 + CX_FEE)], None, &[Ok(60)]);
        // Node #0's, beside the top node #1: a deviation (I-10).
        let o5 = deviation_on(
            &bc,
            &complex_tx_block(5, mint.view().hash(), 0, 0, &[&o5_tx]),
            0,
        );
        for node in [&mut bc, &mut replica] {
            assert_eq!(receive(node, &o5), ReceiveBlockOutcome::AcceptedSilently);
        }
        // It votes for node #1: node #0's balance input may not vote for
        // node #0 once node #1 exists (DEC-190).
        let n5_tx = utxo_tx_signed(1, 5, inputs, balance, &[Ok(30), Ok(30)], &foreign);
        let n5 = resign(
            &complex_tx_block(5, mint.view().hash(), 0, 0, &[&n5_tx]),
            1,
            vote_snapshot(1000),
            NODE_ONE_KEY,
        );
        assert_eq!(receive(&mut bc, &n5), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(head_of(&bc), (5, o5.view().hash()), "restored");
        assert_eq!(
            status_of(&bc, &n5),
            None,
            "refused at the replay and deleted"
        );
        assert_same_projection(&bc, &replica, "restored after a bad input signature");
    }
}

// -- Story 9.7: the retry after a failed switch (DEC-193, DEC-574, DEC-575) --

/// AC1.2, AC1.4, AC3.3 (DEC-574) — several heads wait for one parent, `g3`:
/// one or two forged ones that rank first, and the honest `g4`. In every
/// arrival order the node ends as one that never saw a forged head. When
/// `g3` comes last its call makes one attempt per head, and each failed one
/// deletes its block.
#[test]
fn a_failed_switch_goes_on_to_the_next_ranked_head() {
    for forged_values in [&[2000u32][..], &[2000, 3000][..]] {
        let (_, _, _, g3, g4) = tie_fork_chain(90);
        let forged: std::vec::Vec<Block> = forged_values
            .iter()
            .map(|&value| valued_by(4, g3.view().hash(), value, 95, 1, NODE_ONE_KEY))
            .collect();
        assert!(forged.iter().all(|x4| v(x4) > v(&g4)), "they rank first");
        let (mut fresh, _, _, _, _) = tie_fork_chain(90);
        for blk in [&g3, &g4] {
            assert_eq!(
                receive(&mut fresh, blk),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        let all: std::vec::Vec<&Block> = forged.iter().chain([&g4, &g3]).collect();
        let mut parent_last = 0;
        for order in permutations(all.len()) {
            let (mut bc, _, _, _, _) = tie_fork_chain(90);
            let mut attempts = 0;
            for &i in &order {
                let before = counted(&SWITCH_ATTEMPTS);
                let _ = receive(&mut bc, all[i]);
                attempts = counted(&SWITCH_ATTEMPTS) - before;
            }
            if order.last() == Some(&(all.len() - 1)) {
                parent_last += 1;
                assert_eq!(attempts, forged.len() as u32 + 1, "{order:?}");
            }
            assert_eq!(head_of(&bc), (4, g4.view().hash()), "{order:?}");
            assert!(forged.iter().all(|x4| attempted(&bc, x4)), "{order:?}");
            assert_same_projection(&bc, &fresh, "as without the forged heads");
        }
        assert!(parent_last > 1);
    }
}

/// Every order of `0..n`.
fn permutations(n: usize) -> std::vec::Vec<std::vec::Vec<usize>> {
    let mut orders = std::vec![std::vec![]];
    for next in 0..n {
        orders = orders
            .iter()
            .flat_map(|order: &std::vec::Vec<usize>| {
                (0..=order.len()).map(move |at| {
                    let mut longer = order.clone();
                    longer.insert(at, next);
                    longer
                })
            })
            .collect();
    }
    orders
}

/// AC1.3, AC2 (DEC-574) — `x3` is valid and outranks the head, `x4` on it is
/// forged. Whichever arrives first, the node ends on `x3`, equal to one that
/// never saw `x4`.
#[test]
fn the_failed_branchs_valid_rest_is_taken_in_either_order() {
    let (_, _, a2, _) = zero_tip_chain();
    let x3 = alt(3, a2.view().hash(), 1, 1, 1, 80, false);
    let x4 = resign(&alt(4, x3.view().hash(), 0, 1, 0, 81, false), 0, 5000, 1);
    let (mut fresh, _, _, _) = zero_tip_chain();
    assert_eq!(
        receive(&mut fresh, &x3),
        ReceiveBlockOutcome::AcceptedSilently
    );
    for order in [[&x3, &x4], [&x4, &x3]] {
        let (mut bc, _, _, _) = zero_tip_chain();
        for blk in order {
            let _ = receive(&mut bc, blk);
        }
        assert_eq!(head_of(&bc), (3, x3.view().hash()));
        assert_eq!(status_of(&bc, &x4), None);
        assert_same_projection(&bc, &fresh, "as without x4");
    }
}

/// AC1.3 — the retry looks at every side head, but only at admissible ones:
/// on a matured chain `s104` outranks by value and ends below `S_head`. The
/// forged `f105` is attempted and deleted; `s104` is left alone — its own
/// forged value (`s103`'s 999) would be refused and deleted if tried.
#[test]
fn an_inadmissible_head_is_not_attempted_by_the_retry() {
    let (mut bc, [_, _, b102, _, b104, b105]) = valued_w6();
    let s103 = valued_by(103, b102.view().hash(), 999, 6, 7, key_of(7));
    let s104 = valued(104, s103.view().hash(), 1, 7);
    let f105 = valued_by(105, b104.view().hash(), 500, 8, 7, key_of(7));
    for blk in [&s103, &s104, &f105] {
        assert_eq!(
            bc.receive_block(blk.view(), 0).0,
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let slot_of = |blk: &Block| bc.blocks.find(blk.view().sequence(), &blk.view().hash());
    assert_eq!(slot_of(&f105), None, "attempted and deleted");
    assert!(slot_of(&s103).is_some(), "not attempted");
    let s4 = slot_of(&s104).expect("not attempted");
    assert_eq!(
        bc.blocks.get(bc.active_chain_head_idx).map(|e| *e.hash()),
        Some(b105.view().hash())
    );
    assert!(
        bc.chain_heads.branch_value_of(s4) > Some(bc.active_branch_value),
        "it would win on value"
    );
}

/// AC1.3 — the failed branch's own valid rest may end below `S_head` on a
/// matured chain: `s6` outranks the head `c7` (node #0's deviation `r6` and
/// its run's chain-config replay), and only the forged `s7` made its branch
/// admissible. `s7` costs one attempt; then the head stays, `s6` with it.
#[test]
fn a_valid_rest_below_the_head_is_not_taken_on_a_matured_chain() {
    let (mut bc, _, b5) = full_w6_genesis_with_node_one();
    let snapshot = snapshot_block(&bc, 6, b5.view().hash());
    let r6 = deviation_on(&bc, &snapshot, 0);
    let s6 = real_on(&bc, &snapshot, 1, NODE_ONE_KEY);
    let c7 = w6_config_anchor_block(7, r6.view().hash());
    let s7 = resign(
        &w6_config_anchor_block(7, s6.view().hash()),
        1,
        5000,
        NODE_ONE_KEY,
    );
    for blk in [&r6, &c7, &s7] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (7, c7.view().hash()));
    let before = counted(&SWITCH_ATTEMPTS);
    assert_eq!(receive(&mut bc, &s6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(counted(&SWITCH_ATTEMPTS) - before, 1, "`s7` only");
    assert_eq!(status_of(&bc, &s7), None);
    assert_eq!(status_of(&bc, &s6), Some(BlockStatus::Connected));
    assert!(
        bc.chain_heads.branch_value_of(slot(&bc, &s6)) > Some(bc.active_branch_value),
        "it would win on value"
    );
    assert_eq!(head_of(&bc), (7, c7.view().hash()));
}

/// AC3.1 (DEC-575) — after a local failure no other head is tried in the
/// call: `x3` connects `p4` and the lighter `q4`; the switch to `p4` cannot
/// read it, so the head stays, nothing is deleted, and `q4` waits for its own
/// next trigger, which takes it although `p4` stays unreadable.
#[test]
fn a_local_failure_ends_the_calls_comparison() {
    let (_, _, a2, z3) = zero_tip_chain();
    let x3 = alt(3, a2.view().hash(), 1, 1, 1, 82, false);
    let on_x3 = |out| alt(4, x3.view().hash(), 0, 1, out, 83, false);
    let (p4, q4) = (on_x3(3), on_x3(1));
    assert!(tip_rank(&p4).outranks(&tip_rank(&q4)), "p4 is the larger");
    let (mut bc, _, _, _) = failing_zero_tip_chain();
    for blk in [&p4, &q4] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    // `p4`'s first read is its valuation; from the switch on it fails.
    bc.storage.failing_slot = slot(&bc, &p4);
    bc.storage.reads_left.set(1);
    assert_eq!(receive(&mut bc, &x3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(bc.storage.attempts.get(), 2, "valued, then the switch");
    assert_eq!(head_of(&bc), (3, z3.view().hash()), "kept, q4 not tried");
    for blk in [&x3, &p4, &q4] {
        assert_eq!(status_of(&bc, blk), Some(BlockStatus::Connected));
    }
    let q5 = alt(5, q4.view().hash(), 1, 1, 0, 84, false);
    assert_eq!(receive(&mut bc, &q5), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (5, q5.view().hash()));
}

/// AC4.1 — a store that holds the forged `f4` beside the honest, lighter
/// `g4`: the join and a restart that finds `f4`'s bytes in their freed slot
/// both end on `g4`. FR2 picks `f4` and the pass deletes it, so no switch
/// runs here; the retry of these two callers is
/// [`the_comparison_after_a_ready_entry_retries`]'s.
#[test]
fn a_join_and_a_restart_pass_over_a_forged_tip() {
    let (_, b0, b1) = ready_genesis(16);
    let (a2, d3, g3, g4) = tie_fork(100);
    let f4 = valued_by(4, g3.view().hash(), 5000, 105, 1, NODE_ONE_KEY);
    let mut mesh = new_unconfigured_test_chain();
    for blk in [&f4, &g4, &g3, &d3, &a2, &b1, &b0] {
        assert_eq!(
            receive(&mut mesh, blk),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert!(mesh.is_ready());
    assert_eq!(head_of(&mesh), (4, g4.view().hash()));
    assert!(attempted(&mesh, &f4));
    let mut restarted = restart(mesh);
    let _ = restarted.initialize_from_storage(0);
    assert!(restarted.is_ready());
    assert_eq!(head_of(&restarted), (4, g4.view().hash()));
    assert!(attempted(&restarted, &f4));
}

/// AC4.1 (DEC-574) — the comparison after a Ready entry retries, at a join
/// and at a restart. FR2 ranks as FR22 does, so its pick loses only after a
/// read fault: one read of `x3` fails, tried at every point. Where that is
/// FR2's valuation, `x3` counts as worth 0 and the lighter `z3` is picked;
/// the comparison then finds `y4` on `x3` (forged, worth 0), deletes it and
/// goes on to `x3`: two attempts in the call.
#[test]
fn the_comparison_after_a_ready_entry_retries() {
    let (_, b0, b1) = ready_genesis(16);
    let (_, _, a2, z3) = zero_tip_chain();
    let x3 = alt(3, a2.view().hash(), 1, 1, 1, 120, false);
    let y4 = (122..186)
        .map(|salt| valued_by(4, x3.view().hash(), 0, salt, 0, 1))
        .find(|y4| !tip_rank(y4).outranks(&tip_rank(&z3)))
        .expect("within 64 salts, one that loses a tie to z3");
    let storage = |inner| FailingReadStorage {
        inner,
        failing_slot: NONE_REF,
        reads_left: core::cell::Cell::new(u32::MAX),
        failures_left: core::cell::Cell::new(1),
        attempts: core::cell::Cell::new(0),
        reads: core::cell::Cell::new(0),
    };
    let stored = [&y4, &x3, &z3, &a2, &b1];
    let join = |fault: u32| {
        let mut bc = local_node(5, storage(local_storage(5)));
        for blk in stored {
            assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
        }
        bc.storage.failing_slot = slot(&bc, &x3);
        bc.storage.attempts.set(0);
        bc.storage.reads_left.set(fault);
        let before = counted(&SWITCH_ATTEMPTS);
        assert_eq!(receive(&mut bc, &b0), ReceiveBlockOutcome::AcceptedSilently);
        (counted(&SWITCH_ATTEMPTS) - before, bc)
    };
    let restarted = |fault: u32| {
        // `y4` is deleted by now; its bytes stay in the freed slot.
        let (_, joined) = join(u32::MAX);
        let x3_slot = slot(&joined, &x3);
        let mut bc = local_node(5, storage(joined.storage.inner));
        bc.storage.failing_slot = x3_slot;
        bc.storage.reads_left.set(fault);
        let before = counted(&SWITCH_ATTEMPTS);
        let _ = bc.initialize_from_storage(0);
        (counted(&SWITCH_ATTEMPTS) - before, bc)
    };
    let sweep = |what: &str, run: &dyn Fn(u32) -> (u32, Chain16<FailingReadStorage<40240>>)| {
        let (attempts, clean) = run(u32::MAX);
        assert_eq!(attempts, 0, "{what}: FR2 picks the best tip");
        assert_eq!(head_of(&clean), (3, x3.view().hash()), "{what}");
        let mut retried = 0;
        for fault in 0..clean.storage.attempts.get() {
            let (attempts, bc) = run(fault);
            if attempts == 2 {
                retried += 1;
                assert_eq!(head_of(&bc), (3, x3.view().hash()), "{what} {fault}");
                assert_eq!(status_of(&bc, &y4), None, "{what} {fault}");
                assert_eq!(status_of(&bc, &z3), Some(BlockStatus::Connected));
            }
        }
        assert!(retried > 0, "{what}: the valuation is among the faults");
    };
    sweep("join", &join);
    sweep("restart", &restarted);
}

/// AC3.2, AC7.4 (deferred-work 674) — one read fault at every point of a
/// switch whose walk judges approval evidence ([`evidence_fork`]: `d6`, `e7`
/// against the head `n6`). Wherever `d6`'s read fails, the call ends Ready
/// with the re-entry consumed, on `n6` (kept) or on `e7`, equal to a node
/// without the fault (at some points the call does without the read and
/// switches as usual). At some point the evidence check cannot restore the
/// vote engine; the walk's own restore then fails on it too, and the node
/// re-enters and ends on `e7` in the same call.
#[test]
fn a_read_fault_in_a_switch_over_evidence_leaves_a_sound_node() {
    roomy(|| {
        let (_, blocks, n6, d6, e7) = evidence_fork();
        let run = |fault: Option<u32>| {
            let mut bc = local_node(3, failing_long_storage(3));
            for blk in [&blocks[1], &blocks[0]]
                .into_iter()
                .chain(&blocks[2..])
                .chain([&n6, &d6])
            {
                assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
            }
            assert_eq!(head_of(&bc), (6, n6.view().hash()));
            bc.storage.failing_slot = slot(&bc, &d6);
            bc.storage.reads_left.set(fault.unwrap_or(u32::MAX));
            bc.storage.failures_left.set(1);
            let exits = counted(&READY_EXITS);
            assert_eq!(receive(&mut bc, &e7), ReceiveBlockOutcome::AcceptedSilently);
            (bc, counted(&READY_EXITS) - exits)
        };
        let (clean, _) = run(None);
        assert_eq!(head_of(&clean), (7, e7.view().hash()));
        let kept = {
            let mut bc = local_node(3, failing_long_storage(3));
            for blk in [&blocks[1], &blocks[0]]
                .into_iter()
                .chain(&blocks[2..])
                .chain([&n6])
            {
                assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
            }
            bc
        };
        let (mut stayed, mut reentered) = (0, 0);
        for reads in 0..clean.storage.attempts.get() {
            let (bc, exits) = run(Some(reads));
            assert_eq!(bc.storage.failures_left.get(), 0, "fault {reads} fired");
            assert!(bc.is_ready() && !bc.reentry_due, "fault {reads}");
            if head_of(&bc) == (6, n6.view().hash()) {
                stayed += 1;
                assert_eq!(exits, 0, "fault {reads}");
                assert_same_projection(&bc, &kept, "kept");
                assert_eq!(bc.circulating_currency, kept.circulating_currency);
            } else {
                assert_eq!(head_of(&bc), (7, e7.view().hash()), "fault {reads}");
                assert!(exits <= 1, "fault {reads}: at most one re-entry");
                reentered += exits;
                assert_same_projection(&bc, &clean, "as without the fault");
                assert_eq!(bc.circulating_currency, clean.circulating_currency);
            }
            assert_active_set_matches(&bc, "after the fault");
        }
        assert!(stayed > 0, "a plain local failure keeps the head");
        assert!(reentered > 0, "a failed restore re-enters collecting");
    });
}

/// AC4.3, AC6 (FR58, FR63) — one sequence on a matured chain: a fork inside
/// the switch bound whose forged upper block fails, so the retry takes the
/// valid rest, a block whose parent lies below the bound, and a stale one.
/// Replayed, it ends in the same state, with the same outcomes; FR15 runs at
/// most once per call. The bound itself is
/// `the_admission_rule_follows_bound_and_retention`'s and
/// `ready_intake_refuses_blocks_outside_the_switch_bound`'s.
#[test]
fn a_replayed_sequence_around_the_bound_ends_equal() {
    let run = || {
        let (mut bc, _, b5) = full_w6_genesis_with_node_one();
        let snapshot = snapshot_block(&bc, 6, b5.view().hash());
        let r6 = deviation_on(&bc, &snapshot, 0);
        let s6 = real_on(&bc, &snapshot, 1, NODE_ONE_KEY);
        let f7 = resign(
            &w6_config_anchor_block(7, s6.view().hash()),
            1,
            5000,
            NODE_ONE_KEY,
        );
        let b0 = bc.horizon_root();
        let b0 = *bc.blocks.get(b0).expect("#0").hash();
        let below = valued_by(1, b0, 9000, 9, 1, NODE_ONE_KEY);
        let stale = valued(2, [9; 32], 9000, 10);
        let mut outcomes = std::vec::Vec::new();
        for blk in [&r6, &f7, &s6, &below, &stale] {
            let (attempts, passes) = (
                counted(&SWITCH_ATTEMPTS),
                counted(&crate::approval::test_seams::FR15_PASSES),
            );
            let outcome = bc.receive_block(blk.view(), 0).0;
            assert!(
                counted(&crate::approval::test_seams::FR15_PASSES) - passes <= 1,
                "once per call"
            );
            outcomes.push((
                std::format!("{outcome:?}"),
                counted(&SWITCH_ATTEMPTS) - attempts,
            ));
        }
        assert_eq!(
            outcomes
                .iter()
                .map(|(_, n)| *n)
                .collect::<std::vec::Vec<_>>(),
            [0, 0, 2, 0, 0],
            "`f7` fails, `s6` is taken: {outcomes:?}"
        );
        assert_eq!(head_of(&bc), (6, s6.view().hash()));
        assert_eq!(status_of(&bc, &f7), None);
        for refused in [&below, &stale] {
            assert_eq!(status_of(&bc, refused), None, "never a candidate");
        }
        let held: std::vec::Vec<_> = (0..14)
            .map(|idx| bc.blocks.get(idx).map(|e| (*e.hash(), e.status() as u8)))
            .collect();
        (outcomes, held, bc)
    };
    let ((outcomes, held, a), (outcomes_again, held_again, b)) = (run(), run());
    assert_eq!(outcomes, outcomes_again);
    assert_eq!(held, held_again);
    assert_same_projection(&a, &b, "replayed");
    assert_eq!(a.circulating_currency, b.circulating_currency);
}

/// DEC-574 — the retry covers `chain_heads`' first entry, the first active
/// branch's: the node moved from `a3` to its heavier twin `x`; `a4` outranks
/// `x`, but its switch met a read fault. The forged `f3` on `a2` then
/// fails, and the same call goes on to `a4`.
#[test]
fn the_retry_finds_a_head_in_the_first_entry() {
    let (mut bc, b1) = failing_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 1, 8, false);
    let x = alt(3, a2.view().hash(), 1, 1, 3, 110, false);
    for blk in [&a2, &a3, &x] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(head_of(&bc), (3, x.view().hash()));
    let a4 = alt(4, a3.view().hash(), 0, 1, 0, 111, false);
    // `a4` is valued before its write, so its first read is the switch's.
    bc.storage.failing_slot = bc.blocks.next_free_index().expect("a free slot");
    bc.storage.failures_left.set(1);
    assert_eq!(receive(&mut bc, &a4), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, x.view().hash()), "the switch was kept");
    assert_eq!(
        bc.chain_heads.connected_head_at(0),
        Some(slot(&bc, &a4)),
        "precondition: `a4` holds the first entry"
    );
    let f3 = valued_by(3, a2.view().hash(), 5000, 112, 1, NODE_ONE_KEY);
    assert_eq!(receive(&mut bc, &f3), ReceiveBlockOutcome::AcceptedSilently);
    assert!(attempted(&bc, &f3));
    assert_eq!(head_of(&bc), (4, a4.view().hash()));
}

/// AC3.2 (DEC-205, DEC-574) — the one comparison after a re-entry retries
/// too. Two reads of `x3` in a row fail, tried at every point. Where the
/// first is the restore's undo, the second is FR2's valuation, which then
/// takes `x3` as worth 0 and picks the lighter `z3`; the comparison finds
/// `y4` on `x3` (forged, worth 0), deletes it and goes on to `x3`. (A read
/// that fails while `y4` is connected leaves it Stored on `x3`, which then
/// is no head; those points are not this test's.)
#[test]
fn the_comparison_after_a_re_entry_retries_too() {
    let (_, _, a2, z3) = zero_tip_chain();
    let x3 = alt(3, a2.view().hash(), 1, 1, 1, 120, false);
    let x4 = valued_by(4, x3.view().hash(), 2000, 121, 0, 1);
    let y4 = (122..186)
        .map(|salt| valued_by(4, x3.view().hash(), 0, salt, 0, 1))
        .find(|y4| !tip_rank(y4).outranks(&tip_rank(&z3)))
        .expect("within 64 salts, one that loses a tie to z3");
    let run = |reads: u32| {
        let (mut bc, _, _, _) = failing_zero_tip_chain();
        for blk in [&x4, &y4] {
            assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
        }
        bc.storage.failing_slot = bc.blocks.next_free_index().expect("a free slot");
        bc.storage.reads_left.set(reads);
        bc.storage.failures_left.set(2);
        assert_eq!(receive(&mut bc, &x3), ReceiveBlockOutcome::AcceptedSilently);
        bc
    };
    let clean = run(u32::MAX);
    assert_eq!(head_of(&clean), (3, x3.view().hash()));
    let mut both_failed_after_the_offender = 0;
    for reads in 0..clean.storage.attempts.get() {
        let bc = run(reads);
        assert!(bc.is_ready() && !bc.reentry_due, "fault at {reads}");
        if status_of(&bc, &x4).is_none()
            && status_of(&bc, &y4) != Some(BlockStatus::Stored)
            && bc.storage.failures_left.get() == 0
        {
            both_failed_after_the_offender += 1;
            assert_eq!(head_of(&bc), (3, x3.view().hash()), "fault at {reads}");
            assert_eq!(status_of(&bc, &y4), None, "fault at {reads}");
        }
    }
    assert!(both_failed_after_the_offender > 0);
}

/// AC3.2 (DEC-205, DEC-390) — no comparison runs while a re-entry is due: the
/// currency total may be stale, and a walk on it could condemn a valid block.
/// `p4` outranks the head (its own switch met a read fault); with the re-entry
/// due the comparison leaves it alone, and without it takes it.
#[test]
fn no_comparison_while_a_re_entry_is_due() {
    let (_, _, a2, z3) = zero_tip_chain();
    let x3 = alt(3, a2.view().hash(), 1, 1, 1, 82, false);
    let p4 = alt(4, x3.view().hash(), 0, 1, 3, 83, false);
    let (mut bc, _, _, _) = failing_zero_tip_chain();
    assert_eq!(receive(&mut bc, &p4), ReceiveBlockOutcome::AcceptedSilently);
    bc.storage.failing_slot = slot(&bc, &p4);
    bc.storage.reads_left.set(1);
    bc.storage.failures_left.set(1);
    assert_eq!(receive(&mut bc, &x3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, z3.view().hash()), "precondition: kept");
    let winner = Some(slot(&bc, &p4));
    bc.reentry_due = true;
    bc.compare_and_switch([winner, None]);
    assert!(bc.reentry_due, "left to the root");
    assert_eq!(head_of(&bc), (3, z3.view().hash()));
    bc.reentry_due = false;
    bc.compare_and_switch([winner, None]);
    assert_eq!(head_of(&bc), (4, p4.view().hash()));
}

/// AC7.4 (deferred-work 674) — no continuation step runs while a re-entry is
/// due: `a5` waits Stored on the head `a4` after a read fault; with the
/// re-entry due the drive leaves it, and without it takes it (its
/// child `a6` lifts FR9's pacing hold on it).
#[test]
fn no_continuation_while_a_re_entry_is_due() {
    let (mut bc, _, _, a3) = failing_two_creator_chain();
    let a4 = alt(4, a3.view().hash(), 0, 0, 1, 130, false);
    let a5 = alt(5, a4.view().hash(), 1, 1, 0, 131, false);
    let a6 = alt(6, a5.view().hash(), 0, 0, 1, 132, false);
    for blk in [&a6, &a5] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    bc.storage.failing_slot = slot(&bc, &a5);
    bc.storage.failures_left.set(1);
    assert_eq!(receive(&mut bc, &a4), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (4, a4.view().hash()), "precondition");
    assert_eq!(status_of(&bc, &a5), Some(BlockStatus::Stored));
    bc.reentry_due = true;
    bc.drive_forward_extension();
    assert_eq!(head_of(&bc), (4, a4.view().hash()));
    bc.reentry_due = false;
    bc.drive_forward_extension();
    assert_eq!(head_of(&bc), (5, a5.view().hash()));
}
