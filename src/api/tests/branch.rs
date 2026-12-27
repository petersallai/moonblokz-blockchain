//! Story 9.3 AC6 / AC7 (DEC-537, DEC-538): the off-chain own run's branch
//! projection and the classification recorded at each own emission.

use super::creation::PARKED;
use super::fact::LongStorage;
use super::*;
use crate::approval::test_seams::{BRANCH_PROJECTIONS, counted};

/// Asserts that every live projection and every structure the projection
/// must not move is the same on `a` and `b` — a snapshot comparison in the
/// test, never in code (AC6).
fn same_live_state<S: StorageTrait, T: StorageTrait>(a: &Chain16<S>, b: &Chain16<T>, what: &str) {
    assert!(a.node_info == b.node_info, "{what}: node_info");
    assert!(a.vote_engine == b.vote_engine, "{what}: votes");
    assert_eq!(a.circulating_currency, b.circulating_currency, "{what}");
    assert_eq!(a.active_branch_value, b.active_branch_value, "{what}");
    assert_eq!(a.active_open_run, b.active_open_run, "{what}");
    assert_eq!(head_of(a), head_of(b), "{what}");
    assert_eq!(a.snake_chain_tail_idx, b.snake_chain_tail_idx, "{what}");
    assert_eq!(a.next_obligation, b.next_obligation, "{what}");
    assert_eq!(
        (a.mempool.entry_count(), a.mempool.byte_usage()),
        (b.mempool.entry_count(), b.mempool.byte_usage()),
        "{what}: mempool"
    );
    for node in 0..16 {
        assert_eq!(a.active_set.count(node), b.active_set.count(node), "{what}");
    }
    for idx in 0..32u32 {
        assert_eq!(
            a.blocks
                .get(idx)
                .map(|e| (*e.hash(), e.status(), e.is_on_active_chain())),
            b.blocks
                .get(idx)
                .map(|e| (*e.hash(), e.status(), e.is_on_active_chain())),
            "{what}: slot {idx}"
        );
        for bit in 0..Chain16::<S>::UTXO_BITFIELD_WIDTH as usize {
            assert_eq!(
                a.blocks.utxo_available(idx, bit),
                b.blocks.utxo_available(idx, bit),
                "{what}: slot {idx} bit {bit}"
            );
        }
    }
}

/// [`config_run_chain`]'s off-chain own run over `storage`: node #2's
/// deviation `d` at #23 held beside node #0's heavier deviation `y` on the
/// same `u` (9.2's `the_sibling_runs_replays_are_built_at_its_off_chain_tip`
/// world). `d`'s next position, #24, drops the chain-config #8. Returns the
/// peer `g` (holding both), the local node, the blocks #0..=#22, `d`, `y`.
pub(super) fn off_chain_run_on<S: StorageTrait>(
    storage: S,
) -> (
    Chain16<LongStorage>,
    Chain16<S>,
    std::vec::Vec<Block>,
    Block,
    Block,
) {
    let (mut g, mut l, blocks) = config_run_chain_on(2, storage);
    l.replenishment_at = PARKED;
    let d = deviation_after(&g, &blocks[22], 2, 1);
    let y = deviation_after(&g, &blocks[22], 0, 4);
    for block in [&d, &y] {
        assert_eq!(
            receive(&mut g, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(
            receive(&mut l, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(
        head_of(&l),
        (CONFIG_RUN_P, y.view().hash()),
        "y the heavier"
    );
    (g, l, blocks, d, y)
}

/// Every node's balance, accumulated vote and seeded flag, the watermark and
/// the circulating currency: the derived state two nodes on the same branch
/// share (seed sources are slot indices, local to each node).
fn derived(bc: &Chain16<impl StorageTrait>) -> std::vec::Vec<(u64, u64, bool)> {
    let mut out: std::vec::Vec<(u64, u64, bool)> = (0..16)
        .map(|n| {
            (
                bc.node_info.balance_of(n),
                u64::from(bc.vote_engine.accumulated_vote_of(n)),
                bc.node_info.is_seeded(n),
            )
        })
        .collect();
    out.push((
        u64::from(bc.node_info.max_known_node_id()),
        exposed(bc.circulating_currency),
        bc.active_open_run == NO_OPEN_RUN,
    ));
    out
}

fn exposed(total: u128) -> u64 {
    u64::try_from(total).unwrap_or(u64::MAX)
}

/// AC6 — the projection leaves every live projection as it found it: after
/// a projection whose consumer ran, and after D2's recording, the node's
/// state equals a twin's that never projected. The consumer saw `d`'s
/// branch exactly: the derived state of a peer that holds `d` alone as its
/// head.
#[test]
fn the_projection_restores_every_live_projection() {
    roomy(|| {
        let (_, mut l, blocks, d, y) = off_chain_run_on(long_storage(2));
        let (_, twin, _, _, _) = off_chain_run_on(long_storage(2));
        let mut on_d = peer_on(3, long_storage(3), &blocks);
        assert_eq!(
            receive(&mut on_d, &d),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_ne!(derived(&on_d), derived(&l), "precondition: y and d differ");
        let d_idx = slot(&l, &d);
        let mut seen = None;
        let outcome = l.branch_projection(d_idx, |bc| seen = Some(derived(bc)));
        assert!(matches!(outcome, Projected::Done));
        assert_eq!(seen, Some(derived(&on_d)), "d's branch, exactly");
        assert_eq!(head_of(&l), (CONFIG_RUN_P, y.view().hash()));
        same_live_state(&l, &twin, "after the projection");
        l.record_run_obligation(d_idx);
        assert_eq!(
            (l.run_obligation, l.run_obligation_tip),
            (Some(TailObligation::ChainConfig), d_idx)
        );
        same_live_state(&l, &twin, "after the classification");
    });
}

/// AC6 (DEC-205) — a fault before the consumer restores and refuses (the
/// state equals the twin's); a fault while restoring is `RestoreFailed`,
/// and through the own emission it re-enters Collecting at the root, which
/// re-derives the projections (Ready again, nothing emitted).
#[test]
fn a_failed_restore_re_enters_collecting() {
    roomy(|| {
        let (_, twin, _, _, _) = off_chain_run_on(long_storage(2));
        let mut restore_failed_at = None;
        for reads in 0..6 {
            let (_, mut l, _, d, y) = off_chain_run_on(failing_long_storage(2));
            let d_idx = slot(&l, &d);
            l.storage.failing_slot = slot(&l, &y);
            l.storage.reads_left.set(reads);
            l.storage.failures_left.set(1);
            let mut ran = false;
            match l.branch_projection(d_idx, |_| ran = true) {
                Projected::Done => assert_eq!(l.storage.failures_left.get(), 1, "{reads}"),
                Projected::Refused => {
                    assert!(!ran, "reads {reads}: refused before the consumer");
                    same_live_state(&l, &twin, "refused");
                }
                Projected::RestoreFailed => {
                    assert!(ran, "reads {reads}: the fault hit the restore");
                    restore_failed_at.get_or_insert(reads);
                }
            }
        }
        assert!(restore_failed_at.is_some(), "a restore failed");
        // The own emission projects twice: to build the replay, then to record
        // the next position's obligation. Each of the two restores can fail.
        let (mut reentered, mut stored) = (0, 0);
        for reads in 0..6 {
            let (_, mut l, _, d, y) = off_chain_run_on(failing_long_storage(2));
            let held = l.blocks.len();
            let d_idx = slot(&l, &d);
            accumulate(&mut l, &d, d_idx, 1);
            let due = l.t_accept + insertion_delay(&l);
            l.last_emit_ms = l.t_accept;
            assert_eq!(l.run_step(due), Some((d_idx, ApprovalStep::Replay)));
            l.storage.failing_slot = slot(&l, &y);
            l.storage.reads_left.set(reads);
            l.storage.failures_left.set(1);
            let exits = counted(&READY_EXITS);
            logging::listen();
            let (outcome, _) = l.on_tick(due);
            assert!(!l.reentry_due, "consumed at the root");
            let lines = logging::heard();
            let told = |text: &str| {
                !cfg!(feature = "logging") || lines.iter().any(|line| line.contains(text))
            };
            let restore_failed = told("from=ready to=collecting cause=projection-restore head=");
            if counted(&READY_EXITS) == exits {
                continue;
            }
            reentered += 1;
            assert!(restore_failed, "reads {reads}");
            // Before the block is made, or after: it is stored then.
            let made = l.blocks.len() > held;
            stored += usize::from(made);
            let text = match made {
                false => "not-created kind=chain-config seq=24 step=restore cause=re-entry",
                true => "INFO created block=24:",
            };
            assert!(told(text), "{lines:?}");
            assert_eq!(l.storage.failures_left.get(), 0, "the fault was hit");
            assert!(
                !matches!(outcome, TickOutcome::SendCreatedBlock(_)),
                "{outcome:?}"
            );
            assert!(l.is_ready(), "the re-entry reached Ready again");
            // The mempool restarts empty (DEC-315).
            assert_eq!(l.mempool.entry_count(), 0);
            assert_eq!(derived(&l), derived(&twin), "re-derived");
        }
        assert_eq!((reentered, stored), (2, 1));
    });
}

/// AC7 (DEC-538) — the registry evaluates no projection per root: with the
/// classification recorded at the opening (one projection), the roots and
/// ticks before the replay is due, paced by FR29 (ID 27), run none — the
/// run step answers from RAM; the due replay's emission runs two (its
/// content, then its own classification).
#[test]
fn no_root_projects_the_branch() {
    roomy(|| {
        let (_, mut l, _, d, _) = off_chain_run_on(long_storage(2));
        let d_idx = slot(&l, &d);
        let projections = || counted(&BRANCH_PROJECTIONS);
        let before = projections();
        accumulate(&mut l, &d, d_idx, 1);
        assert_eq!(
            projections(),
            before + 1,
            "the classification at the opening"
        );
        let due = l.t_accept + insertion_delay(&l);
        l.last_emit_ms = l.t_accept;
        for now in [due - 3, due - 2, due - 1] {
            assert_eq!(
                l.run_step(now),
                Some((d_idx, ApprovalStep::WaitUntil(due))),
                "paced (FR29, ID 27)"
            );
            logging::next_waits_for(&mut l, now, "approval");
            let (outcome, _) = l.on_tick(now);
            assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
        }
        assert_eq!(projections(), before + 1, "none per root");
        let (outcome, _) = l.on_tick(due);
        let replay = created(&l, outcome);
        assert_eq!(replay.view().sequence(), CONFIG_RUN_P + 1);
        assert_eq!(projections(), before + 3, "the emission's two");
    });
}

/// AC7 (DEC-538, the tip-index guard) — once the own replay at #24 is
/// emitted off the active chain its classification names it; with that top
/// own block removed under the surviving `d` (forced: FR9's deletion), the
/// run's tip is `d` again, which no recorded classification names: the run
/// holds — no evidence, no replay — even with the package complete.
#[test]
fn a_tip_the_classification_does_not_name_holds() {
    roomy(|| {
        let (_, mut l, _, d, _) = off_chain_run_on(long_storage(2));
        let d_idx = slot(&l, &d);
        accumulate_package(&mut l, &d, d_idx);
        let due = l.t_accept + insertion_delay(&l);
        l.last_emit_ms = l.t_accept;
        let (outcome, _) = l.on_tick(due);
        let replay = created(&l, outcome);
        let r_idx = slot(&l, &replay);
        assert_eq!(l.run_obligation_tip, r_idx);
        assert_eq!(
            l.run_obligation,
            Some(TailObligation::ChainConfig),
            "#25 drops #9"
        );
        l.delete_offender(r_idx, None, crate::logging::cause("forged"));
        assert_eq!(l.evidence_run_tip(d_idx, CONFIG_RUN_P), None, "no tip");
        let stored = l.blocks.len();
        for now in [due, due + insertion_delay(&l)] {
            assert_eq!(l.run_step(now), None);
            let (outcome, _) = l.on_tick(now);
            assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
        }
        assert_eq!(l.blocks.len(), stored, "nothing built on d");
    });
}

/// Story 9.3 review P1 (DEC-538) — the recorded tip names a slot: once
/// the own replay at #25 is deleted and a block is admitted into its freed
/// slot (here the same replay received back; the table cannot tell it from
/// another own block), the recorded classification no longer names it —
/// the admission clears the pair, and the run holds as for any tip the
/// node did not record.
#[test]
fn a_refilled_slot_does_not_keep_the_classification() {
    roomy(|| {
        let (_, mut l, _, d, _) = off_chain_run_on(long_storage(2));
        let d_idx = slot(&l, &d);
        accumulate_package(&mut l, &d, d_idx);
        let due = l.t_accept + insertion_delay(&l);
        l.last_emit_ms = l.t_accept;
        let (outcome, _) = l.on_tick(due);
        let replay = created(&l, outcome);
        let r_idx = slot(&l, &replay);
        assert_eq!(
            (l.run_obligation, l.run_obligation_tip),
            (Some(TailObligation::ChainConfig), r_idx)
        );
        l.delete_offender(r_idx, None, crate::logging::cause("forged"));
        receive(&mut l, &replay);
        assert_eq!(slot(&l, &replay), r_idx, "the freed slot refilled");
        assert_eq!((l.run_obligation, l.run_obligation_tip), (None, NONE_REF));
        assert_eq!(l.run_step(due + insertion_delay(&l)), None, "holds");
    });
}

/// Story 10.1 (DEC-594) — the same slot refilled by another node's block: the
/// recorded tip does not name it, and every step leaves the indices
/// consistent, the freed slot in between included.
#[test]
fn a_slot_refilled_by_another_node_is_not_the_runs_tip() {
    roomy(|| {
        let (g, mut l, blocks, d, _) = off_chain_run_on(long_storage(2));
        let d_idx = slot(&l, &d);
        accumulate_package(&mut l, &d, d_idx);
        let due = l.t_accept + insertion_delay(&l);
        l.last_emit_ms = l.t_accept;
        let (outcome, _) = l.on_tick(due);
        let r_idx = slot(&l, &created(&l, outcome));
        assert_eq!(l.run_obligation_tip, r_idx);
        consistent(&l);
        l.delete_offender(r_idx, None, crate::logging::cause("forged"));
        assert_eq!(l.run_obligation_tip, r_idx, "it names the freed slot");
        consistent(&l);
        let foreign = deviation_after(&g, &blocks[22], 0, 5);
        receive(&mut l, &foreign);
        assert_eq!(slot(&l, &foreign), r_idx, "the freed slot refilled");
        consistent(&l);
    });
}

/// AC7 (DEC-538) — a run that moves from the active chain to off it and
/// back keeps the right classification: `d` opened as the head records the
/// head's (ChainConfig, #24 drops #8); the heavier `y` moves the run off the
/// active chain, where the recorded byte is what an exact projection of
/// `d`'s branch gives; the off-chain replays record theirs (#25, #26 drop
/// #9, #10: ChainConfig; #27 drops #11: nothing), so the evidence follows
/// the last at once (no false `WaitUntil`) and moves the node back onto
/// `d`'s branch, which a peer follows.
#[test]
fn a_run_keeps_its_classification_off_the_active_chain_and_back() {
    roomy(|| {
        let (mut g, mut l, blocks) = config_run_chain(2);
        l.replenishment_at = PARKED;
        let d = deviation_after(&g, &blocks[22], 2, 1);
        let y = deviation_after(&g, &blocks[22], 0, 4);
        assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
        let d_idx = slot(&l, &d);
        assert_eq!(l.active_chain_head_idx, d_idx, "d the head");
        accumulate_package(&mut l, &d, d_idx);
        assert_eq!(
            (l.run_obligation, l.run_obligation_tip),
            (Some(TailObligation::ChainConfig), d_idx),
            "recorded on the head"
        );
        for chain in [&mut g, &mut l] {
            receive(chain, &y);
        }
        receive(&mut g, &d);
        assert_eq!(
            head_of(&l),
            (CONFIG_RUN_P, y.view().hash()),
            "off the chain"
        );
        let mut exact = None;
        assert!(matches!(
            l.branch_projection(d_idx, |bc| exact = bc.obligation_after(d_idx)),
            Projected::Done
        ));
        assert_eq!(
            exact, l.run_obligation,
            "the byte is the branch's exact one"
        );
        assert_eq!(
            l.evidence_run_tip(d_idx, CONFIG_RUN_P),
            Some((d_idx, Ok(TailObligation::ChainConfig)))
        );
        let delay = insertion_delay(&l);
        let mut emitted = l.t_accept;
        l.last_emit_ms = emitted;
        let mut last = d_idx;
        for k in 0..3usize {
            let due = emitted + delay;
            assert_eq!(
                l.run_step(due),
                Some((last, ApprovalStep::Replay)),
                "replay {k}"
            );
            let (outcome, _) = l.on_tick(due);
            let replay = created(&l, outcome);
            assert_eq!(replay.view().payload(), blocks[8 + k].view().payload());
            assert_eq!(status_of(&l, &replay), Some(BlockStatus::Connected));
            assert_eq!(
                receive(&mut g, &replay),
                ReceiveBlockOutcome::AcceptedSilently
            );
            last = slot(&l, &replay);
            let owed = if k < 2 {
                TailObligation::ChainConfig
            } else {
                TailObligation::None
            };
            assert_eq!((l.run_obligation, l.run_obligation_tip), (Some(owed), last));
            emitted = due;
        }
        assert_eq!(
            l.run_step(emitted),
            Some((last, ApprovalStep::Evidence)),
            "nothing owed: the evidence at once"
        );
        let (outcome, _) = l.on_tick(emitted);
        let evidence = created(&l, outcome);
        assert_eq!(
            head_of(&l),
            (CONFIG_RUN_P + 4, evidence.view().hash()),
            "back"
        );
        assert_eq!(
            receive(&mut g, &evidence),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(head_of(&g), head_of(&l));
    });
}
