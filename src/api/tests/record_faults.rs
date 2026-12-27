//! The causes that only a storage fault gives, and what a record says when a
//! fault ends a call another way (Story 11.6).

use super::branch::off_chain_run_on;
use super::head_mark::{corrupt, orphan, slot_in, world};
use super::intake::transfer_by;
use super::logging::{heard, heard_of, listen, said};
use super::mempool_drive::{accepted, hash_of, put, submit, transfers_block};
use super::proposer::failing_proposer;
use super::redissemination::{one, own};
use super::twin_producer::twin_chain_over;
use super::*;
use std::collections::BTreeSet;
use std::string::{String, ToString};

const ON: bool = cfg!(feature = "logging");

/// Every `<record> … step/cause` that `run` tells when the reads of one slot
/// fail, once or for good, from any read on.
fn sweep(
    mut world: impl FnMut() -> Chain16<FailingLongStorage>,
    mut run: impl FnMut(&mut Chain16<FailingLongStorage>),
) -> BTreeSet<String> {
    let mut told = BTreeSet::new();
    let slots = world().blocks.len() as u32;
    for slot in 0..slots {
        for lasting in [false, true] {
            for reads in 0..40 {
                let mut bc = world();
                bc.storage.failing_slot = slot;
                bc.storage.reads_left.set(reads);
                let left = if lasting { u32::MAX } else { 1 };
                bc.storage.failures_left.set(left);
                listen();
                run(&mut bc);
                for line in heard() {
                    let mut words = line.split(' ').skip(1);
                    let record = words.next().unwrap_or_default();
                    if ["not-created", "approval", "support", "created"].contains(&record) {
                        let of = |key: &str| {
                            let value = line.split(' ').find_map(|word| word.strip_prefix(key));
                            value.unwrap_or("-").to_string()
                        };
                        told.insert(std::format!(
                            "{record} {} {} {}",
                            of("state="),
                            of("step="),
                            of("cause=")
                        ));
                    }
                }
                if bc.storage.failures_left.get() == left {
                    break;
                }
            }
        }
    }
    told
}

/// The words of `told` are exactly `want`, none in a build without records.
fn tells(told: BTreeSet<String>, want: &[&str]) {
    let want: BTreeSet<String> = want.iter().map(|w| w.to_string()).collect();
    assert_eq!(told, if ON { want } else { BTreeSet::new() });
}

/// The local node's run on [`config_run_chain`] with one support, at its first
/// replay: on the active chain, or beside a heavier block.
fn replaying(direct: bool) -> Chain16<FailingLongStorage> {
    let storage = failing_long_storage(2);
    let (mut l, d) = if direct {
        let (g, mut l, blocks) = config_run_chain_on(2, storage);
        l.replenishment_at = u64::MAX;
        let d = deviation_after(&g, &blocks[22], 2, 1);
        receive(&mut l, &d);
        (l, d)
    } else {
        let (_, l, _, d, _) = off_chain_run_on(storage);
        (l, d)
    };
    let d_idx = slot(&l, &d);
    accumulate(&mut l, &d, d_idx, 1);
    l.last_emit_ms = l.t_accept;
    l
}

fn replay_tick(l: &mut Chain16<FailingLongStorage>) {
    let due = l.t_accept + insertion_delay(l);
    l.on_tick(due);
}

/// Record 18 of the approval evidence, for every read that can fail.
#[test]
fn an_evidence_names_the_fault_that_stopped_it() {
    roomy(|| {
        let evidence = |l: &mut Chain16<FailingLongStorage>| {
            l.replenishment_at = u64::MAX;
            let due = l.t_accept + 10 * insertion_delay(l);
            l.on_tick(due);
        };
        tells(
            sweep(|| failing_proposer().0, evidence),
            &[
                "created - - -",
                "not-created - build unreadable",
                "not-created - not-head storage-read",
                "not-created - project rewind",
                "not-created - project unreadable",
                "not-created - restore re-entry",
            ],
        );
    });
}

/// The same for a run's replay beside the active chain, which is stored and
/// told before the comparison that a fault can end.
#[test]
fn a_side_replay_names_the_fault_that_stopped_it() {
    roomy(|| {
        let mut told = sweep(|| replaying(false), replay_tick);
        // After a re-entry the same call judges the heavier block again.
        told.retain(|line| !line.starts_with("support "));
        tells(
            told,
            &[
                "created - - -",
                "not-created - build unreadable",
                "not-created - project rewind",
                "not-created - restore re-entry",
            ],
        );
    });
}

#[test]
fn a_direct_replay_names_the_fault_that_stopped_it() {
    roomy(|| {
        tells(
            sweep(|| replaying(true), replay_tick),
            &[
                "created - - -",
                "not-created - build unreadable",
                "not-created - not-head storage-read",
            ],
        );
    });
}

#[test]
fn a_fact_block_names_the_fault_that_stopped_it() {
    tells(
        sweep(
            || twin_chain_over(failing_long_storage(0)),
            |l| {
                super::creation::tick(l, 1_000);
            },
        ),
        &[
            "created - - -",
            "not-created - build twin-unjudged",
            "not-created - build unreadable",
            "not-created - not-head storage-read",
        ],
    );
}

/// Record 20: the own evidence ends the approval, stored or active; neither is
/// an approval given up.
#[test]
fn an_own_evidence_that_is_not_the_head_gives_nothing_up() {
    roomy(|| {
        let mut stored = 0;
        for slot in 0..failing_proposer().0.blocks.len() as u32 {
            let (mut l, _, _) = failing_proposer();
            l.replenishment_at = u64::MAX;
            let held = l.blocks.len();
            l.storage.failing_slot = slot;
            let due = l.t_accept + 10 * insertion_delay(&l);
            listen();
            l.on_tick(due);
            if l.blocks.len() == held || l.active_chain_head_idx as usize >= held {
                continue;
            }
            stored += 1;
            l.storage.failing_slot = NONE_REF;
            // The approval is over by the bound of the run as well.
            l.non_conflict.raise_floor(CONFIG_RUN_P);
            l.on_tick(due + 1);
            said::<&str>(&["approval"], &[]);
        }
        assert!(stored > 0);
    });
}

/// Record 20: each approval has its own end, also of two at one position.
#[test]
fn two_approvals_at_one_position_have_two_ends() {
    let (_, mut l, _, d, d_idx) = proposer_chain(5);
    l.open_own_approval(d_idx);
    listen();
    l.open_own_approval(d_idx);
    l.non_conflict.raise_floor(6);
    l.on_tick(1);
    let lines = heard();
    let ends: std::vec::Vec<_> = lines
        .iter()
        .filter(|line| line.contains("state=given-up"))
        .filter_map(|line| line.split(' ').find(|word| word.starts_with("cause=")))
        .collect();
    let want: &[&str] = if ON {
        &["cause=replaced", "cause=below-floor"]
    } else {
        &[]
    };
    assert_eq!(ends, want, "{:?}", d.view().hash());
}

/// Record 20 for every read that can fail while an approval opens.
#[test]
fn an_approval_names_the_fault_that_kept_it_closed() {
    roomy(|| {
        let own_head = || {
            let (g, mut l, blocks) = config_run_chain_on(2, failing_long_storage(2));
            receive(&mut l, &deviation_after(&g, &blocks[22], 2, 1));
            l
        };
        tells(
            sweep(own_head, |l| l.open_own_approval(l.active_chain_head_idx)),
            &["approval opened - -", "approval not-opened - unreadable"],
        );
    });
}

/// Record 20: no approval opens where no subgroup is left.
#[test]
fn an_approval_without_a_subgroup_is_told() {
    let (g, mut l, blocks) = support_chain(5);
    let d = deviation_after(&g, &blocks[5], 5, 1);
    receive(&mut l, &d);
    let d_idx = slot(&l, &d);
    // Nobody is active in the window.
    for node in 0..16 {
        while l.active_set.count(node) > 0 {
            l.active_set.remove(node);
        }
    }
    listen();
    l.open_own_approval(d_idx);
    super::logging::told_once("WARN approval state=not-opened", &d, "cause=no-subgroup");
}

/// Record 23 and 19: what a Ready node told is new again when it comes back.
#[test]
fn a_node_that_left_ready_tells_again() {
    let (_, mut l, _) = support_chain(2);
    l.active_set.add(u32::MAX);
    l.on_tick(1);
    listen();
    l.on_tick(2);
    said::<&str>(&["support-off"], &[]);
    let _ = l.grace_told.changes_to(1);
    l.reenter_collecting();
    assert_eq!(l.grace_told.changes_to(1), ON);
    assert_eq!(l.support_off_told.changes_to(()), ON);
}

/// Record 28 (DEC-653, DEC-584): the block above a lost slot does not know its
/// parent until the slot is released at the end of the call, so that call asks
/// for nothing; the next one asks for a block that exists.
#[test]
fn a_waiting_release_asks_for_no_parent() {
    let (mut bc, a, r) = world();
    let now = 9_000_000_000;
    receive(&mut bc, &orphan(9, 1));
    corrupt(&mut bc, &r[0]);
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let idx = slot_in(&bc.storage, &r[0]);
    assert!(bc.read_slot(idx, &mut buf).is_err());
    let (outcome, next) = bc.on_tick(now);
    assert!(!matches!(
        outcome,
        TickOutcome::SendParentRecoveryRequest(_)
    ));
    assert!(matches!(next, NextCall::At(at) if at <= now), "at once");
    let (outcome, _) = bc.on_tick(now);
    let TickOutcome::SendParentRecoveryRequest(request) = outcome else {
        panic!("{outcome:?}");
    };
    assert_ne!(request.missing_parent_hash(), &[0; 32]);
    assert!(bc.is_ready() && head_of(&bc).0 == a.len() as u32 - 1);
}

/// Records 11 and 13: two lost slots, the second met while the first waits.
/// Both are released as lost; none leaves the tree as unreadable.
#[test]
fn a_second_lost_slot_is_released_too() {
    let (mut bc, _, r) = world();
    let waiting = orphan(9, 1);
    receive(&mut bc, &waiting);
    for lost in [&r[1], &waiting] {
        corrupt(&mut bc, lost);
    }
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let idx = slot_in(&bc.storage, &r[1]);
    assert!(bc.read_slot(idx, &mut buf).is_err());
    bc.reentry_due = true;
    listen();
    bc.on_tick(1);
    let lines = heard();
    let released = lines
        .iter()
        .filter(|l| l.contains(" slot-released "))
        .count();
    assert_eq!(released, if ON { 2 } else { 0 }, "{lines:?}");
    assert!(!lines.iter().any(|line| line.contains("cause=unreadable")));
    assert!(bc.blocks.get(idx).is_none());
}

/// Records 29 and 30: a call that ends outside Ready emptied the mempool, so it
/// answers with no transaction and sends none again.
#[test]
fn a_call_that_leaves_ready_answers_with_nothing() {
    let lose = |bc: &Chain16<UtxoStorage>| {
        let idx = bc.ancestor_at(bc.active_chain_head_idx, 2);
        bc.slot_faults
            .corrupt
            .set(idx.ok().flatten().expect("active"));
    };
    let entry = one(TEST_TRANSFER_FEE + 1, 4, 1);
    let (mut bc, _) = faulty_utxo_genesis();
    submit(&mut bc, entry.as_bytes());
    lose(&bc);
    listen();
    super::exchange::ask(&mut bc, 3, &[], 0);
    assert!(!bc.is_ready());
    said(
        &["exchange", "tx-state"],
        &["DEBUG exchange state=not-answered cause=not-ready"],
    );

    let (mut bc, mint) = faulty_utxo_genesis();
    submit(&mut bc, entry.as_bytes());
    let b5 = transfers_block(&bc, 5, &mint, &[&own(TEST_TRANSFER_FEE, 4, 9)]);
    lose(&bc);
    listen();
    receive(&mut bc, &b5);
    assert!(!bc.is_ready());
    said::<&str>(&["resent"], &[]);
}

/// Record 27: a block that holds another variant of an entry (one key, other
/// bytes) is named as that, when it joins and when it is undone.
#[test]
fn a_variant_is_told_from_the_transaction() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let [inside, held] =
        [0, 1].map(|more| transfer_by(0, 1, 1, 7, 4, TEST_TRANSFER_FEE + more, 1, 0));
    let b5 = transfers_block(&bc, 5, &mint, &[&inside]);
    put(&mut bc, held.as_bytes(), true, false);
    let line = |tx: &NodeTransfer, change: &str| {
        std::format!(
            "DEBUG tx-state tx={} change={change} cause=variant block={}",
            super::records::hex(&hash_of(tx.as_bytes())),
            super::logging::name(&b5)
        )
    };
    listen();
    assert!(accepted(&receive(&mut bc, &b5)));
    said(&["tx-state"], &[line(&held, "in-block")]);
    put(&mut bc, held.as_bytes(), true, false);
    listen();
    assert_eq!(bc.undo_active_head(), Ok(()));
    said(&["tx-state"], &[line(&inside, "not-fitted")]);
    // The transaction itself is held already: nothing happens to it.
    let (mut bc, _) = faulty_utxo_genesis();
    receive(&mut bc, &b5);
    put(&mut bc, inside.as_bytes(), true, false);
    listen();
    assert_eq!(bc.undo_active_head(), Ok(()));
    said::<&str>(&["tx-state"], &[]);
}

/// Record 33: the trial of a transaction whose output is missing says so; what
/// follows from it depends on where the transaction came from (DEC-620).
#[test]
fn a_trial_names_an_unavailable_output() {
    let (mut bc, _) = faulty_utxo_genesis();
    let tx = utxo_tx(5, &[(4, 99, 60 + CX_FEE)], None, &[Err((0, 60))]);
    let view = TransactionView::from_bytes(tx.as_bytes()).expect("a transaction");
    listen();
    let _ = bc.submit_local_transaction(view, 0);
    assert!(heard_of(" verdict=unavailable cause="));
}

/// Record 25: a drop that runs when the node is Ready again starts again.
#[test]
fn a_running_credit_drop_is_told_on_the_way_to_ready() {
    let (mut bc, a2, head) = super::fact::long_chain(3);
    let y = super::fact::twin_y(&a2);
    receive(&mut bc, &y);
    let fact = super::fact::fact_at(&bc, 3, head, &y);
    receive(&mut bc, &fact);
    let line = std::format!(
        "INFO credit-drop state=starts creator=1 fact={}",
        super::logging::name(&fact)
    );
    let mut prev = fact.view().hash();
    let h = bc.verification_horizon().expect("configured");
    for seq in 4..=4 + h {
        if seq > 4 {
            let next = by_top(&bc, &alt(seq, prev, 0, 0, 2, 31, false));
            receive(&mut bc, &next);
            prev = next.view().hash();
        }
        listen();
        bc.reenter_collecting();
        assert!(bc.is_ready());
        let runs = seq < 4 + h;
        said(
            &["credit-drop"],
            if runs {
                core::slice::from_ref(&line)
            } else {
                &[]
            },
        );
    }
}

/// Record 32: the fill meets the same entry at every attempt; once.
#[test]
fn a_refusal_of_the_builder_is_told_once() {
    let bc = super::creation::creator(1);
    let head = bc.active_chain_head_idx;
    listen();
    for _ in 0..3 {
        bc.record_fill_guard(head);
    }
    let block = {
        let entry = bc.blocks.get(head).expect("held");
        std::format!("{}:{}", entry.sequence(), super::records::hex(entry.hash()))
    };
    said(
        &["impossible"],
        &[std::format!(
            "ERROR impossible site=fill-builder head={block}"
        )],
    );
}

/// Record 21: a block that deviates from nothing asks for no support, so none
/// is withheld (AC1.5).
#[test]
fn no_support_is_withheld_from_a_regular_block() {
    let (g, mut l, blocks) = support_chain(3);
    listen();
    receive(&mut l, &normal_after(&g, &blocks[5], 1, 3));
    assert_eq!(head_of(&l).0, 6);
    said::<&str>(&["support"], &[]);
}

/// AC7.1: the paths of records 17, 18, 20 to 22, 24, 25, 28 and 30 give the
/// same outcomes, deadlines, heads and reads in both builds.
#[test]
fn records_of_support_and_runs_change_nothing() {
    roomy(|| {
        type Step = (String, Option<u64>, u32, usize, u32);
        let mut seen: std::vec::Vec<Step> = std::vec::Vec::new();
        fn step<S: StorageTrait>(
            bc: &Chain16<S>,
            what: String,
            next: Option<NextCall>,
            reads: u32,
        ) -> Step {
            let what = what.chars().take_while(|c| c.is_alphanumeric()).collect();
            let at = match next {
                Some(NextCall::At(at)) => Some(at),
                _ => None,
            };
            let head = bc.blocks.get(bc.active_chain_head_idx);
            let head = head.map_or(0, BlockEntry::sequence);
            (what, at, head, bc.blocks.len(), reads)
        }
        listen();
        // The evidence, a replay beside the active chain, one on it, a fact
        // block with its credit drop, each with and without a fault.
        for fault in [None, Some(0), Some(9)] {
            let worlds = [
                (failing_proposer().0, 10),
                (replaying(false), 1),
                (replaying(true), 1),
                (twin_chain_over(failing_long_storage(0)), 1),
            ];
            for (mut l, delays) in worlds {
                if let Some(reads) = fault {
                    l.storage.failing_slot = l.active_chain_head_idx;
                    l.storage.reads_left.set(reads);
                }
                l.storage.reads.set(0);
                l.replenishment_at = u64::MAX;
                for k in 0..3 {
                    let due = l.t_accept + (delays + k) * insertion_delay(&l);
                    let (outcome, next) = l.on_tick(due);
                    let reads = l.storage.reads.replace(0);
                    seen.push(step(&l, std::format!("{outcome:?}"), Some(next), reads));
                }
            }
        }
        // A deviation supported, its sibling refused, a relayed support.
        set_grace_admits(true);
        let (g, mut l, blocks) = support_chain_on(3, failing_storage(3), 16, |_| {});
        let y = deviation_after(&g, &blocks[5], 5, 4);
        let x = deviation_after(&g, &blocks[5], 2, 1);
        for block in [&y, &x] {
            let now = unpaced_now(&mut l);
            let (outcome, next) = l.receive_block(block.view(), now);
            let reads = l.storage.reads.replace(0);
            seen.push(step(&l, std::format!("{outcome:?}"), Some(next), reads));
        }
        for k in 0..2 {
            let told = intake(
                &mut l,
                &support_by(0, 5 - 3 * k, 6, [&y, &x][k as usize].view().hash()),
            );
            let reads = l.storage.reads.replace(0);
            seen.push(step(&l, std::format!("{told:?}"), None, reads));
        }
        set_grace_admits(false);
        assert_eq!(heard().is_empty(), !ON);
        let seen: std::vec::Vec<_> = seen
            .iter()
            .map(|(what, at, head, blocks, reads)| (what.as_str(), *at, *head, *blocks, *reads))
            .collect();
        assert_eq!(
            seen,
            [
                ("SendCreatedBlock", Some(26761107), 27, 24, 49),
                ("SendMempoolReplenishmentRequest", Some(30700000), 27, 24, 2),
                ("Idle", Some(30700000), 27, 24, 2),
                ("SendCreatedBlock", Some(21840000), 23, 26, 29),
                ("SendCreatedBlock", Some(21840000), 23, 27, 44),
                ("SendCreatedBlock", Some(21840000), 23, 28, 59),
                ("SendCreatedBlock", Some(21300000), 24, 24, 6),
                ("SendCreatedBlock", Some(21376389), 25, 24, 6),
                ("SendCreatedBlock", Some(21376389), 26, 24, 5),
                ("SendCreatedBlock", Some(2461107), 4, 6, 10),
                ("SendMempoolReplenishmentRequest", Some(3700000), 4, 6, 3),
                ("Idle", Some(3700000), 4, 6, 3),
                ("Idle", Some(26761107), 26, 24, 5),
                ("Idle", Some(26761107), 26, 24, 5),
                ("SendMempoolReplenishmentRequest", Some(28000000), 26, 24, 5),
                ("Idle", Some(22261107), 23, 25, 5),
                ("Idle", Some(22261107), 23, 25, 4),
                ("SendMempoolReplenishmentRequest", Some(22740000), 23, 25, 4),
                ("Idle", Some(21376389), 23, 25, 4),
                ("Idle", Some(21376389), 23, 25, 2),
                ("SendMempoolReplenishmentRequest", Some(22600000), 23, 25, 2),
                ("Idle", Some(2461107), 3, 5, 2),
                ("Idle", Some(2461107), 3, 5, 2),
                ("SendMempoolReplenishmentRequest", Some(2940000), 3, 5, 2),
                ("SendCreatedBlock", Some(26761107), 27, 24, 49),
                ("SendMempoolReplenishmentRequest", Some(30700000), 27, 24, 2),
                ("Idle", Some(30700000), 27, 24, 2),
                ("SendCreatedBlock", Some(21840000), 23, 26, 29),
                ("SendCreatedBlock", Some(21840000), 23, 27, 26),
                (
                    "SendMempoolReplenishmentRequest",
                    Some(22740000),
                    23,
                    27,
                    10
                ),
                ("SendCreatedBlock", Some(21300000), 24, 24, 6),
                ("SendCreatedBlock", Some(21376389), 25, 24, 6),
                ("SendCreatedBlock", Some(21376389), 26, 24, 5),
                ("SendCreatedBlock", Some(2461107), 4, 6, 10),
                ("SendMempoolReplenishmentRequest", Some(3700000), 4, 6, 3),
                ("Idle", Some(3700000), 4, 6, 3),
                ("AcceptedAndSendSupport", Some(1285238), 6, 7, 11),
                ("AcceptedAndSendSupport", Some(1285238), 6, 8, 8),
                ("Accepted", None, 6, 8, 3),
                ("Accepted", None, 6, 8, 4),
            ]
        );
    });
}
