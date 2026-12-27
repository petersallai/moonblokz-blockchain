//! Tests of the FR64 records 17 to 30 and 33 (Story 11.6): one for each record
//! and each cause a test can reach.

use super::creation::{creator, pay, tick};
use super::exchange::ask;
use super::intake::{transfer_by, zero_transfer};
use super::logging::{heard, listen, name, said};
use super::mempool_drive::{
    failed_switch_world, fill_pool, hash_of, one_transfer, put, spend_of_mint, submit,
    transfers_block, txs_of,
};
use super::redissemination::{one, own};
use super::window::{ceiling_transfer, w6_extended_to};
use super::*;
use crate::api::creation::CreationError;
use crate::api::{AdmitError, Creation, SaveFailure};
use std::string::String;
use std::vec::Vec;

/// Whether this build writes records.
const ON: bool = cfg!(feature = "logging");

/// A hash as a record writes it.
pub(super) fn hex(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| std::format!("{b:02x}")).collect()
}

/// The transaction's name in a record.
fn tx(bytes: &[u8]) -> String {
    hex(&hash_of(bytes))
}

/// The lines at `debug!` and above since `listen` that name the transaction.
fn way(lines: &[String], bytes: &[u8]) -> Vec<String> {
    let name = std::format!("tx={}", tx(bytes));
    lines
        .iter()
        .filter(|line| {
            line.contains(&name) && !line.contains(" resent ") && !line.starts_with("TRACE")
        })
        .map(|line| {
            line.replace(&std::format!("{name} "), "")
                .trim_start_matches("DEBUG ")
                .into()
        })
        .collect()
}

fn goes(lines: &[String], bytes: &[u8], want: &[String]) {
    assert_eq!(way(lines, bytes), if ON { want } else { &[] });
}

fn answers(bytes: &[u8], from: &str, result: &str) {
    said(
        &["tx"],
        &[std::format!(
            "DEBUG tx tx={} from={from} {result}",
            tx(bytes)
        )],
    );
}

/// Record 26: one line for each transaction, with the exact cause, on the
/// radio and from the application.
#[test]
fn every_transaction_has_one_answer() {
    let (mut bc, mint) = faulty_utxo_genesis(); // h = 4, W = 16
    let on_chain = one_transfer(10, 4, TEST_TRANSFER_FEE, 0, 1);
    let b5 = transfers_block(&bc, 5, &mint, &[&on_chain]);
    assert!(super::mempool_drive::accepted(&receive(&mut bc, &b5)));
    let good = zero_transfer(4, 1, 1);
    let unknown_vote = zero_transfer(4, 7, 2);
    let future = zero_transfer(6, 1, 3);
    let beyond = zero_transfer(22, 1, 4);
    let self_vote = zero_transfer(4, 0, 5);
    let carry = utxo_tx(5, &[], None, &[Ok(5)]);
    for (bytes, result) in [
        (good.as_bytes(), "result=accepted cause=none"),
        (good.as_bytes(), "result=duplicate cause=held-already"),
        (
            on_chain.as_bytes(),
            "result=already-confirmed cause=on-chain",
        ),
        (
            unknown_vote.as_bytes(),
            "result=deferred cause=vote-target-unknown",
        ),
        (future.as_bytes(), "result=deferred cause=future-reference"),
        (beyond.as_bytes(), "result=rejected cause=beyond-horizon"),
        (
            self_vote.as_bytes(),
            "result=rejected cause=node-zero-self-vote",
        ),
        (carry.as_bytes(), "result=rejected cause=carry-forward"),
    ] {
        listen();
        submit(&mut bc, bytes);
        answers(bytes, "radio", result);
    }
    let fresh = zero_transfer(4, 1, 6);
    bc.storage.failing_read_slot = bc.active_chain_head_idx;
    listen();
    submit(&mut bc, fresh.as_bytes());
    answers(
        fresh.as_bytes(),
        "radio",
        "result=deferred cause=scan-unread",
    );
    bc.storage.failing_read_slot = NONE_REF;

    // An output that is spent: held on the radio, refused at the application.
    let spend = spend_of_mint(&[Ok(60)]);
    let o6 = complex_tx_block(6, b5.view().hash(), 0, 0, &[&spend]);
    let o6 = by_top(&bc, &o6);
    receive(&mut bc, &o6);
    let again = spend_of_mint(&[Ok(59)]);
    let view = || TransactionView::from_bytes(again.as_bytes()).expect("a transaction");
    listen();
    bc.submit_local_transaction(view(), 0);
    answers(
        again.as_bytes(),
        "local",
        "result=rejected cause=utxo-unavailable",
    );
    listen();
    bc.receive_transaction(view(), 0);
    answers(
        again.as_bytes(),
        "radio",
        "result=deferred cause=utxo-unavailable",
    );

    bc.lifecycle_phase = LifecyclePhase::Collecting;
    listen();
    submit(&mut bc, fresh.as_bytes());
    answers(
        fresh.as_bytes(),
        "radio",
        "result=not-ready cause=not-ready",
    );
}

/// Record 26: the causes that need another chain.
#[test]
fn a_transaction_no_block_can_carry_is_refused_with_its_cause() {
    let with = |set: &dyn Fn(&mut ChainConfigPayloadBuilder)| {
        support_chain_on(1, local_storage(1), TEST_W, |c| set(c)).1
    };
    let over = super::creation::complex_at(6, 0, 1, 1, &[Ok(1), Ok(2), Ok(3), Ok(4)]);
    let mut bc = with(&|c| {
        c.add_literal(parameter::MAX_BLOCK_UTXO_OUTPUT, &3u16.to_le_bytes())
            .ok()
            .expect("literal");
    });
    listen();
    submit(&mut bc, over.as_bytes());
    answers(
        over.as_bytes(),
        "radio",
        "result=rejected cause=too-many-outputs",
    );

    let (mut bc, _) = w6_extended_to(u32::MAX - 1);
    let last = ceiling_transfer(u32::MAX - 1, TEST_TRANSFER_FEE);
    listen();
    bc.receive_transaction(
        TransactionView::from_bytes(last.as_bytes()).expect("a transaction"),
        0,
    );
    answers(
        last.as_bytes(),
        "radio",
        "result=rejected cause=sequence-ceiling",
    );
}

/// AC5.4 — a transaction is followed by its hash from its arrival to its end.
#[test]
fn a_transaction_is_followed_by_its_hash() {
    // In a block.
    let (mut bc, mint) = faulty_utxo_genesis();
    let paid = one_transfer(10, 4, TEST_TRANSFER_FEE, 0, 1);
    listen();
    submit(&mut bc, paid.as_bytes());
    let b5 = transfers_block(&bc, 5, &mint, &[&paid]);
    receive(&mut bc, &b5);
    goes(
        &heard(),
        paid.as_bytes(),
        &[
            "tx from=radio result=accepted cause=none".into(),
            std::format!(
                "tx-state change=in-block cause=included block={}",
                name(&b5)
            ),
        ],
    );

    // Deferred by a block that spends its input, then through a switch: its
    // rival comes back, and both are sound on the new branch.
    let (mut bc, mint) = faulty_utxo_genesis();
    let variant = spend_of_mint(&[Ok(59)]);
    let o5_tx = spend_of_mint(&[Ok(60)]);
    listen();
    submit(&mut bc, variant.as_bytes());
    submit(&mut bc, o5_tx.as_bytes());
    let o5 = super::mempool_drive::o5_of(&bc, &mint);
    receive(&mut bc, &o5);
    let n5 = resign(
        &transfers_block(&bc, 5, &mint, &[&paid]),
        1,
        vote_snapshot(1000),
        NODE_ONE_KEY,
    );
    receive(&mut bc, &n5);
    assert_eq!(head_of(&bc), (5, n5.view().hash()), "switched");
    let lines = heard();
    let accepted = || String::from("tx from=radio result=accepted cause=none");
    let promoted = || std::format!("tx-state change=promoted cause=valid block={}", name(&n5));
    goes(
        &lines,
        variant.as_bytes(),
        &[
            accepted(),
            std::format!(
                "tx-state change=deferred cause=output-spent block={}",
                name(&o5)
            ),
            promoted(),
        ],
    );
    goes(
        &lines,
        o5_tx.as_bytes(),
        &[
            accepted(),
            std::format!(
                "tx-state change=in-block cause=included block={}",
                name(&o5)
            ),
            std::format!("tx-state change=returned cause=undone block={}", name(&o5)),
            promoted(),
        ],
    );
    if ON {
        // AC5.3: between the lines of the switch.
        let at = |text: &str| lines.iter().position(|l| l.contains(text)).expect("told");
        assert!(at(" switch from=") < at("change=returned"));
        assert!(at("change=returned") < at("switch-end"));
    }
}

/// AC5.4 — evicted, expired, and through an abandoned switch.
#[test]
fn a_transaction_is_followed_to_the_ends_that_are_no_block() {
    let (_, mut bc, _) = support_chain(3);
    listen();
    let sent: Vec<NodeTransfer> = (0..120u64).map(|c| zero_transfer(5, 1, c)).collect();
    for t in &sent {
        submit(&mut bc, t.as_bytes());
    }
    let lines = heard();
    let (mut evicted, mut refused) = (0, 0);
    for t in &sent {
        match way(&lines, t.as_bytes()).as_slice() {
            [arrival] if arrival.ends_with("result=rejected cause=no-room") => refused += 1,
            [arrival, gone] => {
                assert_eq!(arrival, "tx from=radio result=accepted cause=none");
                assert_eq!(gone, "tx-state change=evicted cause=capacity block=none");
                evicted += 1;
            }
            [arrival] => assert_eq!(arrival, "tx from=radio result=accepted cause=none"),
            other => assert!(!ON && other.is_empty(), "{other:?}"),
        }
    }
    let left = usize::from(bc.mempool.entry_count());
    assert!(!ON || (evicted > 0 && refused > 0 && sent.len() - evicted - refused == left));

    let (mut bc, b5) = full_w6_genesis();
    let old = transfer_by(0, 1, 0, 5, 0, 1, 0, 0);
    listen();
    put(&mut bc, old.as_bytes(), true, false);
    let b6 = snapshot_block(&bc, 6, b5.view().hash());
    receive(&mut bc, &b6);
    let lines = heard();
    let ends = std::format!("tx-state change=expired cause=window block={}", name(&b6));
    assert_eq!(way(&lines, old.as_bytes()).last(), ON.then_some(&ends));

    // Undone, back, and removed again when the old chain is restored.
    let (mut bc, z3, [x3, x4, x5]) = failed_switch_world();
    listen();
    for blk in [&x5, &x4, &x3] {
        receive(&mut bc, blk);
    }
    assert_eq!(head_of(&bc), (3, z3.view().hash()), "restored");
    let lines = heard();
    assert!(!ON || lines.iter().any(|l| l.contains("result=abandoned")));
    let step = |change: &str, cause: &str, block: &Block| {
        std::format!(
            "tx-state change={change} cause={cause} block={}",
            name(block)
        )
    };
    goes(
        &lines,
        &txs_of(&z3)[0],
        &[
            step("returned", "undone", &z3),
            step("in-block", "included", &z3),
        ],
    );
    let theirs = way(&lines, &txs_of(&x3)[0]);
    assert_eq!(
        theirs.first(),
        ON.then_some(&step("returned", "undone", &x3))
    );
}

/// Record 27: no room for a transaction an undone block returns; a deferral by
/// the fill's own trial; a late find on the chain.
#[test]
fn the_other_changes_of_an_entry_have_their_cause() {
    let (mut bc, _, [x3, x4, x5]) = failed_switch_world();
    fill_pool(&mut bc, 0);
    listen();
    for blk in [&x5, &x4, &x3] {
        receive(&mut bc, blk);
    }
    let lines = heard();
    let not_fitted = std::format!(
        "tx-state change=not-fitted cause=no-room block={}",
        name(&x3)
    );
    assert!(!ON || way(&lines, &txs_of(&x3)[0]).contains(&not_fitted));

    const F: u32 = TEST_TRANSFER_FEE;
    let mut bc = creator(1);
    let (first, second) = (pay(600_000_000, 2 * F, 1), pay(600_000_001, F, 2));
    submit(&mut bc, first.as_bytes());
    submit(&mut bc, second.as_bytes());
    listen();
    tick(&mut bc, 900_000).0.expect("created");
    let lines = heard();
    let deferred = "tx-state change=deferred cause=insufficient-balance block=none";
    assert_eq!(
        way(&lines, second.as_bytes()),
        if ON { std::vec![deferred] } else { std::vec![] }
    );
}

/// Record 28: the request with the tip it is for, and the branch no request can
/// help while no configuration dates it, once until a request goes out.
#[test]
fn a_missing_parent_is_asked_for() {
    let mut bc = new_test_chain();
    let orphan = linked_transfer_block(5, [0xAB; 32]);
    bc.receive_block(orphan.view(), 0);
    listen();
    bc.on_tick(1_000_000);
    said(
        &["parent"],
        &[std::format!(
            "DEBUG parent state=asked parent=4:{} tip={}",
            hex(&[0xAB; 32]),
            name(&orphan)
        )],
    );
}

/// Record 29: a request sent, with what it names, and every answer.
#[test]
fn an_exchange_says_what_was_answered() {
    let (mut bc, _) = faulty_utxo_genesis();
    let entry = one(2 * TEST_TRANSFER_FEE, 4, 1);
    submit(&mut bc, entry.as_bytes());
    let crc = bc.mempool.hash_crc32_at(0).expect("an entry");
    let not = |cause: &str| std::format!("DEBUG exchange state=not-answered cause={cause}");
    listen();
    ask(&mut bc, 3, &[crc], 0);
    ask(&mut bc, 3, &[], 0);
    ask(&mut bc, 3, &[], 1);
    bc.lifecycle_phase = LifecyclePhase::Collecting;
    ask(&mut bc, 3, &[], 2);
    said(
        &["exchange"],
        &[
            not("nothing-to-send"),
            std::format!("DEBUG exchange state=answered tx={}", tx(entry.as_bytes())),
            not("too-soon"),
            not("not-ready"),
        ],
    );
    bc.lifecycle_phase = LifecyclePhase::Ready;
    listen();
    let mut now = 0;
    for _ in 0..4 {
        match bc.on_tick(now) {
            (TickOutcome::SendMempoolReplenishmentRequest, _) => break,
            (_, NextCall::At(next)) => now = next,
            _ => break,
        }
    }
    said(&["exchange"], &["DEBUG exchange state=requested hashes=1"]);
}

/// Record 30: the transaction FR13 sends again.
#[test]
fn a_resent_transaction_is_told() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let better = one(TEST_TRANSFER_FEE + 1, 4, 2);
    submit(&mut bc, better.as_bytes());
    let b5 = transfers_block(&bc, 5, &mint, &[&own(TEST_TRANSFER_FEE, 4, 9)]);
    listen();
    let outcome = receive(&mut bc, &b5);
    assert!(matches!(
        outcome,
        ReceiveBlockOutcome::AcceptedAndSendReDisseminatedTx(_)
    ));
    said(
        &["resent"],
        &[std::format!("DEBUG resent tx={}", tx(better.as_bytes()))],
    );
}

/// AC2.4 — every received transaction starts the next attempt, and a storage
/// that takes no block refuses each one: record 18 once, until a block is made.
/// The slot's own error is record 31.
#[test]
fn a_lasting_save_error_is_told_once() {
    let storage = FaultyStorage {
        inner: local_storage(1),
        failing_read_slot: NONE_REF,
        corrupt: false,
        fail_saves: false,
    };
    let (_, mut bc, _) = super::creation::creator_chain_on(1, storage, 1);
    let refused = "WARN not-created kind=ordinary seq=6 step=admit cause=backend-io:7";
    bc.storage.fail_saves = true;
    listen();
    for salt in 0..20 {
        submit(&mut bc, pay(10, TEST_TRANSFER_FEE, salt).as_bytes());
        assert!(tick(&mut bc, 900_000).0.is_none());
    }
    said(&["not-created", "created", "block"], &[refused]);
    bc.storage.fail_saves = false;
    let made = tick(&mut bc, 900_000).0.expect("created");
    super::logging::tells_created(&made, "ordinary", "0");
    // The created block forgets it: the same failure is told again.
    listen();
    for _ in 0..2 {
        let failure = SaveFailure::Storage(StorageError::BackendIo { code: 7 });
        let failed = CreationError::Admit(AdmitError::StorageSaveFailed(failure));
        let kind = crate::logging::kind(PAYLOAD_TYPE_TRANSACTION);
        let parent = bc.active_chain_head_idx;
        let ended = bc.conclude_creation(kind, parent, true, Err(failed.into()));
        assert!(matches!(ended, Err(Creation::Refused)));
    }
    said(&["not-created"], &[refused.replace("seq=6", "seq=7")]);
}

/// Record 23: a Ready node without an active set cannot support; once, until
/// the set is built again, and never outside Ready (AC3.4).
#[test]
fn support_that_is_off_is_told_once() {
    let (_, mut bc, _) = support_chain(2);
    listen();
    bc.on_tick(1);
    said::<&str>(&["support-off"], &[]);
    // A creator outside the counter: no valid chain holds one (DEC-190).
    bc.active_set.add(u32::MAX);
    for now in 2..5 {
        bc.on_tick(now);
    }
    let overflow = "ERROR support-off cause=count-overflow";
    said(&["support-off"], &[overflow]);
    bc.lifecycle_phase = LifecyclePhase::Collecting;
    bc.on_tick(5);
    said(&["support-off"], &[overflow]);
    bc.lifecycle_phase = LifecyclePhase::Ready;
    let tail = bc
        .blocks
        .get(bc.snake_chain_tail_idx)
        .expect("tail")
        .sequence();
    assert!(
        bc.build_active_set_over(bc.active_chain_head_idx, tail, false)
            .is_some()
    );
    bc.on_tick(6);
    said(&["support-off"], &[overflow]);
    for _ in 0..=u16::MAX {
        if !bc.active_set.is_valid() {
            break;
        }
        bc.active_set.remove(0);
    }
    bc.on_tick(7);
    said(
        &["support-off"],
        &[overflow, "ERROR support-off cause=count-underflow"],
    );
}

/// Record 28: without a configuration nothing dates a request, so the branch
/// waits for ever; once.
#[test]
fn a_request_without_a_configuration_is_impossible() {
    let mut bc: super::head_mark::Node = super::head_mark::node();
    let orphan = super::head_mark::orphan(7, 1);
    listen();
    bc.receive_block(orphan.view(), 0);
    for now in 1..4 {
        bc.on_tick(now * 1_000_000);
    }
    said(
        &["parent"],
        &["WARN parent state=impossible cause=no-configuration"],
    );
}

/// AC4.2 — a switch that is given up tells no end and no start of a credit
/// drop, and AC6.3: the trials above `trace!` leave only the mempool's lines.
#[test]
fn a_trial_leaves_no_statement() {
    let (mut bc, _, [x3, x4, x5]) = failed_switch_world();
    listen();
    for blk in [&x5, &x4, &x3] {
        receive(&mut bc, blk);
    }
    said::<&str>(&["credit-drop", "head", "created"], &[]);

    // A refused own trial: the fill is too small, so nobody hears of it but
    // the trial itself.
    let mut bc = creator(1);
    submit(&mut bc, pay(10, TEST_TRANSFER_FEE, 1).as_bytes());
    listen();
    assert!(tick(&mut bc, 1).0.is_none());
    said::<&str>(&["not-created", "created"], &[]);
}

/// AC6.2 — the vote crate's lines, in the pass that writes the votes: the block
/// closes with the sums, and its undo gives them back.
#[test]
fn a_block_closes_with_its_votes() {
    let (g, mut bc, blocks) = support_chain(3);
    let b6 = by_top(&g, &transfer_vote(6, blocks[5].view().hash(), 2, 10, 1));
    listen();
    receive(&mut bc, &b6);
    bc.undo_active_head().expect("undoes");
    let lines = heard();
    let votes: Vec<&str> = lines
        .iter()
        .filter_map(|line| line.strip_prefix("TRACE votes "))
        .collect();
    if !ON {
        return;
    }
    let sums = |line: &str| -> Vec<String> {
        line.split(' ')
            .skip(3)
            .map(|kv| kv.split('=').nth(1).expect("a value").into())
            .collect()
    };
    let (first, last) = (votes[0], votes[votes.len() - 1]);
    assert!(first.starts_with(&std::format!("dir=apply block={} nodes=", name(&b6))));
    assert!(last.starts_with(&std::format!("dir=undo block={} nodes=", name(&b6))));
    let (up, down) = (sums(first), sums(last));
    assert_eq!((&up[0], &up[1]), (&down[1], &down[0]), "back where it was");
    let own = std::format!("TRACE vote node={} step=creator", b6.view().creator());
    assert!(
        lines.iter().any(|line| line.starts_with(&own)),
        "{lines:#?}"
    );
}

/// AC7 — the scenarios of these tests write every record of the catalogue
/// (DEC-628) and the seed's fingerprint, each at its levels, and no other one.
#[test]
fn every_record_of_the_catalogue_is_written() {
    // Number, names, levels; the fingerprint has no number.
    const CATALOGUE: [(u8, &[&str], &[&str]); 34] = [
        (0, &["seed"], &["INFO"]),
        (1, &["boot", "boot-end"], &["INFO", "ERROR"]),
        (2, &["phase"], &["INFO", "DEBUG"]),
        (3, &["collecting"], &["DEBUG"]),
        (4, &["check", "check-end"], &["INFO", "WARN", "DEBUG"]),
        (5, &["config"], &["INFO", "WARN", "ERROR", "DEBUG"]),
        (6, &["block"], &["DEBUG"]),
        (7, &["head"], &["INFO"]),
        (8, &["next"], &["DEBUG"]),
        (9, &["released"], &["DEBUG"]),
        (10, &["stalled"], &["WARN"]),
        (11, &["deleted"], &["DEBUG"]),
        (12, &["evicted"], &["DEBUG"]),
        (13, &["slot-released"], &["ERROR"]),
        (14, &["joined"], &["DEBUG"]),
        (15, &["compare"], &["DEBUG"]),
        (16, &["switch", "switch-end"], &["INFO", "WARN"]),
        (17, &["created"], &["INFO"]),
        (18, &["not-created"], &["WARN", "ERROR"]),
        (19, &["grace"], &["DEBUG"]),
        (20, &["approval"], &["INFO", "WARN"]),
        (21, &["support"], &["DEBUG"]),
        (22, &["support-received"], &["DEBUG"]),
        (23, &["support-off"], &["ERROR"]),
        (24, &["twin"], &["DEBUG"]),
        (25, &["credit-drop"], &["INFO"]),
        (26, &["tx"], &["DEBUG"]),
        (27, &["tx-state"], &["DEBUG"]),
        (28, &["parent"], &["DEBUG", "WARN"]),
        (29, &["exchange"], &["DEBUG"]),
        (30, &["resent"], &["DEBUG"]),
        (31, &["storage-error"], &["ERROR"]),
        (32, &["impossible"], &["ERROR"]),
        (33, &["trial", "trial-end", "vote", "votes"], &["TRACE"]),
    ];
    let lines = super::logging::all_of(|| {
        super::logging::a_joining_node_says_how_it_became_ready();
        super::logging::genesis_is_a_phase_change();
        super::logging::a_restart_says_what_it_found_and_where_it_ended();
        super::logging::a_collecting_node_says_what_is_missing();
        super::logging::a_long_check_says_how_far_it_is();
        super::logging::a_received_block_says_what_became_of_it();
        super::logging::a_new_head_says_what_comes_next();
        super::logging::a_comparison_says_what_it_led_to();
        super::logging::a_switch_says_how_far_it_went();
        super::logging::a_stalled_head_is_told_once();
        super::logging::a_repeating_fault_is_told_once();
        super::logging::what_cannot_happen_is_an_error();
        super::logging::a_lost_active_slot_is_an_error();
        super::logging::a_block_that_no_longer_fits_is_deleted();
        super::pacing::a_small_early_block_is_deferred_with_the_exact_wait();
        super::pacing::a_persistently_refused_release_does_not_spin_the_tick();
        super::eviction::one_eviction_frees_the_slot_and_the_entry();
        super::support::an_endorsement_of_an_on_chain_deviation_is_accepted_once();
        super::support::no_support_at_or_below_the_restart_floor();
        super::twin_producer::the_tick_builds_the_fact_block_and_opens_no_run();
        super::fact::a_credit_drop_is_told_until_it_ends();
        super::grace::a_refused_candidate_is_supported_at_its_expiry_exactly_once();
        super::proposer::open_refuses_at_or_below_the_floor_or_without_an_active_set();
        super::proposer::a_second_open_replaces_the_first();
        a_lasting_save_error_is_told_once();
        support_that_is_off_is_told_once();
        a_transaction_is_followed_by_its_hash();
        a_transaction_is_followed_to_the_ends_that_are_no_block();
        a_missing_parent_is_asked_for();
        an_exchange_says_what_was_answered();
        a_resent_transaction_is_told();
    });
    let mut open: Vec<&str> = CATALOGUE.iter().flat_map(|row| row.1).copied().collect();
    for line in &lines {
        let mut words = line.split(' ');
        let (level, event) = (
            words.next().expect("a level"),
            words.next().expect("a name"),
        );
        let row = CATALOGUE.iter().find(|row| row.1.contains(&event));
        let (_, _, levels) = row.unwrap_or_else(|| panic!("not in the catalogue: {line}"));
        assert!(levels.contains(&level), "{line}");
        // The form (AC1.1): `key=value` all through.
        assert!(words.all(|word| word.contains('=')), "{line}");
        open.retain(|name| *name != event);
    }
    assert!(!ON || open.is_empty(), "never written: {open:?}");
}

/// AC7 — no line holds the node's own identifier, the seed, or a comment, which
/// is text received from outside.
#[test]
fn no_record_gives_a_secret_away() {
    use super::head_mark::{Node, active, corrupt, meet, orphan, slots};
    const NODE: u32 = 0xD15C_0B0E;
    const COMMENT: u64 = 0xC0FF_EE15_600D_7E57;
    let seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(73) ^ 0xA6);
    let new_node = |storage| -> Node {
        let crypto = || {
            Crypto::new([key_of(9); PRIVATE_KEY_SIZE])
                .ok()
                .expect("a key")
        };
        let zero = Crypto::new([1; PRIVATE_KEY_SIZE])
            .ok()
            .expect("node #0's key");
        let mut slot = core::mem::MaybeUninit::uninit();
        Node::init(
            &mut slot,
            crypto(),
            storage,
            empty_chain_config(Node::BUILD_LIMITS),
            NODE,
            *zero.public_key().serialize(),
            seed,
        );
        // SAFETY: `init` returned, so every field of `slot` is initialized.
        unsafe { slot.assume_init() }
    };
    let paid = transfer_by(0, 1, 0, 5, 5, TEST_TRANSFER_FEE, 0, COMMENT);
    let lines = super::logging::all_of(|| {
        let mut bc = new_node(slots());
        let a = active();
        for block in &a {
            receive(&mut bc, block);
        }
        assert!(bc.is_ready());
        let now = bc.t_accept;
        let view = || TransactionView::from_bytes(paid.as_bytes()).expect("a transaction");
        bc.receive_transaction(view(), now);
        bc.submit_local_transaction(view(), now);
        ask(&mut bc, 3, &[], now);
        receive(&mut bc, &orphan(9, 1));
        let six = tx_block(6, a[5].view().hash(), 0, |b| {
            b.add_node_transfer(&paid).ok().expect("add transfer");
        });
        receive(&mut bc, &six);
        for k in 1..6u64 {
            bc.on_tick(now + k * 1_000_000);
        }
        corrupt(&mut bc, &a[4]);
        meet(&mut bc, &a[4]);
        let mut bc = new_node(bc.storage);
        bc.initialize_from_storage(500);
        bc.on_tick(1_000_000);
    });
    assert!(!ON || lines.iter().any(|line| line.contains(&tx(paid.as_bytes()))));
    let hex_of =
        |bytes: &[u8]| -> String { bytes.iter().map(|b| std::format!("{b:02x}")).collect() };
    let mut secrets = std::vec![
        std::format!("{NODE}"),
        std::format!("{NODE:x}"),
        hex_of(&NODE.to_le_bytes()),
        std::format!("{COMMENT}"),
        std::format!("{COMMENT:x}"),
        hex_of(&COMMENT.to_le_bytes()),
    ];
    for part in seed.chunks(8) {
        let word = u64::from_le_bytes(part.try_into().expect("8 bytes"));
        secrets.extend([
            hex_of(part),
            std::format!("{word}"),
            std::format!("{word:x}"),
        ]);
    }
    for line in &lines {
        let low = line.to_lowercase();
        assert!(!secrets.iter().any(|secret| low.contains(secret)), "{line}");
    }
}

/// AC1.4 — `records_change_nothing` on the paths of records 17 to 33: each call
/// gives the same outcome, deadline and number of reads in both builds.
#[test]
fn records_of_the_nodes_own_work_change_nothing() {
    use super::head_mark::{Slots, active, slots};
    let mut seen = Vec::new();
    let mut note = |what: String, next: NextCall, storage: &Slots, left: u16| {
        let what: String = what.chars().take_while(|c| c.is_alphanumeric()).collect();
        let at = match next {
            NextCall::At(at) => Some(at),
            NextCall::Idle => None,
        };
        seen.push(std::format!(
            "{what} {at:?} {} {left}",
            storage.reads.replace(0)
        ));
    };
    listen();
    let mut bc: Chain16<Slots> = local_node(0, slots());
    let a = active();
    for block in &a {
        receive(&mut bc, block);
    }
    super::creation::park_clock(&mut bc);
    bc.storage.reads.set(0);
    let sent: Vec<NodeTransfer> = (0..4)
        .map(|k| transfer_by(0, 1, 0, 5 + k, 5 + k as u32 / 3, TEST_TRANSFER_FEE, 0, k))
        .collect();
    for t in sent.iter().chain(&sent[..1]) {
        let view = TransactionView::from_bytes(t.as_bytes()).expect("a transaction");
        let (outcome, next) = bc.receive_transaction(view, 1);
        note(
            std::format!("{outcome:?}"),
            next,
            &bc.storage,
            bc.mempool.entry_count(),
        );
    }
    for (now, saves) in [
        (1, 9),
        (900_000, 0),
        (900_001, 9),
        (1_800_000, 9),
        (2_700_002, 9),
    ] {
        bc.storage.saves_left = saves;
        let (outcome, next) = bc.on_tick(now);
        note(
            std::format!("{outcome:?}"),
            next,
            &bc.storage,
            bc.mempool.entry_count(),
        );
    }
    ask(&mut bc, 3, &[], 2_700_003);
    note(
        "asked".into(),
        NextCall::Idle,
        &bc.storage,
        bc.mempool.entry_count(),
    );
    assert_eq!(heard().is_empty(), !ON);
    // Outcome, deadline, reads of the storage, entries of the mempool.
    assert_eq!(
        seen,
        [
            "AcceptedToMempool Some(1) 0 1",
            "AcceptedToMempool Some(1) 0 2",
            "AcceptedToMempool Some(1) 0 3",
            "Deferred Some(1) 0 4",
            "DuplicateInMempool Some(1) 0 4",
            "SendCreatedBlock Some(1) 2 4",
            "Idle Some(18446744073709551614) 3 4",
            "SendCreatedBlock Some(1800001) 3 4",
            "Idle Some(1800001) 0 4",
            "SendCreatedBlock Some(18446744073709551614) 2 0",
            "asked None 0 0",
        ]
    );
}

/// AC2.5 — the node's own checks refuse the block it built: a bug, so record 18
/// is an error, and it is written before the assertion stops a debug build.
#[test]
fn an_own_block_that_is_refused_is_an_error() {
    let bc = creator(1);
    let refused = || {
        let refusal = AdmitError::InvalidExtension(ProcessingError::MissingBlock);
        let kind = crate::logging::kind(PAYLOAD_TYPE_BALANCE);
        bc.conclude_creation(
            kind,
            bc.active_chain_head_idx,
            true,
            Err(CreationError::Admit(refusal).into()),
        )
        .is_ok()
    };
    listen();
    let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(refused));
    assert_eq!(ended.is_err(), cfg!(debug_assertions));
    said(
        &["not-created"],
        &["ERROR not-created kind=balance seq=6 step=admit cause=missing-block"],
    );
}

/// Record 18 forgets what it told at every event of AC2.4: a new head by an
/// extension and by a switch, a created block, a return to Collecting.
#[test]
fn a_failure_is_told_again_after_a_change() {
    use super::head_mark::{node, take, world};
    fn told<S: StorageTrait>(bc: &Chain16<S>) -> bool {
        listen();
        let kind = crate::logging::kind(PAYLOAD_TYPE_BALANCE);
        let failed = Err(CreationError::NotHead(crate::logging::Note::new(|| None)).into());
        let _ = bc.conclude_creation(kind, bc.active_chain_head_idx, true, failed);
        heard().iter().any(|line| line.contains(" not-created "))
    }
    let (_, a, _) = world();
    let mut bc = node();
    a[..5].iter().for_each(|block| take(&mut bc, block));
    assert_eq!((told(&bc), told(&bc)), (ON, false));
    take(&mut bc, &a[5]);
    assert_eq!((told(&bc), told(&bc)), (ON, false), "an extension");
    let view = a[5].view();
    let kind = crate::logging::kind(view.payload_type());
    bc.record_created(kind, &view, &view.hash(), None);
    assert_eq!((told(&bc), told(&bc)), (ON, false), "a created block");
    bc.reenter_collecting();
    assert_eq!((told(&bc), told(&bc)), (ON, false), "back to Collecting");

    let (g, mut bc, blocks) = support_chain(3);
    let light = deviation_after(&g, &blocks[5], 2, 3);
    receive(&mut bc, &light);
    assert!(told(&bc) == ON && !told(&bc));
    let heavy = deviation_after(&g, &blocks[5], 5, 4);
    receive(&mut bc, &heavy);
    assert_eq!(head_of(&bc), (6, heavy.view().hash()), "switched");
    assert_eq!(told(&bc), ON, "a switch");
}

/// Record 21: every reason that stands before the sibling's own rules, by a
/// state broken by hand where no block breaks it.
#[test]
fn a_support_is_withheld_for_its_reason() {
    type Break = fn(&mut SupportChain, u32);
    let cases: [(&str, u32, Break); 7] = [
        ("not-ready", 1, |l, _| {
            l.lifecycle_phase = LifecyclePhase::Collecting
        }),
        ("active-set-off", 1, |l, _| {
            l.active_set.invalidate(crate::logging::cause("test"))
        }),
        ("not-ready", 1, |l, _| l.active_chain_head_idx = NONE_REF),
        // Stored above the head: a fault of this node kept it from joining.
        ("not-connected", 1, |l, x| {
            l.active_chain_head_idx = l.blocks.get(x).expect("x").parent_ref()
        }),
        ("parent-not-active", 1, |l, x| {
            let parent = l.blocks.get(x).expect("x").parent_ref();
            l.blocks.set_on_active_chain(parent, false);
        }),
        // Another top than the active deviation names.
        ("other-block-active", 4, |_, _| ()),
        ("below-floor", 1, |l, _| l.non_conflict.raise_floor(6)),
    ];
    for (cause, first_voted, breaks) in cases {
        let (g, mut l, blocks) = support_chain(3);
        let d = deviation_after(&g, &blocks[5], 5, 1);
        let x = deviation_after(&g, &blocks[5], 2, 2);
        receive(&mut l, &d);
        receive(&mut l, &x);
        let x_idx = slot(&l, &x);
        breaks(&mut l, x_idx);
        listen();
        let grace = crate::api::grace::GraceCheck::Admitted;
        assert!(l.decide_support(x_idx, 2, first_voted, grace).is_none());
        super::logging::told_once(
            "DEBUG support state=withheld",
            &x,
            &std::format!("cause={cause}"),
        );
    }
}

/// Record 26: a transaction larger than any block of the chain.
#[test]
fn a_transaction_larger_than_a_block_is_refused() {
    let limit = (HEADER_SIZE + 2 + REGISTRATION_SIZE + NODE_TRANSFER_SIZE) as u32;
    let mut config = window_config_builder(TEST_W);
    config
        .add_literal(parameter::BLOCK_SIZE_LIMIT, &limit.to_le_bytes())
        .ok()
        .expect("literal");
    config
        .add_literal(parameter::REQUIRED_SUPPORT, &[1])
        .ok()
        .expect("literal");
    let mut bc = super::creation::founder_on(&config);
    // The keys and signatures of the scheme set the limit, so grow to it.
    let room = limit as usize - HEADER_SIZE;
    let of = |outputs: u32| {
        let outputs: Vec<_> = (0..outputs).map(|i| Err((0, 1 + u64::from(i)))).collect();
        super::creation::complex_at(2, 0, 0, 2, &outputs)
    };
    let big = (1..60)
        .map(of)
        .find(|tx| tx.as_bytes().len() > room)
        .expect("a transaction above the limit");
    listen();
    submit(&mut bc, big.as_bytes());
    answers(big.as_bytes(), "radio", "result=rejected cause=too-large");
}

/// Record 23 and 28: a collecting node without an active set says nothing, and
/// a request that goes out lets the impossible one be told again.
#[test]
fn a_collecting_node_misses_no_active_set() {
    let mut bc = super::head_mark::node();
    listen();
    bc.on_tick(1);
    said::<&str>(&["support-off"], &[]);

    let mut bc = new_test_chain();
    assert_eq!(bc.parent_told.changes_to(()), ON);
    bc.receive_block(linked_transfer_block(5, [0xAB; 32]).view(), 0);
    bc.on_tick(1_000_000);
    assert_eq!(bc.parent_told.changes_to(()), ON, "forgotten");
}

/// Record 19: the ranks are told again at the next position, and when the node
/// is Ready again.
#[test]
fn a_schedule_that_starts_again_is_told_again() {
    let (g, mut l, blocks) = super::grace::grace_chain(3);
    l.crypto = Crypto::new([key_of(9); PRIVATE_KEY_SIZE])
        .ok()
        .expect("a key");
    super::grace::submit_at(&mut l, &pay(10, TEST_TRANSFER_FEE, 1), 10);
    let admits = |seq: u32| std::format!("DEBUG grace state=admits seq={seq} rank=1");
    let ranks = |want: &[String]| {
        let lines = heard();
        let told: Vec<_> = lines
            .iter()
            .filter(|l| l.contains("state=admits"))
            .collect();
        assert_eq!(
            told,
            if ON {
                want.iter().collect()
            } else {
                Vec::new()
            }
        );
    };
    let at = super::grace::I + super::grace::W2;
    listen();
    l.on_tick(at);
    l.on_tick(at);
    ranks(&[admits(6)]);
    // The same position after a way through Collecting.
    l.reenter_collecting();
    let mut start = l.begin_call(at);
    l.lifecycle_phase = LifecyclePhase::Collecting;
    l.restart_grace_if_moved(&mut start, at);
    l.lifecycle_phase = LifecyclePhase::Ready;
    assert_eq!(l.grace_told.changes_to(1), ON, "forgotten outside Ready");
    let n = normal_after(&g, &blocks[5], 1, 3);
    l.receive_block(n.view(), at + 50);
    assert_eq!(head_of(&l), (6, n.view().hash()));
    assert_eq!(
        l.grace_told.changes_to(1),
        ON,
        "forgotten at the next position"
    );
}

/// Records 18, 20 and 21: a block the storage cannot read is the reason told,
/// wherever the node reads it.
#[test]
fn an_unreadable_block_is_named_as_the_reason() {
    use crate::api::creation::CreationFault;
    use crate::api::grace::GraceCheck;
    use crate::api::proposer::NotOpened;
    use crate::api::support::ApprovalEnd;
    // The local node #2's `d` under node #5's heavier `y`.
    let world = || {
        let (g, mut l, blocks) = support_chain_on(2, failing_storage(2), 16, |_| {});
        let d = deviation_after(&g, &blocks[5], 2, 1);
        let y = deviation_after(&g, &blocks[5], 5, 4);
        receive(&mut l, &d);
        receive(&mut l, &y);
        assert_eq!(head_of(&l), (6, y.view().hash()));
        (l, blocks, d, y)
    };
    let (mut l, blocks, d, y) = world();
    let d_idx = slot(&l, &d);
    assert_eq!(l.approval_live_ram(), Err(ApprovalEnd::Closed));
    let mut out = crate::api::creation::unbuilt_block();
    assert_eq!(
        l.build_evidence_into(d_idx, &mut out),
        Err(CreationError::Build(CreationFault::NotDue))
    );
    let mut failed = 0;
    for block in blocks.iter().chain([&d, &y]) {
        l.storage.failing_slot = slot(&l, block);
        match l.open_approval(d_idx) {
            Ok(()) => l.approval.clear(),
            Err(end) => {
                failed += 1;
                assert_eq!(end, NotOpened::Unreadable);
            }
        }
    }
    assert_eq!(failed, 2, "`d` and `y`");

    l.storage.failing_slot = NONE_REF;
    accumulate(&mut l, &d, d_idx, 2);
    let head = core::mem::replace(&mut l.active_chain_head_idx, NONE_REF);
    assert_eq!(l.approval_live_ram(), Err(ApprovalEnd::NotReady));
    l.active_chain_head_idx = head;
    l.storage.failing_slot = d_idx;
    assert_eq!(
        l.build_evidence_into(d_idx, &mut out),
        Err(CreationError::Build(CreationFault::Unreadable))
    );

    // The block of the sibling form: unreadable, and an overflowing credit.
    assert_eq!(
        l.build_sibling_into(d_idx, 0, &mut out),
        Err(CreationError::Build(CreationFault::Unreadable))
    );
    l.storage.failing_slot = NONE_REF;
    assert_eq!(l.build_sibling_into(d_idx, 0, &mut out), Ok(()));
    l.node_info.credit(2, u64::MAX - l.node_info.balance_of(2));
    assert_eq!(
        l.build_sibling_into(d_idx, 0, &mut out),
        Err(CreationError::Build(CreationFault::CreditOverflow))
    );

    // A sibling of the unreadable `y`, judged by another node.
    let (g, mut l, blocks) = support_chain_on(3, failing_storage(3), 16, |_| {});
    let y = deviation_after(&g, &blocks[5], 5, 4);
    let x = deviation_after(&g, &blocks[5], 2, 1);
    receive(&mut l, &y);
    receive(&mut l, &x);
    let x_idx = slot(&l, &x);
    for unreadable in [&y, &x] {
        l.storage.failing_slot = slot(&l, unreadable);
        listen();
        let sent = l.decide_support(x_idx, 2, 1, GraceCheck::Admitted);
        assert!(sent.is_none());
        super::logging::told_once("DEBUG support state=withheld", &x, "cause=unreadable");
    }
}
