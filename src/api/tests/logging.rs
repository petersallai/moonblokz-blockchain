//! Tests of the FR64 records (Story 11.1): what they say, when they are
//! written, and that they change nothing else.

use super::head_mark::{Slots, corrupt, meet, node, take, world};
use super::intake::transfer_by;
use super::switch::tie_fork;
use super::*;
use std::string::{String, ToString};
use std::vec::Vec;

/// Whether this build writes records.
const ON: bool = cfg!(feature = "logging");

// Each test thread keeps its own lines from its first `listen` on, so parallel
// tests do not mix.
std::thread_local! {
    static LINES: core::cell::RefCell<Option<Vec<String>>> = const { core::cell::RefCell::new(None) };
}

#[cfg(feature = "logging")]
struct Capture;

#[cfg(feature = "logging")]
impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        let line = std::format!("{} {}", record.level(), record.args());
        LINES.with(|lines| {
            if let Some(lines) = lines.borrow_mut().as_mut() {
                lines.push(line);
            }
        });
    }

    fn flush(&self) {}
}

/// Keeps this thread's lines from here on, and drops the earlier ones.
pub(super) fn listen() {
    #[cfg(feature = "logging")]
    {
        let _ = log::set_logger(&Capture);
        log::set_max_level(log::LevelFilter::Trace);
    }
    LINES.with(|lines| *lines.borrow_mut() = Some(Vec::new()));
}

/// The lines since [`listen`], which are none in a build without records.
pub(super) fn heard() -> Vec<String> {
    LINES
        .with(|lines| lines.borrow_mut().take())
        .expect("listens")
}

/// Whether a line since [`listen`] contains `text`; true in a build without
/// records.
pub(super) fn heard_of(text: &str) -> bool {
    let lines = heard();
    !ON || lines.iter().any(|line| line.contains(text))
}

/// `<sequence>:<hash>`, as a record names a block.
pub(super) fn name(block: &Block) -> String {
    let view = block.view();
    let hex: String = view
        .hash()
        .iter()
        .map(|b| std::format!("{b:02x}"))
        .collect();
    std::format!("{}:{hex}", view.sequence())
}

/// What a build without records hears is nothing.
fn assert_heard(want: &[String]) {
    let lines = heard();
    if ON {
        assert_eq!(lines, want);
    } else {
        assert!(lines.is_empty());
    }
}

fn phase(from: &str, to: &str, cause: &str, head: &str) -> String {
    std::format!("INFO phase from={from} to={to} cause={cause} head={head}")
}

/// Records 2 and 7 of a joining node: each phase change, no `head` for the head
/// a full check brings, then one `head` per block received, one that FR9 pacing
/// held (#5) included, and none for the losing rival.
#[test]
fn a_joining_node_says_how_it_became_ready() {
    let (_, a, r) = world();
    let mut bc = node();
    listen();
    for block in a.iter().chain(&r) {
        take(&mut bc, block);
    }
    let mut want = std::vec![
        std::format!(
            "INFO phase from=collecting to=processing cause=candidate tip={}",
            name(&a[1])
        ),
        phase("processing", "ready", "valid", &name(&a[1])),
    ];
    want.extend(a[2..].iter().map(|block| {
        std::format!(
            "INFO head block={} creator=0 kind=1 txs=1 votes=0 spent=0 added=0 value=0 tail=0",
            name(block)
        )
    }));
    assert_heard(&want);
}

/// The founder's genesis is a phase change too, and #1 is the head by then.
#[test]
fn genesis_is_a_phase_change() {
    listen();
    let (_, _, b1) = ready_genesis(16);
    assert_heard(&[phase("collecting", "ready", "genesis", &name(&b1))]);
}

/// `value` is the active branch's after the block, `votes` what the block
/// consumes, `tail` a sequence and not a slot.
#[test]
fn a_head_names_its_value_votes_and_tail() {
    let (mut bc, _, _) = world();
    // Six blocks fill the window of six: the tail moves off #0 at #6.
    let head = active_block_at(&bc, 5);
    let a6 = balance_snapshot(&bc, 6, head.view().hash());
    listen();
    take(&mut bc, &a6);
    let tail = bc.blocks.get(bc.snake_chain_tail_idx).expect("held");
    assert_eq!((tail.sequence(), a6.view().payload_type()), (1, 2));
    assert_heard(&[std::format!(
        "INFO head block={} creator=0 kind=2 txs=0 votes=0 spent=0 added=0 value=0 tail=1",
        name(&a6)
    )]);

    // Two blocks of the branch have a value: the record gives their sum.
    let (mut bc, _, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 20, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 1, 21, false);
    let a4 = alt(4, a3.view().hash(), 0, 1, 0, 22, false);
    for block in [&a2, &a3] {
        receive(&mut bc, block);
    }
    let before = bc.active_branch_value;
    listen();
    receive(&mut bc, &a4);
    release_held(&mut bc);
    assert_eq!(head_of(&bc), (4, a4.view().hash()));
    let value = bc.active_branch_value;
    assert!(0 < before && before < value);
    assert_heard(&[std::format!(
        "INFO head block={} creator=0 kind=1 txs=1 votes={} spent=0 added=0 value={value} tail=0",
        name(&a4),
        a4.view().consumed_votes()
    )]);
}

/// A stored child whose parent arrives becomes the head in the same call: one
/// record each, the parent first. FR9 pacing holds the last one, #4.
#[test]
fn a_stored_child_has_its_own_record() {
    let (mut bc, _, _) = ready_genesis(16);
    let (a2, _, g3, g4) = tie_fork(20);
    listen();
    receive(&mut bc, &g3);
    receive(&mut bc, &g4);
    assert_heard(&[]);
    listen();
    receive(&mut bc, &a2);
    assert_eq!(head_of(&bc), (3, g3.view().hash()));
    assert_heard(&[(&a2, 2), (&g3, 1)].map(|(block, txs)| {
        std::format!(
            "INFO head block={} creator=0 kind=1 txs={txs} votes=0 spent=0 added=0 value=0 tail=0",
            name(block)
        )
    }));
}

/// UTXO outputs only: a balance input spends none and a balance output adds
/// none.
#[test]
fn a_head_counts_the_outputs_it_spends_and_adds() {
    let mint = utxo_tx(
        101,
        &[],
        Some((1, 100 + 3 * CX_FEE)),
        &[Ok(60 + CX_FEE), Ok(40 + CX_FEE)],
    );
    let spend = utxo_tx(102, &[(101, 1, 40 + CX_FEE)], None, &[Err((2, 40))]);
    let block = complex_tx_block(102, [7; 32], 3, 0, &[&mint, &spend]);
    let facts = crate::logging::head_facts(&block.view()).to_string();
    if ON {
        assert_eq!(facts, "creator=3 kind=1 txs=2 votes=0 spent=1 added=2");
    } else {
        assert_eq!(facts, "");
    }
}

/// D2 (DEC-636): a completed switch names each adopted block, lowest first,
/// once it is final.
#[test]
fn a_switch_names_each_adopted_block() {
    let (mut bc, _, _) = ready_genesis(16);
    let (a2, d3, g3, g4) = tie_fork(20);
    for block in [&a2, &d3, &g3] {
        receive(&mut bc, block);
    }
    assert_eq!(head_of(&bc), (3, d3.view().hash()));
    listen();
    receive(&mut bc, &g4);
    assert_eq!(head_of(&bc), (4, g4.view().hash()));
    assert_heard(&[&g3, &g4].map(|block| std::format!("INFO head block={}", name(block))));
}

/// A lost block of the active chain ends Ready: the record names the head
/// given up, which the lost slot held here, and the transactions dropped.
#[test]
fn a_lost_head_says_what_is_given_up() {
    let (mut bc, a, _) = world();
    let pending = transfer_by(0, 1, 1, 500, 5, TEST_TRANSFER_FEE, 1, 1);
    let tx = TransactionView::from_bytes(pending.as_bytes()).expect("a transaction");
    let now = bc.t_accept;
    let _ = bc.receive_transaction(tx, now);
    assert_eq!(bc.mempool.entry_count(), 1);
    corrupt(&mut bc, &a[5]);
    listen();
    meet(&mut bc, &a[5]);
    assert!(!bc.is_ready());
    assert_heard(&[std::format!(
        "INFO phase from=ready to=collecting cause=corrupt-slot head={} given_up={} dropped=1",
        name(&a[0]),
        name(&a[5])
    )]);

    // Without block #0 there is no head to fall back to.
    let (mut bc, a, _) = world();
    corrupt(&mut bc, &a[0]);
    listen();
    meet(&mut bc, &a[0]);
    assert!(!bc.is_ready());
    assert_heard(&[std::format!(
        "INFO phase from=ready to=collecting cause=corrupt-slot head=none given_up={} dropped=0",
        name(&a[5])
    )]);
}

/// Two faults of one call: the first is the cause, and a fault that asks for
/// nothing names none.
#[test]
fn the_first_fault_is_the_cause() {
    let (mut bc, _, _) = ready_genesis(16);
    let cause = crate::logging::cause;
    listen();
    bc.ask_reentry(false, cause("not-asked"));
    assert!(!bc.reentry_due);
    bc.ask_reentry(true, cause("first"));
    bc.ask_reentry(true, cause("second"));
    bc.ask_reentry(false, cause("third"));
    bc.reenter_if_due();
    assert!(heard_of("cause=first head="));
    // The next one is not covered by the cause of the last.
    listen();
    bc.ask_reentry(true, cause("later"));
    bc.reenter_if_due();
    assert!(heard_of("cause=later head="));
}

/// AC2.4 (F6): one sequence of calls has the same outcomes, instants and
/// storage reads with and without records. The pinned values hold in both
/// builds; a record that read the storage would raise the count in one.
#[test]
fn records_change_nothing() {
    fn shown<T: core::fmt::Debug>((outcome, next): CallResult<T>) -> (String, Option<u64>) {
        let at = match next {
            NextCall::At(at) => Some(at),
            NextCall::Idle => None,
        };
        (std::format!("{outcome:?}"), at)
    }
    let genesis = genesis_zero_block(CURRENCY);
    let config = chain_config_block_from(1, genesis.view().hash(), &mut window_config_builder(16));
    let (a2, d3, g3, g4) = tie_fork(20);
    let mut bc = node();
    let mut seen = Vec::new();
    listen();
    let mut step = |bc: &mut Chain16<Slots>, (what, next): (String, Option<u64>)| {
        let head = bc.blocks.get(bc.active_chain_head_idx);
        let reads = bc.storage.reads.replace(0);
        seen.push((what, next, head.map(BlockEntry::sequence), reads));
    };
    for (at, block) in [&genesis, &config, &a2, &d3, &g3, &g4]
        .into_iter()
        .enumerate()
    {
        let result = bc.receive_block(block.view(), 1_000_000 * at as u64);
        step(&mut bc, shown(result));
    }
    corrupt(&mut bc, &g3);
    for now in [6_000_000, 7_000_000] {
        let result = bc.on_tick(now);
        step(&mut bc, shown(result));
    }
    let lost = slot(&bc, &g3);
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    assert!(bc.view_retained(lost, &mut buf).is_none());
    let result = bc.on_tick(8_000_000);
    step(&mut bc, shown(result));
    let result = bc.receive_block(g3.view(), 9_000_000);
    step(&mut bc, shown(result));
    assert_eq!(heard().is_empty(), !ON);
    let seen: Vec<_> = seen
        .iter()
        .map(|(what, next, head, reads)| (what.as_str(), *next, *head, *reads))
        .collect();
    let accepted = "AcceptedSilently";
    let asks = "SendMempoolReplenishmentRequest";
    let next = Some(1_385_238);
    assert_eq!(
        seen,
        [
            (accepted, None, Some(0), 0),
            (accepted, next, Some(1), 7),
            (accepted, next, Some(2), 0),
            (accepted, next, Some(3), 0),
            (accepted, next, Some(3), 3),
            // The switch to `g3`, `g4`.
            (accepted, next, Some(4), 8),
            (asks, Some(6_140_000), Some(4), 0),
            (asks, Some(8_000_000), Some(4), 0),
            // The lost `g3` ends Ready; its return ends the wait.
            (asks, Some(8_000_000), Some(0), 2),
            (accepted, Some(9_361_107), Some(4), 23),
        ]
    );
}
