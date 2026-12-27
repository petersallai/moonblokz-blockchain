//! Tests of the FR64 records (Stories 11.1, 11.2): what they say, when they are
//! written, and that they change nothing else.

use super::head_mark::{
    Node, Slots, active, corrupt, forged, meet, node, orphan, put, slot_in, slots, take, world,
};
use super::intake::transfer_by;
use super::switch::tie_fork;
use super::*;
use crate::api::schedule::HeadMark;
use std::string::{String, ToString};
use std::vec::Vec;

/// Whether this build writes records.
const ON: bool = cfg!(feature = "logging");

// Each test thread keeps its own lines from its first `listen` on, so parallel
// tests do not mix.
std::thread_local! {
    static LINES: core::cell::RefCell<Option<Vec<String>>> = const { core::cell::RefCell::new(None) };
    // Every line of this thread, through any number of `listen`s; for
    // `all_of` alone.
    static ALL: core::cell::RefCell<Option<Vec<String>>> = const { core::cell::RefCell::new(None) };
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
        ALL.with(|all| {
            if let Some(all) = all.borrow_mut().as_mut() {
                all.push(line.clone());
            }
        });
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

/// Every line of `scenario`, which may listen itself.
pub(super) fn all_of(scenario: impl FnOnce()) -> Vec<String> {
    listen();
    ALL.with(|all| *all.borrow_mut() = Some(Vec::new()));
    scenario();
    ALL.with(|all| all.borrow_mut().take()).expect("gathers")
}

/// The lines since [`listen`], which are none in a build without records.
pub(super) fn heard() -> Vec<String> {
    let lines = LINES
        .with(|lines| lines.borrow_mut().take())
        .expect("listens");
    framed(&lines);
    lines
}

/// Record 33 (AC6.1): between two calls each trial has its end, the last
/// started first. Every test that listens checks it.
fn framed(lines: &[String]) {
    let mut open = Vec::new();
    for line in lines {
        if let Some(trial) = line.strip_prefix("TRACE trial ") {
            open.push(std::format!("{trial} "));
        } else if let Some(end) = line.strip_prefix("TRACE trial-end ") {
            let trial = open.pop().expect("a trial that started");
            assert!(end.starts_with(&trial), "{end} ends {trial}");
            // A projection has no cause of its own; its reader tells one.
            let projection = ["reason=own-branch", "reason=votes-at-parent"];
            if projection.iter().any(|reason| trial.starts_with(reason)) {
                assert!(end.ends_with(" cause=none"), "{end}");
            }
        }
    }
    assert!(open.is_empty(), "no end: {open:?}");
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

/// The digest of a block's configuration, as a record writes it.
pub(super) fn digest(config: &Block) -> String {
    let view = config.view();
    let content = view.chain_config().expect("a configuration block");
    moonblokz_chain_types::calculate_hash(content.content())
        .iter()
        .map(|b| std::format!("{b:02x}"))
        .collect()
}

/// The lines of the records `events` since [`listen`] are `want`; none in a
/// build without records. Goes on listening.
pub(super) fn said<T: AsRef<str>>(events: &[&str], want: &[T]) {
    LINES.with(|lines| {
        let lines = lines.borrow();
        let lines = lines.as_ref().expect("listens");
        framed(lines);
        let lines: Vec<&str> = lines
            .iter()
            .map(String::as_str)
            .filter(|line| {
                line.split(' ')
                    .nth(1)
                    .is_some_and(|event| events.contains(&event))
            })
            .collect();
        let want: Vec<&str> = want.iter().map(AsRef::as_ref).collect();
        assert_eq!(lines, if ON { want } else { Vec::new() });
    });
}

/// One line since [`listen`] starts with `start`; it names `block` and ends
/// with `end`. None in a build without records. Goes on listening.
pub(super) fn told_once(start: &str, block: &Block, end: &str) {
    LINES.with(|lines| {
        let lines = lines.borrow();
        let lines = lines.as_ref().expect("listens");
        let mut told = lines.iter().filter(|line| line.starts_with(start));
        if ON {
            let line = told.next().expect("a line");
            let block = std::format!(" block={} ", name(block));
            let whole = std::format!("{line} ").contains(&block);
            assert!(whole && line.ends_with(end), "{line}");
        }
        assert_eq!(told.next(), None, "once");
    });
}

/// Record 24 since [`listen`]: one line, of `twin` beside the active block.
pub(super) fn tells_twin(state: &str, twin: &Block, active: &Block) {
    said(
        &["twin"],
        &[std::format!(
            "DEBUG twin state={state} creator={} block={} active={}",
            active.view().creator(),
            name(twin),
            name(active)
        )],
    );
}

/// Record 17 of the block of a `kind`, made from a `rank`.
pub(super) fn tells_created(block: &Block, kind: &str, rank: &str) {
    let view = block.view();
    said(
        &["created"],
        &[std::format!(
            "INFO created block={} kind={kind} rank={rank} txs={} bytes={}",
            name(block),
            view.transactions().map_or(0, |list| list.iter().count()),
            block.len()
        )],
    );
}

/// Record 11 since [`listen`]: `block` alone, for `cause`.
pub(super) fn deletes(block: &Block, cause: &str) {
    said(
        &["deleted"],
        &[std::format!(
            "DEBUG deleted first={} count=1 cause={cause}",
            name(block)
        )],
    );
}

fn phase(from: &str, to: &str, cause: &str, head: &str) -> String {
    std::format!("INFO phase from={from} to={to} cause={cause} head={head}")
}

/// Records 2 and 7 of a joining node: each phase change, no `head` for the head
/// a full check brings, then one `head` per block received, one that FR9 pacing
/// held (#5) included, and none for the losing rival.
#[test]
pub(super) fn a_joining_node_says_how_it_became_ready() {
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
    said(&["phase", "head"], &want);
}

/// The founder's genesis locks a configuration and is a phase change too, and
/// #1 is the head by then.
#[test]
pub(super) fn genesis_is_a_phase_change() {
    listen();
    let (_, b0, b1) = ready_genesis(16);
    // Record 17 for both, though no order names a rank for them.
    let created = |block: &Block, kind: &str| {
        std::format!(
            "INFO created block={} kind={kind} rank=none txs={} bytes={}",
            name(block),
            block
                .view()
                .transactions()
                .map_or(0, |list| list.iter().count()),
            block.len()
        )
    };
    said(
        &["created"],
        &[created(&b0, "ordinary"), created(&b1, "chain-config")],
    );
    said(
        &["config", "phase"],
        &[
            std::format!(
                "INFO config result=locked block={} digest={} cause=genesis",
                name(&b1),
                digest(&b1)
            ),
            phase("collecting", "ready", "genesis", &name(&b1)),
        ],
    );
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
    said(
        &["head"],
        &[std::format!(
            "INFO head block={} creator=0 kind=2 txs=0 votes=0 spent=0 added=0 value=0 tail=1",
            name(&a6)
        )],
    );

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
    said(
        &["head"],
        &[std::format!(
            "INFO head block={} creator=0 kind=1 txs=1 votes={} spent=0 added=0 value={value} tail=0",
            name(&a4),
            a4.view().consumed_votes()
        )],
    );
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
    said::<&str>(&["head"], &[]);
    listen();
    receive(&mut bc, &a2);
    assert_eq!(head_of(&bc), (3, g3.view().hash()));
    said(&["head"], &[(&a2, 2), (&g3, 1)].map(|(block, txs)| {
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
    said(
        &["head"],
        &[&g3, &g4].map(|block| std::format!("INFO head block={}", name(block))),
    );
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
    said(
        &["phase"],
        &[std::format!(
            "INFO phase from=ready to=collecting cause=corrupt-slot head={} given_up={} dropped=1",
            name(&a[0]),
            name(&a[5])
        )],
    );

    // Without block #0 there is no head to fall back to.
    let (mut bc, a, _) = world();
    corrupt(&mut bc, &a[0]);
    listen();
    meet(&mut bc, &a[0]);
    assert!(!bc.is_ready());
    said(
        &["phase"],
        &[std::format!(
            "INFO phase from=ready to=collecting cause=corrupt-slot head=none given_up={} dropped=0",
            name(&a[5])
        )],
    );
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

/// The same for the paths [`records_change_nothing`] does not take: a refused
/// block, an eviction, a tip that may not be taken, a faulty slot, a restart
/// whole, damaged and refused, a check that fails. The pacing tests pin a held
/// block and its release in both builds.
#[test]
fn records_change_nothing_on_the_other_paths() {
    // What a call accepted, its deadline, the head, the blocks and the reads.
    type Step = (u32, Option<u64>, Option<u32>, usize, u32);
    let mut seen: Vec<Step> = Vec::new();
    macro_rules! step {
        ($bc:expr, $accepted:expr, $next:expr) => {
            seen.push((
                u32::from($accepted),
                match $next {
                    NextCall::At(at) => Some(at),
                    NextCall::Idle => None,
                },
                $bc.blocks
                    .get($bc.active_chain_head_idx)
                    .map(BlockEntry::sequence),
                $bc.blocks.len(),
                $bc.storage.reads.replace(0),
            ))
        };
    }
    listen();
    let (mut bc, a, r) = world();
    bc.storage.reads.set(0);
    let unsigned = resign(&transfer(6, a[5].view().hash(), 0, 11), 0, 0, 0x66);
    let unread = slot_in(&bc.storage, &r[0]);
    bc.storage.unreadable.push(unread);
    let side = forged(&r[1], 9);
    let mut now = 1_000_000;
    let mut blocks: Vec<Block> = (0..5).map(|salt| orphan(7, salt)).collect();
    blocks.extend([unsigned, side]);
    for block in &blocks {
        now += 1_000;
        let (outcome, next) = bc.receive_block(block.view(), now);
        step!(bc, outcome == ReceiveBlockOutcome::AcceptedSilently, next);
    }
    let mut storage = bc.storage;
    for damage in 0..4 {
        match damage {
            0 => storage.unreadable.clear(),
            1 => storage.fuse.set((slot_in(&storage, &a[4]), 1)),
            2 => storage.fuse.set((slot_in(&storage, &a[4]), 2)),
            _ => storage.unreadable.extend(0..TEST_MAX_BLOCKS as u32),
        }
        let mut bc: Node = local_node(5, storage);
        let (outcome, next) = bc.initialize_from_storage(500);
        step!(bc, !matches!(outcome, InitOutcome::Rejected(_)), next);
        storage = bc.storage;
    }
    let mut bc = node();
    bc.storage.fail_lock = true;
    for block in [&a[1], &a[0], &blocks[0], &blocks[1]] {
        let (outcome, next) = bc.receive_block(block.view(), 1_000);
        step!(bc, outcome == ReceiveBlockOutcome::AcceptedSilently, next);
    }
    assert_eq!(heard().is_empty(), !ON);
    let at = Some(10_000);
    assert_eq!(
        seen,
        [
            (1, at, Some(5), 9, 0),
            (1, at, Some(5), 10, 0),
            (1, at, Some(5), 10, 1),
            (1, at, Some(5), 10, 1),
            (1, at, Some(5), 10, 1),
            (0, at, Some(5), 10, 0),
            (1, at, Some(5), 11, 4),
            (1, at, Some(5), 10, 70),
            (1, at, Some(0), 8, 39),
            (1, at, Some(0), 10, 50),
            (0, None, None, 0, 14),
            (1, at, None, 1, 0),
            (1, None, Some(0), 2, 4),
            (1, at, Some(0), 3, 4),
            (1, at, Some(0), 4, 4)
        ]
    );
}

/// The lines at `info!` and above.
fn told() -> Vec<String> {
    let mut lines = heard();
    lines.retain(|line| !line.starts_with("DEBUG") && !line.starts_with("TRACE"));
    lines
}

fn assert_told(want: &[String]) {
    assert_eq!(told(), if ON { want } else { &[] });
}

/// Record 1: what the restart found stands before the full check, which can
/// take hours, and its result at the end.
#[test]
pub(super) fn a_restart_says_what_it_found_and_where_it_ended() {
    let (bc, a, _) = world();
    let storage = bc.storage;
    listen();
    let mut bc: Node = local_node(5, storage);
    bc.initialize_from_storage(500);
    let fingerprint: String = crate::prng::seed_fingerprint(&crate::test_seed(0))
        .iter()
        .map(|b| std::format!("{b:02x}"))
        .collect();
    let tip = name(&a[5]);
    assert_told(&[
        std::format!("INFO seed fingerprint={fingerprint}"),
        "INFO boot blocks=8 skipped=0 first=none cause=none unlinked=0 config=locked w=6 h=3"
            .to_string(),
        std::format!("INFO phase from=collecting to=processing cause=candidate tip={tip}"),
        std::format!("INFO check-end tip={tip} length=6 result=valid"),
        phase("processing", "ready", "valid", &tip),
        std::format!("INFO boot-end result=resumed phase=ready head={tip}"),
    ]);

    // A new node, and one that holds its lock and no block yet.
    listen();
    let mut bc: Node = local_node(5, slots());
    bc.initialize_from_storage(500);
    said(
        &["boot", "boot-end", "collecting"],
        &[
            "INFO boot blocks=0 skipped=0 first=none cause=none unlinked=0 config=none w=none \
             h=none",
            "INFO boot-end result=started phase=collecting head=none",
        ],
    );

    let mut storage = slots();
    storage
        .inner
        .set_chain_configuration(&a[1])
        .ok()
        .expect("written");
    listen();
    let mut bc: Node = local_node(5, storage);
    bc.initialize_from_storage(500);
    said(
        &["boot", "boot-end"],
        &[
            "INFO boot blocks=0 skipped=0 first=none cause=none unlinked=0 config=locked w=6 h=3",
            "INFO boot-end result=resumed phase=collecting head=none",
        ],
    );
}

/// A refused restart says why, at `error!`, and nothing else of record 1.
#[test]
fn a_refused_restart_says_why() {
    let boot = |storage: Slots| {
        listen();
        let mut bc: Node = local_node(5, storage);
        bc.initialize_from_storage(500);
        bc
    };
    let refused = |cause: &str| {
        said(
            &["boot", "boot-end"],
            &[std::format!(
                "ERROR boot-end result=refused phase=collecting head=none cause={cause}"
            )],
        );
    };
    type Fault = fn() -> StorageError;
    let faults: [(Fault, &str); 3] = [
        (
            || StorageError::ControlPlaneUninitialized,
            "control-plane-uninitialized",
        ),
        (
            || StorageError::ControlPlaneCorrupted,
            "control-plane-corrupted",
        ),
        (|| StorageError::BackendIo { code: 210 }, "backend-io:210"),
    ];
    for (fault, cause) in faults {
        let mut storage = slots();
        storage.control_fault = Some(fault);
        let mut bc = boot(storage);
        refused(cause);
        said(
            &["storage-error"],
            &[std::format!(
                "ERROR storage-error slot=none op=control-read kind={cause}"
            )],
        );
        // It takes no block from then on, and says why for each.
        let block = &active()[0];
        let _ = bc.receive_block(block.view(), 1_000);
        said(
            &["block"],
            &[std::format!(
                "DEBUG block block={} creator=0 kind=1 result=refused cause=restart-refused",
                name(block)
            )],
        );
    }

    // The configuration: no measurable block, not signed by node #0, and
    // refused by the module.
    let [genesis, config, ..] = active();
    let mut bytes = config.serialized_bytes().to_vec();
    bytes[HEADER_SIZE + 2] ^= 0xFF;
    let unsigned = Block::from_bytes(&bytes).ok().expect("a block");
    let refused_content =
        chain_config_block_from(1, genesis.view().hash(), &mut window_config_builder(64));
    for (block, cause) in [
        (&super::restart::unmeasurable(), "configuration-unparsable"),
        (&unsigned, "chain-config-content-signature-invalid"),
        (&refused_content, "bound-violation:21"),
    ] {
        let mut storage = slots();
        storage
            .inner
            .set_chain_configuration(block)
            .ok()
            .expect("the storage does not judge it");
        boot(storage);
        refused(cause);
    }

    // Slots, and none of them a block.
    let mut storage = slots();
    storage
        .inner
        .save_block(0, &genesis, false)
        .ok()
        .expect("saved");
    storage.unreadable.push(0);
    boot(storage);
    said(
        &["boot", "boot-end"],
        &[
            "INFO boot blocks=0 skipped=1 first=0 cause=backend-io:9 unlinked=0 config=none \
             w=none h=none",
            "ERROR boot-end result=refused phase=collecting head=none cause=no-usable-block",
        ],
    );
    // The scan has no storage error of its own: `boot` counts them.
    said::<&str>(&["storage-error"], &[]);

    // A second start.
    let (mut bc, a, _) = world();
    listen();
    bc.initialize_from_storage(500);
    said(
        &["boot", "boot-end"],
        &[std::format!(
            "ERROR boot-end result=refused phase=ready head={} cause=already-initialized",
            name(&a[5])
        )],
    );
}

/// Record 3's reasons.
#[test]
pub(super) fn a_collecting_node_says_what_is_missing() {
    let collecting = |tip: &Block, length: u32, needed: &str, reason: &str| {
        said(
            &["collecting"],
            &[std::format!(
                "DEBUG collecting tip={} length={length} needed={needed} reason={reason}",
                name(tip)
            )],
        );
    };
    let a = active();
    let mut bc = node();
    listen();
    take(&mut bc, &a[0]);
    collecting(&a[0], 1, "none", "no-configuration");

    // The configuration is held, but not on this chain.
    let mut bc = node();
    take(
        &mut bc,
        &chain_config_block_from(40, [9; 32], &mut window_config_builder(W6)),
    );
    listen();
    take(&mut bc, &a[0]);
    take(&mut bc, &a[2]);
    let too_short = std::format!(
        "DEBUG collecting tip={} length=1 needed=9 reason=too-short",
        name(&a[2])
    );
    said(
        &["collecting"],
        &[
            std::format!(
                "DEBUG collecting tip={} length=1 needed=9 reason=no-configuration",
                name(&a[0])
            ),
            too_short,
        ],
    );

    // What fits FR2 and is no candidate can only be excluded by the marks.
    let mut bc = node();
    take(&mut bc, &a[0]);
    take(&mut bc, &a[1]);
    listen();
    bc.record_collecting();
    collecting(&a[1], 2, "9", "excluded-by-marks");

    // It is named before a longer chain that does not fit.
    let mut other = node();
    for idx in [0, 1, 3, 4, 5] {
        take(&mut other, &a[idx]);
    }
    listen();
    other.record_collecting();
    collecting(&a[1], 2, "9", "excluded-by-marks");

    // A lost link in the tree, which no path leaves behind.
    let genesis = slot(&bc, &a[0]);
    bc.blocks.delete(genesis);
    listen();
    bc.record_collecting();
    collecting(&a[1], 1, "9", "broken-link");
}

/// The lock, its failures and the loss of a tentative configuration.
#[test]
fn a_configuration_says_what_became_of_it() {
    let [genesis, config, ..] = active();
    let of = std::format!("block={} digest={}", name(&config), digest(&config));
    // The lock cannot be written.
    let mut bc = node();
    bc.storage.fail_lock = true;
    take(&mut bc, &config);
    listen();
    receive(&mut bc, &genesis);
    said(
        &["check-end", "config", "storage-error"],
        &[
            std::format!("INFO check-end tip={} length=2 result=valid", name(&config)),
            "ERROR storage-error slot=none op=control-write kind=backend-io:6".to_string(),
            std::format!("ERROR config result=lock-failed {of} cause=backend-io:6"),
        ],
    );
    // The block of the configuration cannot be read back, or holds another.
    let idx = bc.tentative_config_block_idx;
    bc.storage.fail_lock = false;
    bc.storage.unreadable.push(idx);
    listen();
    assert_eq!(
        bc.commit_durable_chain_config(idx),
        Err(LockFailure::Unreadable)
    );
    said(
        &["config"],
        &[std::format!(
            "ERROR config result=lock-failed {of} cause=unreadable"
        )],
    );
    bc.storage.unreadable.clear();
    listen();
    assert_eq!(
        bc.commit_durable_chain_config(bc.active_chain_head_idx),
        Err(LockFailure::Differs)
    );
    said(
        &["config"],
        &[std::format!(
            "ERROR config result=lock-failed block={} digest={} cause=differs",
            name(&genesis),
            digest(&config)
        )],
    );

    // A corrupt slot takes the tentative configuration; an arrival brings it.
    listen();
    corrupt(&mut bc, &config);
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let _ = bc.view_retained(idx, &mut buf);
    bc.on_tick(0);
    said(
        &["slot-released", "config"],
        &[
            std::format!(
                "ERROR slot-released slot={idx} block={} active=false",
                name(&config)
            ),
            std::format!("INFO config result=dropped {of} cause=corrupt-slot"),
        ],
    );
}

/// Record 6, one line per received block: every result, and the causes the
/// other tests do not meet.
#[test]
pub(super) fn a_received_block_says_what_became_of_it() {
    let line = |block: &Block, result: &str| {
        let view = block.view();
        std::format!(
            "DEBUG block block={} creator={} kind={} result={result}",
            name(block),
            view.creator(),
            view.payload_type()
        )
    };
    let a = active();
    let mut bc = node();
    listen();
    let other_zero = genesis_zero_block(CURRENCY + 1);
    receive(&mut bc, &a[0]);
    for block in [&a[2], &other_zero, &a[0], &a[1]] {
        receive(&mut bc, block);
    }
    said(
        &["block"],
        &[
            line(&a[0], "side cause=none"),
            line(&a[2], "orphan cause=none"),
            line(&other_zero, "refused cause=duplicate-genesis"),
            line(&a[0], "known cause=none"),
            line(&a[1], "side cause=none"),
        ],
    );

    let (mut bc, a, r) = world();
    let next = transfer(6, a[5].view().hash(), 0, CURRENCY);
    let unsigned = resign(&transfer(6, a[5].view().hash(), 0, 11), 0, 0, 0x66);
    let far = orphan(11, 1);
    let deep = orphan(2, 1);
    let near = orphan(7, 1);
    let side = forged(&r[1], 0);
    listen();
    for block in [&next, &unsigned, &far, &deep, &near, &side] {
        receive(&mut bc, block);
    }
    said(
        &["block"],
        &[
            line(&next, "refused cause=tail-drop-unpreserved"),
            line(&unsigned, "refused cause=creator-signature-invalid"),
            line(&far, "refused cause=long-disconnect-detected window=0..5"),
            line(&deep, "refused cause=below-bound window=0..5"),
            line(&near, "orphan cause=none"),
            line(&side, "side cause=none"),
        ],
    );
}

/// Record 8: the block that comes next, and what this node has to do with it.
#[test]
pub(super) fn a_new_head_says_what_comes_next() {
    let (mut bc, b1) = super::pacing::paced();
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 20, true);
    listen();
    // A duplicate and a tick move no head.
    let _ = bc.receive_block(b1.view(), 5);
    let _ = bc.on_tick(5);
    said::<&str>(&["next"], &[]);
    bc.replenishment_at = u64::MAX;
    listen();
    let (_, next) = bc.receive_block(a2.view(), u64::MAX / 2);
    let NextCall::At(at) = next else {
        panic!("replenishment is due");
    };
    said(
        &["block", "next"],
        &[
            std::format!(
                "DEBUG block block={} creator={} kind={} result=head cause=none",
                name(&a2),
                a2.view().creator(),
                a2.view().payload_type()
            ),
            std::format!(
                "DEBUG next seq=3 creator=1 rank=1 owes=none blocked=none at={at} why=replenishment"
            ),
        ],
    );

    // Block #0 of a joining node is a head too, and nothing comes after it.
    let mut bc = node();
    listen();
    receive(&mut bc, &active()[0]);
    said(
        &["next"],
        &[
            "DEBUG next seq=1 creator=none rank=none owes=unknown blocked=not-ready at=none why=none",
        ],
    );
}

/// The term that sets the wake-up at `now`, without the grace, is `why`.
pub(super) fn next_waits_for<S: StorageTrait, const SN: u32, const MB: usize>(
    bc: &mut ChainCap<S, SN, MB>,
    now: u64,
    why: &str,
) {
    let marker = core::mem::replace(&mut bc.grace_marker, u32::MAX);
    let (_, plan) = bc.next_call(now, Creation::Open, false, false, &mut None);
    bc.grace_marker = marker;
    assert_eq!(plan.why.to_string(), if ON { why } else { "" });
}

/// Why this node may not create, from the gate itself, and which term set the
/// wake-up.
#[test]
fn the_next_call_says_why() {
    fn plan<S: StorageTrait>(
        bc: &Chain16<S>,
        now: u64,
        creation: Creation,
        below: bool,
    ) -> [String; 2] {
        let (_, plan) = bc.next_call(now, creation, false, below, &mut None);
        [plan.blocked.to_string(), plan.why.to_string()]
    }
    let is = |got: [String; 2], want: [&str; 2]| {
        assert_eq!(got, if ON { want } else { [""; 2] });
    };
    let creator = || {
        let (mut bc, b1) = super::pacing::paced();
        // The first call reads what the next block owes.
        let _ = bc.on_tick(bc.t_accept);
        bc.replenishment_at = u64::MAX;
        (bc, b1)
    };
    let (mut bc, b1) = creator();
    is(plan(&bc, 5, Creation::Open, false), ["none", "none"]);
    bc.replenishment_at = 77;
    is(
        plan(&bc, 5, Creation::Open, true),
        ["none", "replenishment"],
    );
    bc.replenishment_at = u64::MAX;

    let held = transfer(2, b1.view().hash(), 0, 7);
    let now = bc.t_accept + 1;
    let _ = bc.receive_block(held.view(), now);
    is(
        plan(&bc, now, Creation::Open, false),
        ["own-child", "release"],
    );
    let _ = bc.receive_block(orphan(5, 1).view(), now);
    is(
        plan(&bc, now, Creation::Open, false),
        ["own-child", "parent-request"],
    );

    // Node #1 has a transaction and the turn; node #2 has one and waits for
    // the silent top.
    let with_a_transaction = |local: u32| {
        let (_, mut bc, _) = super::creation::creator_chain(local, 80);
        let _ = bc.on_tick(0);
        let pending = super::creation::pay(10, TEST_TRANSFER_FEE, 1);
        let tx = TransactionView::from_bytes(pending.as_bytes()).expect("a transaction");
        let _ = bc.receive_transaction(tx, 10);
        bc
    };
    let bc = with_a_transaction(2);
    is(plan(&bc, 10, Creation::Open, false), ["none", "grace"]);
    let mut bc = with_a_transaction(1);
    let now = 10;
    is(plan(&bc, now, Creation::Open, false), ["none", "creation"]);
    is(
        plan(&bc, now, Creation::Refused, false),
        ["refused", "grace"],
    );
    bc.active_open_run = 1;
    is(plan(&bc, now, Creation::Open, false), ["open-run", "grace"]);
    bc.active_open_run = NO_OPEN_RUN;
    bc.next_obligation = None;
    is(
        plan(&bc, now, Creation::Open, false),
        ["obligation-unknown", "grace"],
    );

    let (bc, _, _) = world();
    assert_eq!(bc.creation_gate_open(), Err(GateClosed::KeyNotRegistered));
    is(
        plan(&bc, 0, Creation::Open, false),
        ["key-not-registered", "none"],
    );
    assert_eq!(node().creation_gate_open(), Err(GateClosed::NotReady));
}

/// What the next block owes, for every obligation.
#[test]
fn a_new_head_says_what_the_next_block_owes() {
    let (mut bc, _, _) = world();
    let mut before = bc.begin_call(0);
    before.head = HeadMark::of(&bc.blocks, NONE_REF);
    listen();
    let owed = [
        (None, "unknown"),
        (Some(TailObligation::None), "none"),
        (Some(TailObligation::ChainConfig), "chain-config"),
        (Some(TailObligation::Balance), "balance"),
        (Some(TailObligation::Utxo), "utxo"),
    ];
    for (obligation, _) in owed {
        bc.next_obligation = obligation;
        let (next, plan) = bc.next_call(0, Creation::Refused, false, false, &mut None);
        bc.record_next(&before, &next, plan);
    }
    said(
        &["next"],
        &owed.map(|(_, word)| {
            std::format!(
                "DEBUG next seq=6 creator=0 rank=5 owes={word} blocked=refused at=none why=none"
            )
        }),
    );
}

/// Record 5's losses that no other test meets, each through the function that
/// writes it: a deletion, a released slot, a repeated read at a restart.
#[test]
fn a_lost_configuration_says_why() {
    let [_, config, ..] = active();
    let mut bc = node();
    take(&mut bc, &config);
    let idx = bc.tentative_config_block_idx;
    listen();
    assert_eq!(bc.delete_subtree(idx, crate::logging::cause("forged")), 1);
    said(
        &["config", "deleted"],
        &[
            std::format!(
                "INFO config result=dropped block={} digest={} cause=deleted",
                name(&config),
                digest(&config)
            ),
            std::format!("DEBUG deleted first={} count=1 cause=forged", name(&config)),
        ],
    );
    // Nothing deleted, no record.
    listen();
    assert_eq!(bc.delete_subtree(idx, crate::logging::cause("forged")), 0);
    said::<&str>(&["deleted"], &[]);
}

/// The slot of the tentative configuration leaves the horizon: the node was
/// Ready then and its configuration locked, so the state is set by hand. The
/// configuration of the record is the held one.
#[test]
fn a_released_configuration_is_dropped() {
    let (mut bc, a, _) = world();
    let next = active_block_at(&bc, 5);
    let six = balance_snapshot(&bc, 6, next.view().hash());
    take(&mut bc, &six);
    let genesis = slot(&bc, &a[0]);
    bc.tentative_config_block_idx = genesis;
    listen();
    while bc.blocks.find(0, &a[0].view().hash()).is_some() {
        assert!(bc.advance_snake_chain_tail());
    }
    said(
        &["config"],
        &[std::format!(
            "INFO config result=dropped block={} digest={} cause=released",
            name(&a[0]),
            digest(&a[1])
        )],
    );
}

/// A restart whose later reads fail: the block is left out, counted, and named
/// with its first cause (DEC-647).
#[test]
fn a_restart_counts_the_blocks_left_out() {
    let boot = |blocks: &[&Block], fuse: (u32, u32)| {
        let mut storage = slots();
        for (idx, block) in blocks.iter().enumerate() {
            storage
                .inner
                .save_block(idx as u32, block, false)
                .ok()
                .expect("saved");
        }
        storage.fuse.set(fuse);
        listen();
        let mut bc: Node = local_node(5, storage);
        bc.initialize_from_storage(500);
    };
    let found = |text: &str| {
        said(
            &["boot"],
            &[std::format!("INFO boot {text} config=none w=none h=none")],
        );
    };
    let of = [transfer(7, [7; 32], 0, 1), transfer(6, [6; 32], 0, 1)];
    let child = transfer(8, of[0].view().hash(), 0, 1);
    boot(&[&of[0], &child, &of[1]], (0, 0));
    found("blocks=2 skipped=1 first=0 cause=backend-io:9 unlinked=0");
    // The second read is for the link, the third for the parent's hash: then
    // the child stands on it already.
    boot(&[&of[0], &child, &of[1]], (0, 1));
    found("blocks=2 skipped=1 first=0 cause=backend-io:9 unlinked=0");
    boot(&[&of[0], &child, &of[1]], (0, 2));
    found("blocks=2 skipped=1 first=0 cause=backend-io:9 unlinked=1");

    // The configuration block, once it is loaded.
    let [_, config, ..] = active();
    boot(&[&config, &of[0]], (0, 3));
    let source = std::format!("block={} digest={}", name(&config), digest(&config));
    said(
        &["config", "boot"],
        &[
            std::format!("INFO config result=loaded {source} cause=held"),
            std::format!("INFO config result=dropped {source} cause=unreadable"),
            "INFO boot blocks=1 skipped=1 first=0 cause=backend-io:9 unlinked=0 config=none \
             w=none h=none"
                .to_string(),
        ],
    );
}

/// The marks a restart cannot read count as absent, each told.
#[test]
fn an_unreadable_mark_is_a_storage_error() {
    let (bc, _, _) = world();
    let mut storage = bc.storage;
    storage.marks_unreadable = true;
    listen();
    let mut bc: Node = local_node(5, storage);
    bc.initialize_from_storage(500);
    assert!(heard_of(
        "ERROR storage-error slot=0 op=read-mark kind=backend-io:5"
    ));
}

/// Record 11 for a block that only the lock can measure, and for a fork the
/// head leaves behind.
#[test]
pub(super) fn a_block_that_no_longer_fits_is_deleted() {
    // A chain of `W + H` small blocks, and a large one on another branch.
    let mut prev = [0xAB; 32];
    let mut chain: Vec<Block> = Vec::new();
    for seq in 97..=104 {
        let block = if seq == 100 {
            balance_block(seq, prev, &[(0, 1_000, 0, 1)], 0)
        } else {
            transfer(seq, prev, 0, 0)
        };
        prev = block.view().hash();
        chain.push(block);
    }
    chain.push(chain_config_block_from(
        105,
        prev,
        &mut small_limit_config_builder(W6),
    ));
    let outputs = utxo_tx(107, &[], None, &BIG_TX_OUTPUTS);
    let big = complex_tx_block(107, [9; 32], 0, 0, &[&outputs]);
    let mut bc = node();
    listen();
    for block in core::iter::once(&big).chain(&chain) {
        receive(&mut bc, block);
    }
    assert!(bc.is_ready());
    said(
        &["deleted"],
        &[std::format!(
            "DEBUG deleted first={} count=1 cause=too-large",
            name(&big)
        )],
    );

    let (mut bc, _, r) = world();
    let head = active_block_at(&bc, 5);
    let six = balance_snapshot(&bc, 6, head.view().hash());
    listen();
    take(&mut bc, &six);
    said(
        &["deleted"],
        &[std::format!(
            "DEBUG deleted first={} count=2 cause=out-of-reach",
            name(&r[0])
        )],
    );
}

/// Record 13 of an active slot: what the node gives up with it.
#[test]
pub(super) fn a_lost_active_slot_is_an_error() {
    let (mut bc, a, _) = world();
    let idx = slot_in(&bc.storage, &a[5]);
    corrupt(&mut bc, &a[5]);
    listen();
    meet(&mut bc, &a[5]);
    said(
        &["slot-released", "storage-error"],
        &[std::format!(
            "ERROR slot-released slot={idx} block={} active=true",
            name(&a[5])
        )],
    );
}

/// Record 4's progress: every 64 blocks, and not at the end.
#[test]
pub(super) fn a_long_check_says_how_far_it_is() {
    type Long = ChainCap<MemoryBackend<{ 90 * MAX_BLOCK_SIZE + 8000 }>, 72, 88>;
    let long = |local: u32| -> Long {
        let mut storage = MemoryBackend::new();
        storage
            .init(
                [key_of(local); PRIVATE_KEY_SIZE],
                0,
                [0u8; INIT_PARAMS_SIZE],
            )
            .ok()
            .expect("the test backend initializes");
        local_node_cap(local, storage)
    };
    let mut founder = long(0);
    let genesis = founder
        .process_genesis(CURRENCY, window_config_builder(72).content())
        .ok()
        .expect("genesis succeeds");
    let mut blocks = std::vec![genesis.block_zero, genesis.block_one];
    for seq in 2..=65 {
        let previous = blocks.last().expect("a block").view().hash();
        let block = real_on(&founder, &transfer(seq, previous, 0, u64::from(seq)), 0, 1);
        assert_eq!(
            receive(&mut founder, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        blocks.push(block);
    }
    // The configuration last, so that the check starts with every block held.
    let mut joiner = long(5);
    let checked = |joiner: &mut Long, order: &mut dyn Iterator<Item = &Block>| {
        listen();
        for block in order {
            receive(joiner, block);
        }
    };
    checked(&mut joiner, &mut blocks[2..].iter().chain(&blocks[..2]));
    let tip = name(&blocks[65]);
    said(
        &["check", "check-end"],
        &[
            std::format!("INFO check tip={tip} position=64 length=66"),
            std::format!("INFO check-end tip={tip} length=66 result=valid"),
        ],
    );
    // One that ends at the 64th block says it once.
    let mut joiner = long(5);
    checked(&mut joiner, &mut blocks[2..64].iter().chain(&blocks[..2]));
    said(
        &["check", "check-end"],
        &[std::format!(
            "INFO check-end tip={} length=64 result=valid",
            name(&blocks[63])
        )],
    );
}

/// Record 4 for a fault of this node: no block is named and none is deleted.
#[test]
fn a_check_that_cannot_read_says_so() {
    let [genesis, config, ..] = active();
    let mut bc = node();
    take(&mut bc, &config);
    let idx = slot_in(&bc.storage, &config);
    bc.storage.unreadable.push(idx);
    listen();
    receive(&mut bc, &genesis);
    said(
        &["check-end", "deleted"],
        &[std::format!(
            "WARN check-end tip={} length=2 result=local block=none cause=storage-read deleted=0",
            name(&config)
        )],
    );
}

/// Record 15's results that no received block leads to, or not alone.
#[test]
pub(super) fn a_comparison_says_what_it_led_to() {
    let compare = |tip: &Block, value: &str, active: u64, result: &str| {
        said(
            &["compare", "switch"],
            &[std::format!(
                "DEBUG compare tip={} value={value} active={active} result={result}",
                name(tip)
            )],
        );
    };
    let (mut bc, a, r) = world();
    let tip = slot(&bc, &r[1]);
    let value = bc.known_value(tip).expect("judged").to_string();
    let active_value = bc.active_branch_value;

    // The rival ends one block below the head: its window is short.
    listen();
    assert_eq!(bc.switch_target([Some(tip), None]), None);
    compare(&r[1], &value, active_value, "too-short");
    // With several, the highest-ranked one that may not be taken.
    listen();
    let below = slot(&bc, &r[0]);
    assert_eq!(bc.switch_target([Some(below), Some(tip)]), None);
    compare(&r[1], &value, active_value, "too-short");
    // The head itself, or nothing, is no comparison.
    listen();
    assert_eq!(
        bc.switch_target([Some(bc.active_chain_head_idx), None]),
        None
    );
    said::<&str>(&["compare"], &[]);

    // A tip that is high enough and has no value yet.
    let unjudged = (90..)
        .map(|amount| transfer(5, a[4].view().hash(), 0, amount))
        .find(|block| block.view().hash() > a[5].view().hash())
        .expect("the lower hash is the head's");
    take(&mut bc, &unjudged);
    let idx = slot(&bc, &unjudged);
    bc.blocks.set_status(idx, BlockStatus::Stored);
    listen();
    assert_eq!(bc.switch_target([Some(tip), Some(idx)]), None);
    compare(&r[1], &value, active_value, "too-short");
    listen();
    assert_eq!(bc.switch_target([Some(idx), None]), None);
    compare(&unjudged, "none", active_value, "no-value");

    // The bounds of a switch, which FR58 enforces at the arrival already.
    let tail = bc.snake_chain_tail_idx;
    bc.snake_chain_tail_idx = bc.active_chain_head_idx;
    listen();
    assert!(matches!(bc.switch_toward(tip), SwitchOutcome::NotAdmitted));
    compare(&r[1], &value, active_value, "out-of-bound");
    bc.snake_chain_tail_idx = tail;
    let far = orphan(7, 1);
    take(&mut bc, &far);
    listen();
    assert!(matches!(
        bc.switch_toward(slot(&bc, &far)),
        SwitchOutcome::NotAdmitted
    ));
    compare(&far, "none", active_value, "no-common-block");

    // A block of the rival that cannot be read.
    let unread = slot_in(&bc.storage, &r[0]);
    bc.storage.unreadable.push(unread);
    listen();
    assert!(matches!(bc.switch_toward(tip), SwitchOutcome::Kept));
    compare(&r[1], &value, active_value, "local:storage-read");
}

/// Record 16 of a switch that succeeds: the steps, and the new heads after it.
#[test]
pub(super) fn a_switch_says_how_far_it_went() {
    let (mut bc, a, r) = world();
    let names = std::format!(
        "from={} to={} ancestor={}",
        name(&a[5]),
        name(&r[1]),
        name(&a[2])
    );
    listen();
    let tip = slot(&bc, &r[1]);
    assert!(matches!(bc.switch_toward(tip), SwitchOutcome::Switched));
    let lines = heard();
    if ON {
        let of = |event: &str| {
            lines
                .iter()
                .position(|line| line.split(' ').nth(1) == Some(event))
                .expect("written")
        };
        assert_eq!(lines[of("switch")], std::format!("INFO switch {names}"));
        assert_eq!(
            lines[of("switch-end")],
            std::format!("INFO switch-end {names} undone=3 applied=2 result=done")
        );
        assert!(of("compare") < of("switch"));
        assert!(of("switch-end") < of("head"));
    }
}

/// Record 10 is bounded alike: once until the head changes or another block
/// stands in the slot.
#[test]
pub(super) fn a_stalled_head_is_told_once() {
    let (mut bc, a, r) = world();
    let slot_of_four = slot(&bc, &a[4]);
    let line =
        |block: &Block| std::format!("WARN stalled block={} cause=storage-read", name(block));
    let stall = |bc: &Node, idx: u32| bc.record_stalled(idx, &ProcessingError::StorageRead);
    listen();
    stall(&bc, slot_of_four);
    stall(&bc, slot_of_four);
    said(&["stalled"], &[line(&a[4])]);

    let six = balance_snapshot(&bc, 6, a[5].view().hash());
    take(&mut bc, &six);
    assert_eq!(bc.active_chain_head_idx, slot(&bc, &six));
    stall(&bc, slot_of_four);
    said(&["stalled"], &[line(&a[4]), line(&a[4])]);

    let mut entry = BlockEntry::new(r[1].view().hash(), NONE_REF, r[1].view().sequence());
    entry.set_status(BlockStatus::Stored);
    bc.blocks.delete(slot_of_four);
    bc.blocks.insert_at(slot_of_four, entry);
    stall(&bc, slot_of_four);
    said(&["stalled"], &[line(&a[4]), line(&a[4]), line(&r[1])]);
}

/// DEC-645: a fault is written when it differs from the last one written, and
/// again after the place has worked.
#[test]
pub(super) fn a_repeating_fault_is_told_once() {
    let (mut bc, a, _) = world();
    let [one, two] = [&a[3], &a[4]].map(|block| slot_in(&bc.storage, block));
    let line =
        |slot: u32| std::format!("ERROR storage-error slot={slot} op=read kind=backend-io:9");
    let read = |bc: &Node, slot: u32| {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let _ = bc.view_retained(slot, &mut buf);
    };
    bc.storage.unreadable.extend([one, two]);
    listen();
    for _ in 0..3 {
        read(&bc, one);
    }
    said(&["storage-error"], &[line(one)]);
    // It works, and fails again.
    bc.storage.unreadable.retain(|slot| *slot != one);
    read(&bc, one);
    bc.storage.unreadable.push(one);
    read(&bc, one);
    said(&["storage-error"], &[line(one), line(one)]);
    // Two bad slots: a line at each change between them. A good read
    // elsewhere forgets nothing.
    read(&bc, two);
    read(&bc, slot_in(&bc.storage, &a[2]));
    read(&bc, two);
    read(&bc, one);
    said(
        &["storage-error"],
        &[line(one), line(one), line(two), line(one)],
    );
}

/// Record 32: neither a block nor a storage fault reaches these, so each test
/// breaks the state by hand (DEC-648).
#[test]
pub(super) fn what_cannot_happen_is_an_error() {
    // The value the comparison ranked.
    let (mut bc, a, r) = world();
    let tip = slot(&bc, &r[1]);
    let reached = bc.known_value(tip).expect("judged");
    bc.chain_heads.set_branch_value(tip, 7);
    listen();
    assert!(matches!(bc.switch_toward(tip), SwitchOutcome::Kept));
    said(
        &["impossible", "switch-end"],
        &[
            std::format!(
                "ERROR impossible site=switch-value tip={} ranked=7 reached={reached}",
                name(&r[1])
            ),
            std::format!(
                "WARN switch-end from={} to={} ancestor={} undone=3 applied=2 \
                 result=abandoned cause=value",
                name(&a[5]),
                name(&r[1]),
                name(&a[2])
            ),
        ],
    );

    // The value of the restored chain.
    let (mut bc, a, _) = world();
    let head = bc.active_chain_head_idx;
    let recorded = bc.active_branch_value + 1;
    listen();
    bc.restore_original(head, head, recorded, None);
    said(
        &["impossible"],
        &[std::format!(
            "ERROR impossible site=restored-value head={} recorded={recorded} reached={}",
            name(&a[5]),
            recorded - 1
        )],
    );

    // The tail of the active chain, for an extension and for a switch.
    let (mut bc, a, _) = world();
    let head = bc.active_chain_head_idx;
    bc.snake_chain_tail_idx = NONE_REF;
    listen();
    bc.commit_switch(head, head, 0, 1, 0);
    bc.record_support_state();
    said(&["support-off"], &["ERROR support-off cause=switch-tail"]);
    let step = TailStep {
        value: 0,
        creator: 0,
    };
    let facts = crate::logging::head_facts(&a[5].view());
    bc.promote_head_extension(head, 0, 0, Some(step), facts);
    said(
        &["impossible"],
        &[
            std::format!(
                "ERROR impossible site=switch-tail tip={} tail=none",
                name(&a[5])
            ),
            std::format!(
                "ERROR impossible site=extension-tail head={} tail=none",
                name(&a[5])
            ),
        ],
    );

    // A side branch that does not reach the active chain, though its entry
    // says so; and a switch without a tail.
    let (mut bc, a, r) = world();
    let (low, tip) = (slot(&bc, &r[0]), slot(&bc, &r[1]));
    bc.blocks.set_parent_ref(low, NONE_REF);
    listen();
    assert!(matches!(
        bc.walk_side_branch(tip),
        Err(ProcessingError::MissingBlock)
    ));
    said(
        &["impossible"],
        &[std::format!(
            "ERROR impossible site=side-walk tip={} head={}",
            name(&r[1]),
            name(&a[5])
        )],
    );
    // An unreadable block is not one of these.
    bc.storage.unreadable.push(tip);
    listen();
    assert!(matches!(
        bc.walk_side_branch(tip),
        Err(ProcessingError::StorageRead)
    ));
    said::<&str>(&["impossible"], &[]);
    let (mut bc, _, r) = world();
    let tip = slot(&bc, &r[1]);
    bc.snake_chain_tail_idx = NONE_REF;
    listen();
    assert!(matches!(bc.switch_toward(tip), SwitchOutcome::NotAdmitted));
    assert!(heard_of("result=local:missing-block"));

    // A cycle of parent references.
    let mut bc = node();
    let a = active();
    take(&mut bc, &a[0]);
    take(&mut bc, &a[2]);
    let (low, high) = (slot(&bc, &a[0]), slot(&bc, &a[2]));
    bc.blocks.set_parent_ref(low, high);
    bc.blocks.set_parent_ref(high, low);
    listen();
    assert!(matches!(
        bc.run_processing_pass(high),
        Err(ProcessingError::MarkOverflow)
    ));
    said(
        &["impossible"],
        &[std::format!(
            "ERROR impossible site=ancestry-cycle tip={} blocks={TEST_MAX_BLOCKS}",
            name(&a[2])
        )],
    );

    // The circulating currency: #9 takes more out than there is.
    let (mut bc, chain, _) = super::currency::currency_chain();
    for _ in 0..2 {
        bc.undo_active_head().expect("undoes");
    }
    bc.circulating_currency = 0;
    let nine = slot(&bc, &chain[9]);
    listen();
    assert!(matches!(
        bc.apply_stored_child(nine, bc.snake_chain_tail_idx),
        ChildStep::Local(ProcessingError::CurrencyOutOfRange)
    ));
    said(
        &["impossible"],
        &[std::format!(
            "ERROR impossible site=currency block={} total=0",
            name(&chain[9])
        )],
    );
}

/// While the check fails by the same fault of this node, its records are
/// `debug!` after the first ones (DEC-650): any received block can start one.
#[test]
fn a_repeating_check_fault_is_a_warning_once() {
    let levels = || {
        let mut lines = heard();
        lines.retain(|line| ["phase", "check-end", "config"].contains(&event(line)));
        lines
            .iter()
            .map(|line| line.split(' ').take(2).collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
    };
    fn event(line: &str) -> &str {
        line.split(' ').nth(1).unwrap_or("")
    }
    let expect = |want: &[&str]| assert_eq!(levels(), if ON { want } else { &[] });
    let a = active();
    let mut bc = node();
    bc.storage.fail_lock = true;
    take(&mut bc, &a[1]);
    listen();
    receive(&mut bc, &a[0]);
    let first = ["INFO phase", "INFO check-end", "ERROR config", "INFO phase"];
    expect(&first);
    for salt in 0..2 {
        listen();
        receive(&mut bc, &orphan(5, salt));
        expect(&[
            "DEBUG phase",
            "DEBUG check-end",
            "DEBUG config",
            "DEBUG phase",
        ]);
    }
    // A check that finds a block invalid ends the repetition.
    let tip = slot(&bc, &orphan(5, 1));
    bc.enter_phase(LifecyclePhase::Processing);
    listen();
    bc.recover_from_failed_pass(
        ProcessingError::Vote(VoteEngineError::AccumulatedVoteOverflow),
        tip,
    );
    expect(&["INFO phase", "WARN check-end"]);
    listen();
    receive(&mut bc, &orphan(5, 5));
    expect(&first);
    // Another fault is told again; the check starts as a repeating one.
    let config = slot_in(&bc.storage, &a[1]);
    bc.storage.unreadable.push(config);
    listen();
    receive(&mut bc, &orphan(5, 2));
    expect(&["DEBUG phase", "INFO phase", "WARN check-end"]);
    listen();
    receive(&mut bc, &orphan(5, 3));
    expect(&["DEBUG phase", "DEBUG phase", "DEBUG check-end"]);
    // It works: Ready is told, and the next fault is a new one.
    bc.storage.unreadable.clear();
    bc.storage.fail_lock = false;
    listen();
    receive(&mut bc, &orphan(5, 4));
    assert!(bc.is_ready());
    expect(&[
        "DEBUG phase",
        "DEBUG check-end",
        "INFO config",
        "INFO phase",
    ]);
    listen();
    bc.ask_reentry(true, crate::logging::cause("asked"));
    bc.storage.unreadable.push(config);
    bc.reenter_if_due();
    assert!(!bc.is_ready());
    expect(&["INFO phase", "INFO phase", "INFO phase", "WARN check-end"]);
}

/// The store of [`world`], and then `extra` orphans.
fn store_with(extra: u8) -> (Slots, [Block; 6]) {
    let (bc, a, _) = world();
    let mut storage = bc.storage;
    for salt in 0..extra {
        put(&mut storage, &orphan(7, salt));
    }
    (storage, a)
}

/// DEC-651: a store with blocks that leaves an empty tree is refused, also
/// where the bounding of the heads took some of them out first. `boot` counts
/// the blocks of the tree.
#[test]
fn a_restart_goes_by_the_tree() {
    let store = || {
        let mut storage = slots();
        for salt in 0..8 {
            put(&mut storage, &orphan(20 + u32::from(salt), salt));
        }
        storage
    };
    listen();
    let mut bc: Node = local_node(5, store());
    let _ = bc.initialize_from_storage(500);
    assert_eq!(bc.blocks.len(), 4);
    said(
        &["boot"],
        &[
            "INFO boot blocks=4 skipped=0 first=none cause=none unlinked=0 config=none w=none h=none",
        ],
    );
    // The two scans and some of the last reads succeed, then none.
    for reads in 16..=20 {
        let storage = store();
        storage.reads_left.set(reads);
        let mut bc: Node = local_node(5, storage);
        listen();
        let (outcome, _) = bc.initialize_from_storage(500);
        assert_eq!(bc.blocks.len(), 0, "{reads}");
        assert!(
            matches!(
                outcome,
                InitOutcome::Rejected(RestartRejectReason::NoUsableTree)
            ),
            "{reads}"
        );
        assert!(heard_of("INFO boot blocks=0 skipped="), "{reads}");
        bc.storage.reads_left.set(u32::MAX);
        assert_ne!(
            receive(&mut bc, &orphan(50, 9)),
            ReceiveBlockOutcome::AcceptedSilently,
            "{reads}"
        );
    }
}

/// A corrupt block left out at the restart does not stay noted: the next
/// corrupt slot, met by the full check, is released in the same call.
#[test]
fn a_block_left_out_hides_no_corrupt_slot() {
    for tail_fails in [false, true] {
        let (mut storage, a) = store_with(1);
        let tail = put(&mut storage, &orphan(7, 1));
        let four = slot_in(&storage, &a[4]);
        storage.late.set((four, 2));
        if tail_fails {
            storage.fuse_corrupts = true;
            storage.fuse.set((tail, 2));
        }
        listen();
        let mut bc: Node = local_node(5, storage);
        let (_, next) = bc.initialize_from_storage(500);
        assert!(bc.blocks.find(4, &a[4].view().hash()).is_none());
        assert!(matches!(next, NextCall::At(_)), "{tail_fails}");
        said(
            &["slot-released"],
            &[std::format!(
                "ERROR slot-released slot={four} block={} active=false",
                name(&a[4])
            )],
        );
    }
}

/// Record 3 where the node loses its candidate without a stored block: at a
/// restart, where the marks exclude what is left, and at a release that ends
/// Ready.
#[test]
fn a_node_without_a_candidate_always_says_so() {
    let (bc, a, r) = world();
    let mut storage = bc.storage;
    let three = slot_in(&storage, &a[3]);
    storage.unreadable.push(three);
    listen();
    let mut bc: Node = local_node(5, storage);
    let _ = bc.initialize_from_storage(500);
    assert!(!bc.is_ready());
    let excluded = |tip: &Block, length: u32| {
        std::format!(
            "DEBUG collecting tip={} length={length} needed=9 reason=excluded-by-marks",
            name(tip)
        )
    };
    said(&["collecting"], &[excluded(&r[1], 5)]);

    let (mut bc, a, r) = world();
    corrupt(&mut bc, &a[3]);
    listen();
    meet(&mut bc, &a[3]);
    assert!(!bc.is_ready());
    said(&["collecting"], &[excluded(&r[1], 5)]);

    // Only the head is lost: the rest is checked in the next call.
    let (mut bc, a, _) = world();
    corrupt(&mut bc, &a[5]);
    listen();
    meet(&mut bc, &a[5]);
    assert!(!bc.is_ready());
    said::<&str>(&["collecting"], &[]);

    // A check that takes the configuration with the block it deletes: at the
    // lock (a block too large, which only the lock can say) and in the pass.
    for large in [true, false] {
        let mut prev = [0xAB; 32];
        let mut chain: Vec<Block> = Vec::new();
        for seq in 97..=104 {
            let block = match seq {
                100 => balance_block(seq, prev, &[(0, 1_000, 0, 1)], 0),
                101 if large => big_block(seq, prev),
                101 => transfer(seq, prev, 0, 2_000),
                _ => transfer(seq, prev, 0, 0),
            };
            prev = block.view().hash();
            chain.push(block);
        }
        chain.push(chain_config_block_from(
            105,
            prev,
            &mut small_limit_config_builder(W6),
        ));
        let mut bc = node();
        listen();
        for block in &chain {
            receive(&mut bc, block);
        }
        assert!(!bc.is_ready());
        assert_eq!(bc.blocks.len(), 4);
        let (tip, cut) = (name(&chain[8]), name(&chain[4]));
        let end = if large {
            std::format!("block={cut} cause=block-too-large deleted=5")
        } else {
            std::format!("block={cut} cause=insufficient-balance deleted=5")
        };
        said(
            &["check-end"],
            &[std::format!(
                "WARN check-end tip={tip} length=9 result=invalid {end}"
            )],
        );
        LINES.with(|lines| {
            let lines = lines.borrow();
            let last = lines.as_ref().and_then(|lines| lines.last());
            let want = std::format!(
                "DEBUG collecting tip={} length=4 needed=none reason=no-configuration",
                name(&chain[3])
            );
            assert!(!ON || last == Some(&want), "{last:?}");
        });
    }

    // A return to Collecting that finds nothing to check.
    let (mut bc, a, _) = world();
    bc.ask_reentry(true, crate::logging::cause("asked"));
    let genesis = slot(&bc, &a[1]);
    bc.blocks.delete(genesis);
    listen();
    bc.reenter_if_due();
    assert!(!bc.is_ready());
    assert!(heard_of("DEBUG collecting tip="));
}

/// A block of several transfers, above the small limit.
fn big_block(seq: u32, prev: [u8; 32]) -> Block {
    tx_block(seq, prev, 0, |b| {
        for amount in 0..8 {
            b.add_node_transfer(&transfer_tx(seq, 0, amount))
                .ok()
                .expect("add transfer");
        }
    })
}

/// The first call after the genesis says what comes next: the genesis call has
/// no time and schedules nothing.
#[test]
fn the_call_after_the_genesis_says_what_comes_next() {
    let (mut bc, _, _) = ready_genesis(16);
    listen();
    let _ = bc.on_tick(5);
    assert!(heard_of(
        "DEBUG next seq=2 creator=0 rank=0 owes=none blocked=none"
    ));
    listen();
    let _ = bc.on_tick(6);
    said::<&str>(&["next"], &[]);

    // A joining node has nothing to say of the next block.
    let mut bc: Node = local_node(5, slots());
    listen();
    let _ = bc.receive_block(orphan(5, 0).view(), 10);
    said::<&str>(&["next"], &[]);
}

/// A block that arrives after its child is a step of the active chain, and one
/// inside a side branch is no tip: record 15 names neither.
#[test]
fn a_block_that_is_no_tip_is_not_compared() {
    let (mut bc, _, _) = ready_genesis(16);
    let (a2, _, g3, g4) = tie_fork(20);
    receive(&mut bc, &g3);
    receive(&mut bc, &g4);
    listen();
    receive(&mut bc, &a2);
    assert_eq!(head_of(&bc), (3, g3.view().hash()));
    let two = slot(&bc, &a2);
    said::<&str>(&["compare"], &[]);
    assert_eq!(bc.switch_target([Some(two), None]), None);
    said::<&str>(&["compare"], &[]);

    let (bc, _, r) = world();
    listen();
    assert_eq!(bc.switch_target([Some(slot(&bc, &r[0])), None]), None);
    said::<&str>(&["compare"], &[]);
}

/// Reading and writing the head's mark fail in every call: a line each, once.
#[test]
fn two_faults_of_one_slot_are_told_once() {
    let (mut bc, _, _) = world();
    let head = bc.active_chain_head_idx;
    bc.storage.fail_marks = true;
    bc.storage.marks_unreadable = true;
    listen();
    for now in 1..4 {
        let _ = bc.on_tick(now);
    }
    let lines = [("read-mark", 5), ("mark", 8)].map(|(op, code)| {
        std::format!("ERROR storage-error slot={head} op={op} kind=backend-io:{code}")
    });
    said(&["storage-error"], &lines);
    // One of them works again and fails again.
    bc.storage.fail_marks = false;
    bc.mark_active_head();
    bc.storage.fail_marks = true;
    bc.mark_active_head();
    said(
        &["storage-error"],
        &[lines[0].clone(), lines[1].clone(), lines[1].clone()],
    );
}

/// A switch and a return to Collecting change the head: a stalled block is
/// told again.
#[test]
fn a_stalled_head_is_told_again_after_a_new_one() {
    let (mut bc, a, r) = world();
    let four = slot(&bc, &a[4]);
    let stall = |bc: &Node| bc.record_stalled(four, &ProcessingError::StorageRead);
    let line = std::format!("WARN stalled block={} cause=storage-read", name(&a[4]));
    listen();
    stall(&bc);
    let tip = slot(&bc, &r[1]);
    assert!(matches!(bc.switch_toward(tip), SwitchOutcome::Switched));
    stall(&bc);
    said(&["stalled"], &[&line, &line]);
    bc.leave_ready(bc.head_name());
    stall(&bc);
    said(&["stalled"], &[&line, &line, &line]);
}

/// A vote error names the tip, which it deletes; a configuration that cannot
/// be adopted says why.
#[test]
fn a_failed_check_names_what_it_deletes() {
    let a = active();
    let mut bc = node();
    take(&mut bc, &a[0]);
    take(&mut bc, &a[2]);
    let tip = slot(&bc, &a[2]);
    bc.enter_phase(LifecyclePhase::Processing);
    listen();
    bc.recover_from_failed_pass(
        ProcessingError::Vote(VoteEngineError::AccumulatedVoteOverflow),
        tip,
    );
    assert!(bc.blocks.get(tip).is_none());
    let two = name(&a[2]);
    said(
        &["check-end"],
        &[std::format!(
            "WARN check-end tip={two} length=1 result=invalid block={two} \
             cause=accumulated-vote-overflow deleted=1"
        )],
    );

    let mut bc = node();
    take(&mut bc, &a[1]);
    let config = slot(&bc, &a[1]);
    let line = |cause: &str| {
        std::format!(
            "WARN config result=not-adopted block={} digest={} cause={cause}",
            name(&a[1]),
            digest(&a[1])
        )
    };
    bc.storage.unreadable.push(config);
    listen();
    assert!(bc.adopt_candidate_chain_config(config, config).is_err());
    said(&["config"], &[line("unreadable")]);
    bc.storage.unreadable.clear();
    bc.node_zero_public_key[4] ^= 1;
    listen();
    assert!(bc.adopt_candidate_chain_config(config, config).is_err());
    said(
        &["config"],
        &[line("chain-config-content-signature-invalid")],
    );
}

/// An undo says what kept it from running.
#[test]
fn a_failed_undo_says_why() {
    let cause = |break_it: fn(&mut Node)| {
        let (mut bc, _, r) = world();
        let tip = slot(&bc, &r[1]);
        break_it(&mut bc);
        listen();
        assert!(!matches!(bc.switch_toward(tip), SwitchOutcome::Switched));
        let lines = heard();
        lines
            .iter()
            .find(|line| line.contains("switch-end"))
            .and_then(|line| line.rsplit("cause=").next())
            .map(String::from)
    };
    let expect = |found: Option<String>, want: &str| {
        assert_eq!(found.as_deref(), ON.then_some(want));
    };
    expect(
        cause(|bc| bc.storage.unreadable.push(bc.active_chain_head_idx)),
        "storage-read",
    );
    expect(
        cause(|bc| {
            let head = bc.active_chain_head_idx;
            bc.blocks.set_utxo_available(head, 0, true);
        }),
        "undo-mismatch",
    );
}
