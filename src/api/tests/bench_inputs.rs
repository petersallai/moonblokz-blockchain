//! Story 12.3 (AC2, DEC-414, DEC-415) and Story 12.5 (AC1–AC4, DEC-531) —
//! the RP2040 timing bench's inputs.
//!
//! An `#[ignore]` generator: built from the existing fixtures with the
//! build's real signature scheme, it writes `inputs.bin`, `node-zero.pk`
//! (node #0's raw public key, the bench build's
//! `MOONBLOKZ_NODE_ZERO_PUBLIC_KEY`) and `counts.tsv` to
//! `$MOONBLOKZ_BENCH_INPUTS/<scheme>/`; the approval-evidence variant (an
//! evidence at 3 signers and one at 4, each received alone by a Ready node)
//! the same three files to `<scheme>/evidence/`; and Story 12.5's creation
//! variant (below) to `<scheme>/creation/`; and Story 11.5's `parity` variant
//! (`bench_inputs/parity.rs`) to `<scheme>/parity/`. Test keys only; the output
//! is never committed. Run per scheme `S`:
//!
//! ```text
//! MOONBLOKZ_BENCH_INPUTS=/some/dir cargo test --release --lib \
//!     --no-default-features --features S,block-size-2015 bench_inputs -- --ignored
//! ```
//!
//! **Format (the generator ↔ bench contract).** `inputs.bin` is a sequence of
//! records, executed in order: `kind` u8, `expect` u8 (the expected outcome
//! code, 0 = not checked), `len` u16 LE, then `len` payload bytes. Kinds:
//! `0x01` IDENTITY (`own_node_id` u32 LE ‖ private key: the first record, and
//! (12.5) again between sessions, where the next ERASE takes it), `0x02`
//! MARK (an ASCII label of at most 32 B that opens a phase; the bench prints
//! one result line per phase), `0x10` BLOCK (`receive_block`), `0x11` TX
//! (`receive_transaction`), `0x12` SUPPORT (`receive_support`, the bytes
//! `SupportView::from_bytes` parses), `0x13` TICK (12.5, `on_tick`); (11.5,
//! numbers u32 LE) `0x14` GENESIS (currency u64 LE ‖ configuration), `0x15`
//! LOCAL TX, `0x16` REQUEST (requester ‖ what it holds), `0x17` STORED (the
//! last block a tick gave out), `0x18` STATE (a transaction), `0x19` BALANCE (a
//! node), `0x1A` UTXOS (an address), `0x1B` BY HASH, `0x1C` BY SEQUENCE; `0x20`
//! RESTART (a fresh `Blockchain` over the current storage, then
//! `initialize_from_storage`), `0x21` ERASE (`storage.init` with the latest
//! identity, a fresh `Blockchain`, then `initialize_from_storage`, which
//! starts Collecting; the bench times it under the ERASE record), `0x22`
//! CLOCK (12.5, `offset` u64 LE in ms; see the clock). Outcome codes: block
//! 1 `DuplicateKnown`, 2 `AcceptedSilently`, 3 `AcceptedAndSendSupport`, 4
//! `AcceptedAndSendReDisseminatedTx`, 5 / 6 / 7 `Rejected(OutOfWindow /
//! InvalidEvidence / Unstorable)`, 8 `Deferred` (FR9 pacing); transaction 1
//! `NotReady`, 2 `AcceptedToMempool`, 3 `AlreadyConfirmed`, 4
//! `DuplicateInMempool`, 5 `Deferred`, 6 `Rejected`; support 1 `Accepted`, 2
//! `Rejected`; restart 1 `StartedCollecting`, 2 `ResumedReady`, 3
//! `ResumedCollecting`, 4 `Rejected`; tick 1 `Idle`, 2 `RelayReleasedBlock`,
//! 3 `SendCreatedBlock`, 4 `SendSupport`, 5 `SendParentRecoveryRequest`, 6
//! `SendMempoolReplenishmentRequest`; the calls of 11.5: `local_code`,
//! `request_code`, `state_code`, a genesis 1, any other read 1 if it succeeds
//! and 2 if not. The bench also prints a digest of every complete answer,
//! which is compared with the same replay on the computer. The two compare one
//! profile with itself; that it reaches the answers meant here is what the
//! codes check.
//!
//! **The reads (11.5).** Every session of every variant ends with the read
//! calls (`with_reads`), under a MARK `reads`.
//!
//! **The clock.** A session opens with an ERASE or RESTART (itself run at
//! `virtual_now(idx) = (idx + 1) << 32` ms, `idx` the record's position,
//! IDENTITY = 0) in clock mode off: every record runs at `virtual_now(idx)`,
//! 2^32 ms apart, past every FR9 wait, so nothing is paced. The session's
//! first CLOCK fixes `anchor = virtual_now(its idx)`; from then on every
//! record runs at `anchor + offset`, the latest CLOCK's offset (a later CLOCK
//! changes only the offset). CLOCK, MARK and IDENTITY are not timed. Only the
//! creation and parity variants have CLOCK and TICK records.
//!
//! **The creation variant (12.5).** Sessions on Story 6.4's support chain
//! (`creator_chain`), as node 1 (the creator-order top at #5), node 5 (the
//! second) or a subgroup member below node 5, each with its own key and
//! registered: #1, #0 and the rest but the head unclocked, then CLOCK 0 and
//! the head (#5; #12 in RT), so its `t_accept` is the anchor, then the tick
//! that sends the replenishment request the Ready entry scheduled. K1–K3
//! (AC2): the creator-order top's creating tick at trigger (a) from the full
//! production pool, the same fill ending `FillShort` (ID 20 = 100 %), K2's
//! fill on the pool's first entries only (K2b: the same included count,
//! fewer skipped entries), and a trigger-(b) tick on two transfers; each
//! label states the included count. R (AC3, the direct case) and V (the run
//! case): DEC-531's cheap root, a transfer referenced beyond `h + W`
//! (`Rejected` before any signature check), eight times per state while the
//! session arms one registry term after another; each MARK names the armed
//! terms. R6–R8 run the direct case on a longer world (RT, #0..=#12) whose
//! chain records two twin conflicts, so the scan's real-twin candidates
//! walk to a fact block (`d=` entries) and make none due. V also times node
//! 5's deviation tick, the subgroup's supports and the evidence-emission
//! tick. G1 / G2 (AC4): the grace-expiry tick that emits a support, at
//! subgroup sizes 3 and 1 (ID 10 at its default and at 1), and a
//! `sibling_due` tick. The records are built beside a mirror node that
//! replays each as it is pushed (`Builder`), so a record can depend on what
//! the node made (a created block's hash, the subgroup); creation is
//! deterministic (Schnorr signs with zero auxiliary randomness, BLS
//! deterministically), which the self-check's fresh replay confirms.
//!
//! **Self-check.** Before writing, the records are replayed through a host
//! node with the bench's semantics and a profile as close to production as
//! the generic parameters allow (mempool 20 160 B / 128 entries, 40
//! branches); every non-zero code must match, every scan block's window
//! duplicate scan must make exactly the reads its label states, and every
//! cheap root of the registry series must leave exactly the registry terms
//! its MARK names armed (`Armed`, read through the functions `next_call`
//! calls). In the creation variant every timed record of a clock session
//! must return the `NextCall` the builder's mirror saw (`Record::next`).
//! The file's session rules hold: an IDENTITY is followed by nothing but
//! MARKs before its ERASE, a TICK runs only in a clock session, and a
//! session's CLOCK offsets never decrease. No outcome depends on
//! `MAX_NODES`, `SNAKE_CHAIN_LENGTH_MAX` or `MAX_BLOCKS` beyond capacity (the
//! chains declare at most 16 nodes, `W ≤ 16` and keep at most `W + H = 24`
//! blocks). The 12.3 variants depend on no
//! seed: their self-check node runs on another seed than the bench's, and no
//! record fills the mempool past its capacity (the FR33 eviction draw) —
//! FR13's draw picks *which* entry, never *whether*. The creation variant's
//! `NextCall`s follow the replenishment jitter, so its node runs on the
//! bench's seed ([`BENCH_SEED`]). So does the parity variant, which overfills
//! the mempool on purpose.
//!
//! **`counts.tsv`.** The replay also records, per record the bench times (one
//! row per `R` line: every record but IDENTITY, MARK and CLOCK; `idx` is the
//! record's position in the file, IDENTITY = 0, as the bench numbers it), the
//! deltas of the test-seam counters: block-creator and transaction signature
//! checks, approval aggregates, window duplicate-scan reads. The signature
//! counters count calls of the check, including those that end before the
//! verification because the signer's key is not yet derivable. The counters
//! are thread-local, so tests running beside the generator cannot perturb
//! them. The creation variant's file adds a last column `next`, the bench's
//! `next=` text: `t − anchor` (signed decimal) for `NextCall::At(t)` or
//! `idle`, for every timed record after the session's first CLOCK, else `-`.
//! A past instant (a term due, not taken) is negative or below the record's
//! own offset.

mod parity;

use super::creation::{creator_chain, pay};
use super::fact::fact_at;
use super::*;
use crate::api::creation::Creation;
use crate::creator::rank_of;
use moonblokz_chain_types::{ApprovalView, NodeTransfer, TransactionView};
use std::string::String;
use std::vec::Vec;

const KIND_IDENTITY: u8 = 0x01;
const KIND_MARK: u8 = 0x02;
const KIND_BLOCK: u8 = 0x10;
const KIND_TX: u8 = 0x11;
const KIND_SUPPORT: u8 = 0x12;
const KIND_TICK: u8 = 0x13;
const KIND_GENESIS: u8 = 0x14;
const KIND_LOCAL_TX: u8 = 0x15;
const KIND_REQUEST: u8 = 0x16;
const KIND_STORED: u8 = 0x17;
const KIND_STATE: u8 = 0x18;
const KIND_BALANCE: u8 = 0x19;
const KIND_UTXOS: u8 = 0x1A;
const KIND_BY_HASH: u8 = 0x1B;
const KIND_BY_SEQUENCE: u8 = 0x1C;
const KIND_RESTART: u8 = 0x20;
const KIND_ERASE: u8 = 0x21;
const KIND_CLOCK: u8 = 0x22;

const BLOCK_SILENT: u8 = 2;
const BLOCK_DEFERRED: u8 = 8;
const BLOCK_REDISSEMINATE: u8 = 4;
const TX_ACCEPTED: u8 = 2;
const TX_ALREADY_CONFIRMED: u8 = 3;
const TX_DUPLICATE: u8 = 4;
const TX_DEFERRED: u8 = 5;
const TX_REJECTED: u8 = 6;
const SUPPORT_ACCEPTED: u8 = 1;
const SUPPORT_REJECTED: u8 = 2;
const RESTART_READY: u8 = 2;
const TICK_IDLE: u8 = 1;
const TICK_CREATED: u8 = 3;
const TICK_SUPPORT: u8 = 4;
const TICK_RECOVERY: u8 = 5;
const TICK_REPLENISHMENT: u8 = 6;

/// The bench node: an id inside every chain's `max_node_count` (16) that no
/// chain registers, so it is never a subgroup member (no support emission)
/// and no transaction of the inputs is its own (the mempool's own class).
const BENCH_NODE: u32 = 15;

/// The production mempool (`moonblokz-node-rp2040` `profile.rs`).
const BENCH_MEMPOOL_BYTES: usize = 20_160;
const BENCH_MEMPOOL_ENTRIES: usize = 128;
/// Block slots of the self-check node: every phase's `W + H` blocks with room
/// for the lazily released ones.
const BENCH_SLOTS: usize = 48;

type BenchStorage = MemoryBackend<{ BENCH_SLOTS * MAX_BLOCK_SIZE + 8000 }>;
type BenchChain = Blockchain<
    Crypto,
    BenchStorage,
    TestConfig,
    16,
    16,
    BENCH_SLOTS,
    40,
    TEST_UTXO_BYTES,
    BENCH_MEMPOOL_BYTES,
    BENCH_MEMPOOL_ENTRIES,
>;

/// The W16 builder's storage: `TestChain`'s 32 block slots.
type W16Storage = MemoryBackend<{ 32 * MAX_BLOCK_SIZE + 8000 }>;

// A full pool of transfers fits the production buffer under every scheme.
const _: () = assert!(BENCH_MEMPOOL_ENTRIES * NODE_TRANSFER_SIZE <= BENCH_MEMPOOL_BYTES);

/// The balance-only transfers one block can carry.
const MAX_TRANSFERS: usize = (MAX_PAYLOAD_SIZE - 2) / NODE_TRANSFER_SIZE;

fn scheme_name() -> &'static str {
    if cfg!(feature = "bls-min-sig") {
        "bls-min-sig"
    } else if cfg!(feature = "bls-min-pk") {
        "bls-min-pk"
    } else {
        "schnorr"
    }
}

fn bench_key() -> [u8; PRIVATE_KEY_SIZE] {
    [key_of(BENCH_NODE); PRIVATE_KEY_SIZE]
}

fn node_zero_key() -> [u8; PUBLIC_KEY_SIZE] {
    *test_crypto().public_key().serialize()
}

fn signer_of(node: u32) -> Crypto {
    Crypto::new([key_of(node); PRIVATE_KEY_SIZE])
        .ok()
        .expect("fixture key")
}

/// One record, with what the self-check checks beyond the file.
#[derive(Clone)]
struct Record {
    kind: u8,
    expect: u8,
    payload: Vec<u8>,
    /// The window duplicate scan's reads for a scan block.
    scan_reads: Option<u32>,
    /// The deadline-registry terms the record's root leaves armed.
    armed: Option<Armed>,
    /// The `next=` text the creation variant's builder mirror saw for a
    /// timed record inside a clock session (Story 12.5 AC1): the
    /// self-check's fresh replay must report the same.
    next: Option<String>,
}

#[derive(Default)]
struct Inputs {
    records: Vec<Record>,
}

impl Inputs {
    fn push(&mut self, kind: u8, expect: u8, payload: &[u8]) {
        assert!(payload.len() <= usize::from(u16::MAX));
        self.records.push(Record {
            kind,
            expect,
            payload: payload.to_vec(),
            scan_reads: None,
            armed: None,
            next: None,
        });
    }

    fn identity(&mut self) {
        self.identity_of(BENCH_NODE, bench_key());
    }

    /// An IDENTITY record: the first record, or (Story 12.5) one between
    /// sessions, which the next ERASE takes.
    fn identity_of(&mut self, id: u32, key: [u8; PRIVATE_KEY_SIZE]) {
        let mut payload = id.to_le_bytes().to_vec();
        payload.extend_from_slice(&key);
        self.push(KIND_IDENTITY, 0, &payload);
    }

    /// A CLOCK record: the session's `now` is its anchor plus `offset` ms
    /// from here on.
    fn clock(&mut self, offset: u64) {
        self.push(KIND_CLOCK, 0, &offset.to_le_bytes());
    }

    fn mark(&mut self, label: &str) {
        assert!(label.len() <= 32 && label.is_ascii(), "label {label:?}");
        self.push(KIND_MARK, 0, label.as_bytes());
    }

    fn erase(&mut self, label: &str) {
        self.mark(label);
        self.push(KIND_ERASE, 0, &[]);
    }

    fn restart(&mut self, label: &str) {
        self.mark(label);
        self.push(KIND_RESTART, RESTART_READY, &[]);
    }

    fn block(&mut self, block: &Block, expect: u8) {
        self.push(KIND_BLOCK, expect, block.serialized_bytes());
    }

    /// A block under its own MARK, labelled `<phase> #<seq> <what>`.
    fn marked_block(&mut self, phase: &str, block: &Block, what: &str, expect: u8) {
        self.mark(&std::format!("{phase} #{} {what}", block.view().sequence()));
        self.block(block, expect);
    }

    fn scan_block(&mut self, block: &Block, label: &str, reads: u32) {
        self.mark(label);
        self.block(block, BLOCK_SILENT);
        self.records.last_mut().expect("pushed").scan_reads = Some(reads);
    }

    fn tx(&mut self, tx: &[u8], expect: u8) {
        self.push(KIND_TX, expect, tx);
    }

    fn support(&mut self, message: &SupportMessage, expect: u8) {
        self.push(KIND_SUPPORT, expect, &body_of(message));
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for record in &self.records {
            out.push(record.kind);
            out.push(record.expect);
            out.extend_from_slice(&(record.payload.len() as u16).to_le_bytes());
            out.extend_from_slice(&record.payload);
        }
        out
    }
}

/// What a block's payload is, for its label.
fn kind_of(block: &Block) -> &'static str {
    match block.view().payload_type() {
        PAYLOAD_TYPE_TRANSACTION => "tx",
        PAYLOAD_TYPE_BALANCE => "balance",
        PAYLOAD_TYPE_CHAIN_CONFIG => "config",
        PAYLOAD_TYPE_APPROVAL => "evidence",
        PAYLOAD_TYPE_TWIN_FACT => "fact",
        _ => "other",
    }
}

// -- The builders: a node #0 replica `g` that accepts every block it makes --

/// The sequence and parent of `g`'s next head extension.
fn next_slot<S: StorageTrait>(g: &Chain16<S>) -> (u32, [u8; 32]) {
    let (h, hash) = head_of(g);
    (h + 1, hash)
}

/// `template` as the block of the FR38 top of `g` (the only node whose
/// normal-form block extends its head, I-10, Story 8.2) with its real
/// header, received by `g` (it must accept it silently).
fn accept<S: StorageTrait>(g: &mut Chain16<S>, template: &Block) -> Block {
    let block = by_top(g, template);
    assert_eq!(
        receive(g, &block),
        ReceiveBlockOutcome::AcceptedSilently,
        "the builder accepts #{}",
        block.view().sequence()
    );
    block
}

/// The FR48 obligation of the block `g`'s next head extension drops (`None`
/// while the window is not full).
fn owed<S: StorageTrait>(g: &Chain16<S>) -> TailObligation {
    let (tail, head) = g.active_snake_chain_window().expect("Ready");
    let w = g.active_chain_length().expect("configured");
    if head - tail + 1 < w {
        return TailObligation::None;
    }
    g.tail_obligation(g.snake_chain_tail_idx)
        .expect("the tail classifies")
}

/// The replay `g`'s next extension owes (FR49: the configuration; FR50:
/// the canonical set, DEC-517; FR51: the carry-forward, by the production
/// generator, Story 9.5), by the top, or `None`.
fn owed_replay<S: StorageTrait>(g: &mut Chain16<S>) -> Option<Block> {
    let (s, prev) = next_slot(g);
    let template = match owed(g) {
        TailObligation::None => return None,
        TailObligation::ChainConfig => {
            let w = g.active_chain_length().expect("configured");
            chain_config_block_from(s, prev, &mut window_config_builder(w))
        }
        TailObligation::Balance => balance_snapshot(g, s, prev),
        TailObligation::Utxo => {
            let mut buf = [0u8; MAX_TRANSACTION_SIZE];
            let dropped = g.dropped_at_head().expect("a drop");
            let len = g.build_carry_forward_into(dropped, &mut buf).expect("owed");
            let bytes = buf[..len].to_vec();
            tx_block(s, prev, 0, move |b| {
                b.add_transaction_bytes(&bytes).ok().expect("fits");
            })
        }
    };
    Some(accept(g, &template))
}

/// The registered nodes whose blocks fill the free slots of every chain but
/// the evidence variant's second one.
const CREATORS: u32 = 5;

/// The vote target of the next block's node-#0 transfers: of `1..=creators`
/// but the next block's creator (`g`'s top), the one whose last block on
/// `g`'s active chain is the oldest (never created first, ties by lower id).
/// Never node #0, which never votes for itself (DEC-190). The credit makes
/// it the top of the following block, so the creators rotate over
/// `1..=creators` (I-10, Story 8.2); a replay carries no credit and its
/// successor's creator is whoever then leads.
fn next_target<S: StorageTrait>(g: &Chain16<S>, creators: u32) -> u32 {
    let top = g.vote_engine.top_creator().expect("a top");
    let (head, _) = head_of(g);
    let last = |n: u32| {
        (0..=head).rev().find(|&s| {
            g.ancestor_at(g.active_chain_head_idx, s)
                .ok()
                .flatten()
                .and_then(|idx| g.header_votes_at(idx))
                .is_some_and(|(creator, _, _)| creator == n)
        })
    };
    (1..=creators)
        .filter(|&n| n != top)
        .min_by_key(|&n| (last(n), n))
        .expect("another node")
}

/// A free slot's block: one node-#0 vote for another node (the
/// `normal_votes` shape).
fn filler<S: StorageTrait>(g: &mut Chain16<S>, creators: u32) -> Block {
    let (s, prev) = next_slot(g);
    let target = next_target(g, creators);
    let template = tx_block(s, prev, 0, votes_for(s, target, 1, 100 * u64::from(s)));
    accept(g, &template)
}

/// The owed replay, or a filler.
fn extend<S: StorageTrait>(g: &mut Chain16<S>, creators: u32) -> Block {
    match owed_replay(g) {
        Some(replay) => replay,
        None => filler(g, creators),
    }
}

/// `n` node-#0 self-transfers anchored at `s − depth`, distinct by amount
/// (`amounts` counts on), voting for `target`.
fn transfers(s: u32, n: usize, depth: u32, target: u32, amounts: &mut u64) -> Vec<NodeTransfer> {
    let signer = test_crypto();
    (0..n)
        .map(|_| {
            *amounts += 1;
            NodeTransfer::new_signed(
                target,
                s - depth,
                0,
                0,
                *amounts,
                TEST_TRANSFER_FEE,
                0,
                &signer,
            )
        })
        .collect()
}

fn block_of<S: StorageTrait>(g: &mut Chain16<S>, txs: &[&NodeTransfer]) -> Block {
    let (s, prev) = next_slot(g);
    let template = tx_block(s, prev, 0, |b| {
        for nt in txs {
            b.add_node_transfer(nt).ok().expect("the transfer fits");
        }
    });
    accept(g, &template)
}

/// The DEC-349 scan series on `g`'s head: per `(n, depth)`, the owed replays
/// first, then a block of `n` balance-only transfers anchored `depth` below it
/// (`depth = W` scans the whole window), labelled with its scan reads as `g`
/// counted them. Returns the transfers of the last block.
fn scan_series<S: StorageTrait>(
    inputs: &mut Inputs,
    g: &mut Chain16<S>,
    phase: &str,
    specs: &[(usize, u32)],
    amounts: &mut u64,
) -> Vec<NodeTransfer> {
    let mut last = Vec::new();
    for &(n, depth) in specs {
        while let Some(replay) = owed_replay(g) {
            let what = std::format!("{} replay", kind_of(&replay));
            inputs.marked_block(phase, &replay, &what, BLOCK_SILENT);
        }
        let (s, _) = next_slot(g);
        let target = next_target(g, CREATORS);
        let txs = transfers(s, n, depth, target, amounts);
        let before = counted(&crate::approval::test_seams::DUPLICATE_SCAN_READS);
        let block = block_of(g, &txs.iter().collect::<Vec<_>>());
        let reads = counted(&crate::approval::test_seams::DUPLICATE_SCAN_READS) - before;
        let label = std::format!("{phase} #{s} scan n={n} d={depth} r={reads}");
        inputs.scan_block(&block, &label, reads);
        last = txs;
    }
    last
}

// -- Phase A: Story 7.9's W8 chain, genesis-anchored, with its approval run --

/// The supports node 5's accumulator collects for `d@13` (the first
/// `r_eff` members, as `w8_long_evidence` feeds them) and a registered
/// non-member: `(members' supports, non-member's)`.
fn w8_supports(blocks: &[Block]) -> (Vec<SupportMessage>, SupportMessage) {
    let mut proposer = local_node(5, local_storage(5));
    for block in [&blocks[1], &blocks[0]]
        .into_iter()
        .chain(blocks[2..=W8_DEVIATION].iter())
    {
        assert_eq!(
            receive(&mut proposer, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let d = &blocks[W8_DEVIATION];
    let d_idx = proposer.active_chain_head_idx;
    assert!(
        proposer.open_approval(d_idx).is_ok(),
        "node 5's accumulator opens"
    );
    let members = proposer.approval.members().to_vec();
    let r_eff = crate::approval::required_signers(members.len());
    let (p, hash) = (d.view().sequence(), d.view().hash());
    assert_eq!(p, W8_DEVIATION as u32);
    let supports = members[..r_eff]
        .iter()
        .map(|&m| support_by(m, 5, p, hash))
        .collect();
    let outsider = (0..=4)
        .find(|n| !members.contains(n))
        .expect("a registered non-member");
    (supports, support_by(outsider, 5, p, hash))
}

/// The W8 chain's deviation `d`'s sequence (and index in its blocks).
const W8_DEVIATION: usize = 13;

/// A genesis-anchored chain's blocks as a fresh node takes them: `#1` first
/// (Collecting), then `#0` (the genesis pass), then the rest in order.
fn genesis_order(blocks: &[Block]) -> impl Iterator<Item = &Block> {
    [&blocks[1], &blocks[0]]
        .into_iter()
        .chain(blocks[2..].iter())
}

/// A genesis-anchored chain's block label, its deviation at `p`.
fn what_of(block: &Block, p: u32) -> &'static str {
    match block.view().sequence() {
        0 => "genesis pass",
        1 => "collecting",
        s if s == p => "deviation",
        _ => kind_of(block),
    }
}

/// Feeds `blocks` (a genesis-anchored chain from #0, its deviation at `p`)
/// in [`genesis_order`], each under its own MARK.
fn feed_from_genesis(inputs: &mut Inputs, phase: &str, blocks: &[Block], p: u32) {
    for block in genesis_order(blocks) {
        inputs.marked_block(phase, block, what_of(block, p), BLOCK_SILENT);
    }
}

fn phase_a(inputs: &mut Inputs, blocks: &[Block]) {
    let (supports, outsider) = w8_supports(blocks);
    let p = W8_DEVIATION as u32;
    inputs.erase("A erase");
    // #0..=#11 are all retained (`W + H = 12`): a genesis-anchored store.
    let retained = &blocks[..=11];
    feed_from_genesis(inputs, "A", retained, p);
    inputs.restart(&std::format!(
        "A restart genesis-anchored {}",
        retained.len()
    ));
    for block in &blocks[retained.len()..=W8_DEVIATION] {
        inputs.marked_block("A", block, what_of(block, p), BLOCK_SILENT);
    }
    inputs.mark(&std::format!("A support member x{}", supports.len()));
    for support in &supports {
        inputs.support(support, SUPPORT_ACCEPTED);
    }
    inputs.mark("A support non-member");
    inputs.support(&outsider, SUPPORT_REJECTED);
    inputs.mark("A support duplicate");
    inputs.support(&supports[0], SUPPORT_REJECTED);
    inputs.marked_block("A", &blocks[14], "evidence", BLOCK_SILENT);
    for block in &blocks[15..=16] {
        inputs.marked_block("A", block, kind_of(block), BLOCK_SILENT);
    }
}

// -- Phase M: the mempool on the scan series' head --

fn transfer_by(
    node: u32,
    receiver: u32,
    amount: u64,
    anchor: u32,
    vote: u32,
    fee: u32,
) -> NodeTransfer {
    NodeTransfer::new_signed(
        vote,
        anchor,
        node,
        receiver,
        amount,
        fee,
        0,
        &signer_of(node),
    )
}

fn phase_m<S: StorageTrait>(
    inputs: &mut Inputs,
    g: &mut Chain16<S>,
    confirmed: &NodeTransfer,
    amounts: &mut u64,
) {
    const ACCEPT_RECENT: usize = 80;
    const ACCEPT_DEEP: usize = 8;
    const ACCEPT_HIGH: usize = 4;
    const DEFER_EACH: usize = 12;
    assert_eq!(
        ACCEPT_RECENT + ACCEPT_DEEP + ACCEPT_HIGH + 3 * DEFER_EACH,
        BENCH_MEMPOOL_ENTRIES
    );
    while let Some(replay) = owed_replay(g) {
        let what = std::format!("{} replay", kind_of(&replay));
        inputs.marked_block("M", &replay, &what, BLOCK_SILENT);
    }
    let (s, _) = next_slot(g);
    let w = g.active_chain_length().expect("configured");
    let min_fee = TEST_TRANSFER_FEE;
    let mut next = || {
        *amounts += 1;
        *amounts
    };
    let recent_amounts: Vec<u64> = (0..ACCEPT_RECENT).map(|_| next()).collect();
    let recent: Vec<NodeTransfer> = recent_amounts
        .iter()
        .enumerate()
        .map(|(i, &amount)| transfer_by(0, 0, amount, s - 1, 1 + i as u32 % 5, min_fee))
        .collect();
    let deep: Vec<NodeTransfer> = (0..ACCEPT_DEEP)
        .map(|i| transfer_by(0, 0, next(), s - w, 1 + i as u32 % 5, min_fee))
        .collect();
    // Node 1 holds `NODE_ONE_FUNDS`: small amounts, so one block carries
    // them all.
    let high: Vec<NodeTransfer> = (1..=ACCEPT_HIGH as u64)
        .map(|amount| transfer_by(1, 1, amount, s - 1, 2, 2 * min_fee))
        .collect();
    // Deferred: an initializer above the watermark (unknown, no key), a
    // balance short of the debit (signature verified), a vote target above
    // the watermark.
    let unknown: Vec<NodeTransfer> = (0..DEFER_EACH)
        .map(|i| {
            let node = 8 + i as u32 % 6;
            transfer_by(node, node, next(), s - 1, 1, min_fee)
        })
        .collect();
    let short: Vec<NodeTransfer> = (0..DEFER_EACH)
        .map(|i| {
            let node = 2 + i as u32 % 4;
            let amount = g.node_info.balance_of(node) + next();
            transfer_by(node, node, amount, s - 1, 1, min_fee)
        })
        .collect();
    let vote_unknown: Vec<NodeTransfer> = (0..DEFER_EACH)
        .map(|_| transfer_by(0, 0, next(), s - 1, 9, min_fee))
        .collect();
    for (what, txs, expect) in [
        ("accept anchor h", &recent, TX_ACCEPTED),
        ("accept anchor h+1-W", &deep, TX_ACCEPTED),
        ("accept high fee", &high, TX_ACCEPTED),
        ("defer unknown node", &unknown, TX_DEFERRED),
        ("defer short balance", &short, TX_DEFERRED),
        ("defer vote target", &vote_unknown, TX_DEFERRED),
    ] {
        inputs.mark(&std::format!("M tx {what} x{}", txs.len()));
        for tx in txs {
            inputs.tx(tx.as_bytes(), expect);
        }
    }
    // The pool is full (128 entries); none of these is admitted: the same
    // bytes, and the same key under another vote.
    let revoted = transfer_by(0, 0, recent_amounts[1], s - 1, 3, min_fee);
    assert_ne!(revoted.as_bytes(), recent[1].as_bytes());
    let duplicates = [&recent[0], &revoted];
    inputs.mark(&std::format!(
        "M tx duplicate in mempool x{}",
        duplicates.len()
    ));
    for tx in duplicates {
        inputs.tx(tx.as_bytes(), TX_DUPLICATE);
    }
    inputs.mark("M tx reject bad signature");
    let forged = NodeTransfer::new_signed(1, s - 1, 0, 0, next(), min_fee, 0, &other_key());
    inputs.tx(forged.as_bytes(), TX_REJECTED);
    inputs.mark("M tx reject fee below minimum");
    inputs.tx(
        transfer_by(0, 0, next(), s - 1, 1, min_fee - 1).as_bytes(),
        TX_REJECTED,
    );
    inputs.mark("M tx reject anchor below window");
    inputs.tx(
        transfer_by(0, 0, next(), s - w - 1, 1, min_fee).as_bytes(),
        TX_REJECTED,
    );
    inputs.mark("M tx already confirmed");
    inputs.tx(confirmed.as_bytes(), TX_ALREADY_CONFIRMED);

    // A head extension of pool entries: their verified bits skip the
    // signatures, FR32 removes them and expires the deep-anchored ones, FR15
    // re-evaluates the 36 Deferred entries. Its cheapest fee-per-byte is the
    // minimum and so is every ordinary entry left: no FR13.
    let included: Vec<&NodeTransfer> = recent[..9].iter().chain(high.iter()).collect();
    assert_eq!(next_slot(g).0, s, "no replay between intake and the block");
    let m1 = block_of(g, &included);
    let what = std::format!("pool block {} tx", included.len());
    inputs.marked_block("M", &m1, &what, BLOCK_SILENT);

    while let Some(replay) = owed_replay(g) {
        let what = std::format!("{} replay", kind_of(&replay));
        inputs.marked_block("M", &replay, &what, BLOCK_SILENT);
    }
    let (s2, _) = next_slot(g);
    const LATE_HIGH: usize = 3;
    inputs.mark(&std::format!("M tx accept high fee x{LATE_HIGH}"));
    for _ in 0..LATE_HIGH {
        let tx = transfer_by(0, 0, next(), s2 - 1, 4, 3 * min_fee);
        inputs.tx(tx.as_bytes(), TX_ACCEPTED);
    }
    // Minimum-fee entries only, beside three higher-paying ordinary
    // entries: FR13 names one.
    let m2 = block_of(g, &recent[9..18].iter().collect::<Vec<_>>());
    inputs.marked_block("M", &m2, "pool block FR13", BLOCK_REDISSEMINATE);
}

// -- Phase C (and the evidence variant's second chain): a chain with an
// approval run --

/// A chain on the window `w` (Story 6.4's opening, registering nodes
/// `1..=creators`, then fillers rotating over them and the FR48 replays),
/// with a deviation `d@p` by `proposer` and its evidence at `p + 1` once the
/// head reaches `p_min − 1`, carried to `top`. Returns node #0's replica at
/// `top`, every block from #0 and `p`.
fn approval_chain(
    w: u32,
    creators: u32,
    p_min: u32,
    top: u32,
) -> (Chain16<W16Storage>, Vec<Block>, u32) {
    let storage = |node: u32| {
        let mut storage = W16Storage::new();
        storage
            .init(
                [key_of(node); PRIVATE_KEY_SIZE],
                node,
                [0u8; INIT_PARAMS_SIZE],
            )
            .ok()
            .expect("the test backend initializes");
        storage
    };
    let mut g = local_node(0, storage(0));
    let genesis = g
        .process_genesis(CURRENCY, window_config_builder(w).content())
        .ok()
        .expect("genesis");
    let mut blocks = std::vec![genesis.block_zero, genesis.block_one];
    let (s, prev) = next_slot(&g);
    let funding = transfer_tx(s, 1, NODE_ONE_FUNDS);
    let regs = tx_block(s, prev, 0, |b| {
        for n in 1..=creators.min(CREATORS) {
            b.add_registration(&registration_tx(s - 1, 0, n, key_of(n)))
                .ok()
                .expect("add registration");
        }
        b.add_node_transfer(&funding).ok().expect("add funding");
    });
    blocks.push(accept(&mut g, &regs));
    // Further registrations in a block of their own (seven do not fit one
    // block under `bls-min-pk`), off the FR48 clean slots `s ≡ K − 1 (mod K)`,
    // `K = clean_slot_spacing(H)` (DEC-502).
    if creators > CREATORS {
        let h = test_horizon(w);
        let k = moonblokz_configuration::clean_slot_spacing(h);
        while next_slot(&g).0 % k == k - 1 {
            blocks.push(extend(&mut g, CREATORS));
        }
        let (s, prev) = next_slot(&g);
        let regs = tx_block(s, prev, 0, |b| {
            for n in CREATORS + 1..=creators {
                b.add_registration(&registration_tx(s - 1, 0, n, key_of(n)))
                    .ok()
                    .expect("add registration");
            }
        });
        blocks.push(accept(&mut g, &regs));
    }
    // The deviation needs two free slots in a row (`d` and its evidence).
    let p = loop {
        let (s, _) = next_slot(&g);
        if s >= p_min && owed(&g) == TailObligation::None {
            let after = g
                .ancestor_at(g.active_chain_head_idx, s + 1 - w)
                .ok()
                .flatten()
                .expect("the block the evidence drops");
            if g.tail_obligation(after) == Ok(TailObligation::None) {
                break s;
            }
        }
        blocks.push(extend(&mut g, creators));
    };
    let u = g.vote_engine.top_creator().expect("a top");
    let proposer = if u == 5 { 4 } else { 5 };
    let snapshot = |g: &Chain16<W16Storage>, n| vote_snapshot(g.vote_engine.accumulated_vote_of(n));
    let (_, prev) = next_slot(&g);
    let template = tx_block(p, prev, 0, votes_to(p, proposer, 1, 7));
    let d = reheader(
        &template,
        proposer,
        snapshot(&g, proposer),
        u,
        snapshot(&g, u),
        key_of(proposer),
    );
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    blocks.push(d);
    // The proposer's own node collects its subgroup's supports.
    let mut l = local_node(proposer, storage(proposer));
    for block in [&blocks[1], &blocks[0]]
        .into_iter()
        .chain(blocks[2..].iter())
    {
        assert_eq!(
            receive(&mut l, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let d_idx = l.active_chain_head_idx;
    assert!(
        l.open_approval(d_idx).is_ok(),
        "the proposer's accumulator opens"
    );
    let r_eff = crate::approval::required_signers(l.approval.members().len());
    accumulate(&mut l, blocks.last().expect("d"), d_idx, r_eff);
    let e = l.build_evidence_block(d_idx).expect("evidence");
    assert_eq!(e.view().sequence(), p + 1);
    assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
    blocks.push(e);
    while head_of(&g).0 < top {
        blocks.push(extend(&mut g, creators));
    }
    (g, blocks, p)
}

fn generate() -> Inputs {
    let mut inputs = Inputs::default();
    // Node #0's transfer amounts: above every filler's (`100 · s`), so no
    // two transfers share a key.
    let mut amounts = 500_000u64;
    inputs.identity();

    // A — Story 7.9's W8 chain #0..=#16 (`W = 8`, `H = 4`), its deviation
    // `d@13`, the supports for it and its evidence `e@14`.
    let (mut g, blocks) = super::evidence::w8_long_segment();
    phase_a(&mut inputs, &blocks);

    // S — the DEC-349 scan series on A's head: one transfer anchored just
    // below its block (no scan read: the baseline; a transaction block with
    // no transaction has no count prefix, so the builder cannot make one),
    // one and the most balance-only transfers anchored at the window floor,
    // then one at each depth. The last block's transfer, anchored one below
    // it, is M's Already-confirmed probe.
    let max = MAX_TRANSFERS;
    let w8 = 8;
    let specs = [
        (1, 1),
        (1, w8),
        (max, w8),
        (1, 2),
        (1, 3),
        (1, 4),
        (1, 5),
        (1, 6),
        (1, 7),
        (1, w8),
        (max, w8),
        (1, 1),
    ];
    let last = scan_series(&mut inputs, &mut g, "S", &specs, &mut amounts);

    // M — the full production mempool on S's head.
    phase_m(&mut inputs, &mut g, &last[0], &mut amounts);
    inputs.restart(&std::format!("M restart window-anchored W{w8}"));

    // B — the minimal window-anchored W8 segment #5..=#16 (the store
    // `a_restart_judges_the_aggregate_of_its_vote_trusted_evidence`
    // restarts from); its restart re-verifies `e`'s aggregate (DEC-396).
    inputs.erase("B erase");
    for block in &blocks[5..=16] {
        inputs.marked_block("B", block, kind_of(block), BLOCK_SILENT);
    }
    inputs.restart(&std::format!("B restart window-anchored W{w8}"));

    // C — the W16 segment: the last `W + H = 24` blocks of a W16 chain
    // whose approval run lies in the top `H`.
    let w = TEST_W;
    let segment = (w + TEST_H) as usize;
    let (mut g16, chain, p) = approval_chain(w, CREATORS, 2 * w - 2, 2 * w - 2 + 3);
    let top = chain.len() - 1;
    assert!(top + 1 > segment, "the segment lies past genesis");
    assert!(
        (top as u32) < p + 1 + TEST_H,
        "the evidence lies in the top H"
    );
    inputs.erase("C erase");
    for block in &chain[top + 1 - segment..] {
        let what = match block.view().sequence() {
            s if s == p => "deviation",
            _ => kind_of(block),
        };
        inputs.marked_block("C", block, what, BLOCK_SILENT);
    }
    inputs.restart(&std::format!("C restart window-anchored W{w}"));

    // T — the scan series at `W = 16` on C's restarted head (the linearity
    // point beside S's `W = 8`).
    let specs16 = [(1, w), (max, w), (1, w / 2), (1, w), (max, w)];
    scan_series(&mut inputs, &mut g16, "T", &specs16, &mut amounts);
    inputs
}

/// The registered nodes of the evidence variant's second chain: the fewest
/// that give a W8 chain's deviation the largest `A'` a W8 window holds
/// (`|A'| = 6`, so `m = 6`), whose evidence carries `r_eff = 4` signers. The approval check takes exactly `r_eff` signers
/// (DEC-347) and `r_eff` follows from the subgroup, so no evidence for the
/// W8 chain's `d@13` (`m = 4`) can carry another count than 3.
const E4_CREATORS: u32 = 7;

/// Story 12.3 D9 — the approval-evidence check alone on a Ready node at two
/// signer counts: per session an ERASE, a genesis-anchored W8 chain from #0
/// through its deviation `d@p`, then `d`'s evidence under a MARK stating its
/// signer count. E3: phase A's chain and its evidence `e@14` (3 of `m = 4`);
/// E4: a W8 chain over [`E4_CREATORS`] nodes with its deviation at the same
/// sequence where the slots allow.
fn generate_evidence() -> Inputs {
    let mut inputs = Inputs::default();
    inputs.identity();
    let (_, blocks) = super::evidence::w8_long_segment();
    let p = W8_DEVIATION as u32;
    evidence_session(&mut inputs, "E3", &blocks[..=W8_DEVIATION + 1], p);
    let (_, chain, p) = approval_chain(8, E4_CREATORS, p, 0);
    evidence_session(&mut inputs, "E4", &chain[..=p as usize + 1], p);
    inputs
}

/// One evidence session: `blocks` is a chain from #0 whose last block is the
/// evidence for its deviation at `p`.
fn evidence_session(inputs: &mut Inputs, phase: &str, blocks: &[Block], p: u32) {
    let (evidence, chain) = blocks.split_last().expect("blocks");
    let view = evidence.view();
    assert_eq!(view.sequence(), p + 1);
    let signers = ApprovalView::from_payload(view.payload())
        .expect("an approval evidence")
        .signer_count();
    inputs.erase(&std::format!("{phase} erase"));
    feed_from_genesis(inputs, phase, chain, p);
    inputs.mark(&std::format!(
        "{phase} #{} evidence signers={signers}",
        p + 1
    ));
    inputs.block(evidence, BLOCK_SILENT);
}

// -- Story 12.5: the creation variant (AC2–AC4, DEC-531) --

/// ID 1 and ID 2 at their code-baked defaults (DEC-411): trigger (b)'s
/// interval (FR9's pacing window too) and the first grace expiry's window.
const I: u64 = 900_000;
const W2: u64 = 240_000;
/// ID 22's code-baked default: the replenishment interval.
const ID22: u64 = 500_000;
/// The cheap root's repetitions per armed state.
const Q_REPS: usize = 8;

/// The creation variant's builder: the records, and a mirror that replays
/// each as it is pushed (the self-check's [`Replay`]), whose state the later
/// records are built from — the created blocks, the subgroup, the grace
/// instants. A timed record pushed with `expect = 0` gets the mirror's code
/// (the sessions assert the codes they depend on); the self-check replays
/// the finished file again from a fresh node.
struct Builder {
    inputs: Inputs,
    mirror: Replay,
    stepped: usize,
    /// A host-only call ([`Self::fill_check`]) moved the mirror past the
    /// file: the next record but its MARK must be the ERASE that opens a
    /// new session (review P6), so no record runs on the diverged node.
    diverged: bool,
}

impl Builder {
    fn new() -> Self {
        Builder {
            inputs: Inputs::default(),
            mirror: Replay::new(BENCH_SEED, true),
            stepped: 0,
            diverged: false,
        }
    }

    /// Replays the records pushed since the last call; the last one's code.
    /// Each timed record inside a clock session keeps the `next=` text the
    /// mirror saw, which the self-check's fresh replay must repeat (AC1).
    fn sync(&mut self) -> Option<u8> {
        let mut code = None;
        while self.stepped < self.inputs.records.len() {
            let i = self.stepped;
            let kind = self.inputs.records[i].kind;
            if self.diverged {
                assert!(
                    matches!(kind, KIND_MARK | KIND_ERASE),
                    "record {i}: kind {kind:#x} after a host-only call; an ERASE must follow"
                );
                self.diverged = kind != KIND_ERASE;
            }
            code = self.mirror.step(i, &self.inputs.records[i]);
            let record = &mut self.inputs.records[i];
            record.next = self.mirror.last_next.take();
            if let Some(code) = code
                && record.expect == 0
                && record.kind != KIND_ERASE
            {
                record.expect = code;
            }
            self.stepped += 1;
        }
        code
    }

    fn node(&self) -> &BenchChain {
        self.mirror.node.as_ref().expect("a session")
    }

    fn anchor(&self) -> u64 {
        self.mirror.anchor.expect("a clock session")
    }

    /// The instant the next record runs at.
    fn now(&self) -> u64 {
        self.mirror.now(self.inputs.records.len())
    }

    /// The terms armed at the next record's instant.
    fn armed(&self) -> Armed {
        Armed::of(self.node(), self.now())
    }

    /// Node `id` with its fixture key for the following sessions.
    fn identity(&mut self, id: u32) {
        self.inputs.identity_of(id, [key_of(id); PRIVATE_KEY_SIZE]);
        self.sync();
    }

    fn clock(&mut self, offset: u64) {
        self.inputs.clock(offset);
        self.sync();
    }

    /// A MARK; its record index, for [`Self::relabel`].
    fn mark(&mut self, label: &str) -> usize {
        let at = self.inputs.records.len();
        self.inputs.mark(label);
        self.sync();
        at
    }

    /// Rewrites the MARK at `at` (a label stating what its record produced).
    fn relabel(&mut self, at: usize, label: &str) {
        assert!(label.len() <= 32 && label.is_ascii(), "label {label:?}");
        let record = &mut self.inputs.records[at];
        assert_eq!(record.kind, KIND_MARK);
        record.payload = label.as_bytes().to_vec();
    }

    fn record(&mut self, kind: u8, expect: u8, payload: &[u8]) -> u8 {
        self.inputs.push(kind, expect, payload);
        self.sync().expect("a timed record")
    }

    fn block(&mut self, label: &str, block: &Block, expect: u8) -> u8 {
        self.mark(label);
        self.record(KIND_BLOCK, expect, block.serialized_bytes())
    }

    fn tx(&mut self, tx: &NodeTransfer, expect: u8) -> u8 {
        self.record(KIND_TX, expect, tx.as_bytes())
    }

    fn tick(&mut self, label: &str, expect: u8) -> u8 {
        self.mark(label);
        self.record(KIND_TICK, expect, &[])
    }

    /// DEC-531's cheap root, [`Q_REPS`] times under one MARK naming the
    /// armed terms (then `extra`), each repetition checked to leave exactly
    /// `armed`.
    fn q_series(&mut self, step: &str, armed: Armed, extra: &str) {
        assert_eq!(self.armed(), armed, "{step}: the state arms these terms");
        self.mark(&std::format!("{step} Q x{Q_REPS} {}{extra}", armed.tag()));
        let q = far_transfer();
        for _ in 0..Q_REPS {
            self.inputs.push(KIND_TX, TX_REJECTED, q.as_bytes());
            self.inputs.records.last_mut().expect("pushed").armed = Some(armed);
            self.sync();
        }
    }

    /// Host only, the session's last call: the same fill as the session's
    /// `FillShort` tick, at trigger (b)'s instant, creates, and includes
    /// `included` transactions. The mirror then stands past the file, so the
    /// next record must open a new session ([`Self::diverged`]).
    fn fill_check(&mut self, phase: &str, included: usize) {
        let at = self.anchor() + I;
        let (outcome, _) = self.mirror.node().on_tick(at);
        let TickOutcome::SendCreatedBlock(created) = outcome else {
            panic!("{phase}'s fill at trigger (b): {outcome:?}");
        };
        self.mirror.stored = Some(created);
        self.diverged = true;
        assert_eq!(tx_count(&self.created()), included, "{phase} fills as K1");
    }

    /// The block the last tick created, read back.
    fn created(&self) -> Block {
        let stored = self.mirror.stored.as_ref().expect("a created block");
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self
            .node()
            .stored_block(stored, &mut buf)
            .expect("readable");
        Block::from_bytes(view.serialized_bytes())
            .ok()
            .expect("a block")
    }
}

fn tx_count(block: &Block) -> usize {
    block
        .view()
        .transactions()
        .expect("a transaction block")
        .iter()
        .count()
}

/// The cheap root (DEC-531): node #0's transfer anchored far beyond every
/// session's `h + W` horizon, `Rejected` at FR14 step 1 before any
/// signature check (`classify_transaction`); it touches no state.
fn far_transfer() -> NodeTransfer {
    transfer_by(0, 0, 1, 1_000, 2, TEST_TRANSFER_FEE)
}

/// A block at #9 whose parent no node holds: a Stored head awaiting its
/// parent, which arms the parent-recovery term (FR19).
fn orphan() -> Block {
    node_transfer_block(9, 3, 8, 7)
}

/// A production mempool's worth (`BENCH_MEMPOOL_ENTRIES`, within
/// `BENCH_MEMPOOL_BYTES`) of node #0's self-transfers anchored at #5,
/// distinct by amount, at the minimum fee, voting for nodes 2..=5 — never
/// the creator (node 1) nor node #0 itself (DEC-190).
fn creation_pool() -> Vec<NodeTransfer> {
    (0..BENCH_MEMPOOL_ENTRIES)
        .map(|i| {
            transfer_by(
                0,
                0,
                1_000 + i as u64,
                5,
                2 + i as u32 % 4,
                TEST_TRANSFER_FEE,
            )
        })
        .collect()
}

/// One session on Story 6.4's support chain `blocks` (#0..=#5, or the
/// longer twin world #0..=#12, [`twin_world`]): ERASE, #1, #0 and the rest
/// but the last unclocked (2^32 ms apart, so nothing is paced), then the
/// session's first CLOCK at offset 0 and the last block — the head accepted
/// at the anchor, `t_accept = anchor`. Then the tick that sends the
/// replenishment request the Ready entry scheduled (its jitter was drawn at
/// `#0`'s `virtual_now`, long past), so the next one waits 2 × ID 22 (DEC-617).
fn world(b: &mut Builder, phase: &str, blocks: &[Block]) {
    let (head, below) = blocks.split_last().expect("a chain");
    b.inputs.erase(&std::format!("{phase} erase"));
    b.sync();
    for block in genesis_order(below) {
        let label = std::format!(
            "{phase} #{} {}",
            block.view().sequence(),
            what_of(block, u32::MAX)
        );
        b.block(&label, block, BLOCK_SILENT);
    }
    b.clock(0);
    let label = std::format!("{phase} #{} {}", head.view().sequence(), kind_of(head));
    b.block(&label, head, BLOCK_SILENT);
    assert_eq!(
        b.node().t_accept,
        b.anchor(),
        "the head accepted at the anchor"
    );
    b.tick(
        &std::format!("{phase} tick replenishment"),
        TICK_REPLENISHMENT,
    );
}

/// The pool, all accepted, under one MARK at offset 10.
fn fill(b: &mut Builder, phase: &str, pool: &[NodeTransfer]) {
    b.clock(10);
    b.mark(&std::format!("{phase} tx accept x{}", pool.len()));
    for tx in pool {
        b.tx(tx, TX_ACCEPTED);
    }
}

/// K1–K3 (AC2): node 1, the creator-order top of the support chain's head
/// #5, registered with its key (Story 8.3's `creator_chain`). K1: the full
/// production pool, then the tick at offset 20 creates at trigger (a).
/// K2: the same pool bytes in the same order on the chain whose ID 20 is
/// 100 % — no fill reaches it, so the tick at the same offset pays the
/// same fill and ends `FillShort` (DEC-452): nothing signed, nothing
/// admitted. K2b (AC2, the walk per skipped candidate): K2 on the pool's
/// first entries only — K1's `n` and the fewest more that keep K2's
/// registry terms — so the same `n` are included and K2 − K2b is the walk
/// over the entries K2 has beyond. K3: an idle tick on the empty pool, then
/// two transfers and the tick at trigger (b), `t_accept + ID 1 + 1`. Each
/// creating or fill-short tick's label states the included count `n` (and
/// the fill-short ticks the pool's entries).
fn creation_sessions(b: &mut Builder, blocks: &[Block; 6]) {
    let pool = creation_pool();
    b.identity(1);

    world(b, "K1", blocks);
    fill(b, "K1", &pool);
    assert_eq!(
        b.node().mempool.entries_iter().count(),
        BENCH_MEMPOOL_ENTRIES,
        "the pool at the production capacity"
    );
    b.clock(20);
    let at = b.mark("K1 tick create");
    b.record(KIND_TICK, TICK_CREATED, &[]);
    let k1 = b.created();
    assert_eq!((k1.view().sequence(), k1.view().creator()), (6, 1));
    let included = tx_count(&k1);
    b.relabel(at, &std::format!("K1 tick create n={included}"));

    // ID 20 accepts at most 100 (a percentage).
    let (_, _, short) = creator_chain(1, 100);
    let k2 = fill_short(b, "K2", &short, &pool, included);
    // K2b: the pool's first entries, the `n` K1 and K2 include and the
    // fewest more whose RAM bound (`fill_bound`) still reaches ID 20 = 100 %
    // as K2's does, so the tick's registry terms are K2's (its `NextCall`
    // the same) and K2 − K2b is the walk over the entries K2 has beyond.
    let limit = b.node().enforceable_block_size_limit() as usize;
    let entries = (included..=pool.len())
        .find(|&p| {
            let bound = 2 + pool[..p]
                .iter()
                .map(|tx| tx.as_bytes().len())
                .sum::<usize>();
            crate::api::creation::reaches_threshold(bound, limit, 100)
        })
        .expect("the full pool reaches it");
    let k2b = fill_short(b, "K2b", &short, &pool[..entries], included);
    assert_eq!(k2b, k2, "K2b's registry terms are K2's");

    world(b, "K3", blocks);
    b.clock(5);
    b.tick("K3 tick idle", TICK_IDLE);
    b.clock(10);
    b.mark("K3 tx accept x2");
    for tx in &pool[..2] {
        b.tx(tx, TX_ACCEPTED);
    }
    b.clock(I + 1);
    let at = b.mark("K3 tick create");
    b.record(KIND_TICK, TICK_CREATED, &[]);
    let n = tx_count(&b.created());
    assert_eq!(n, 2);
    b.relabel(at, &std::format!("K3 tick create n={n}"));
}

/// A `FillShort` session (K2, K2b) on `short` (ID 20 = 100 %): `pool`, then
/// the tick at offset 20 pays the fill and ends `FillShort` — nothing
/// admitted, nothing stored, only trigger (b)'s instant left — then the
/// host-only check that the same fill includes `included`
/// ([`Builder::fill_check`]). The tick's `next=` text.
fn fill_short(
    b: &mut Builder,
    phase: &str,
    short: &[Block; 6],
    pool: &[NodeTransfer],
    included: usize,
) -> String {
    world(b, phase, short);
    fill(b, phase, pool);
    b.clock(20);
    let (head, stored) = (b.node().head_mark(), b.node().blocks.len());
    b.tick(
        &std::format!("{phase} tick fillshort n={included} pool={}", pool.len()),
        TICK_IDLE,
    );
    let next = b.inputs.records.last().and_then(|r| r.next.clone());
    let (now, anchor) = (b.now(), b.anchor());
    assert!(b.node().head_mark() == head, "nothing admitted");
    assert_eq!(b.node().blocks.len(), stored, "nothing stored");
    assert_eq!(
        b.node()
            .creation_instant(now, Creation::FillShort, &mut None),
        Some(anchor + I),
        "FillShort: only trigger (b)'s instant"
    );
    b.fill_check(phase, included);
    next.expect("a clock session")
}

/// R and V (AC3, AC4): node 5, the second of the support chain's creator
/// order at #5 (node 1 the top), so its creation waits for its grace
/// expiry and the creation and grace terms arm together; a held child by
/// the top does not block it (DEC-451 counts own children only).
///
/// R, the direct case: the cheap root at (0) the base state (the
/// replenishment request scheduled), (1) a Stored head awaiting its parent
/// (its first request sent), (2) an accepted candidate (creation at trigger
/// (b) with the gate open, grace armed), (3) node 1's small block at #6,
/// held by FR9 pacing, (4) / (5) one / two twin-scan candidates; then (6)
/// to (8), the real twins on the longer RT world ([`twin_session`]).
///
/// V, the run case: the candidate as in R, then the tick at rank 1's expiry
/// creates node 5's own deviation (its accumulator opens), a Stored head
/// arrives (its request sent), the subgroup's supports complete the
/// accumulator, the cheap root runs with the evidence term armed (no
/// release term: see below), and the tick emits the approval evidence.
fn registry_sessions(b: &mut Builder, g: &SupportChain, blocks: &[Block; 6]) {
    b.identity(5);
    assert_eq!(rank_of(&g.vote_engine, 5), 1, "node 5 is second at #5");

    world(b, "R", blocks);
    let base = Armed {
        replenishment: true,
        ..Armed::default()
    };
    b.clock(10);
    b.q_series("R0", base, "");
    b.clock(20);
    b.block("R1 orphan #9", &orphan(), 0);
    // The request the Stored head is due for at once, so the recovery
    // term's instant lies ahead, as a driver following `NextCall` leaves it.
    b.clock(25);
    b.tick("R1 tick recovery", TICK_RECOVERY);
    let recovery = Armed {
        recovery: true,
        ..base
    };
    b.clock(30);
    b.q_series("R1", recovery, "");
    b.clock(40);
    b.mark("R2 tx candidate");
    b.tx(&pay(10, TEST_TRANSFER_FEE, 1), TX_ACCEPTED);
    let candidate = Armed {
        creation: true,
        grace: true,
        ..recovery
    };
    b.clock(50);
    let (now, anchor) = (b.now(), b.anchor());
    assert_eq!(
        b.node().creation_instant(now, Creation::Open, &mut None),
        Some(anchor + I + W2),
        "trigger (b), not before rank 1's expiry"
    );
    b.q_series("R2", candidate, "");
    b.clock(60);
    let held = normal_after(g, &blocks[5], 1, 60);
    b.block("R3 #6 held by the top", &held, BLOCK_DEFERRED);
    let all = Armed {
        release: true,
        ..candidate
    };
    b.clock(70);
    b.q_series("R3", all, "");
    // (4), (5): held siblings of #5 by other creators than #5's (node 3):
    // twin-scan candidates in `[f − H, f − 1]` (`due_twin_fact` reads two
    // headers each) that make no fact block due, so the creation term stays
    // trigger (b)'s instant.
    let mut at_four = local_node(2, local_storage(2));
    for block in genesis_order(&blocks[..5]) {
        assert_eq!(
            receive(&mut at_four, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    for (n, creator) in [(1u64, 1u32), (2, 4)] {
        assert_ne!(creator, blocks[5].view().creator());
        let sibling = deviation_after(&at_four, &blocks[4], creator, 70 + n);
        b.clock(70 + 10 * n);
        b.block(
            &std::format!("R{} #5 sibling by {creator}", 3 + n),
            &sibling,
            0,
        );
        let view = sibling.view();
        let node = b.node();
        let entry = node
            .blocks
            .find(5, &view.hash())
            .and_then(|idx| node.blocks.get(idx))
            .expect("held");
        let parent = node.blocks.get(entry.parent_ref()).expect("#4 held");
        assert!(!entry.is_on_active_chain() && parent.is_on_active_chain());
        assert!(node.due_twin_fact(node.active_chain_head_idx, 6).is_none());
        b.clock(75 + 10 * n);
        let (now, anchor) = (b.now(), b.anchor());
        assert_eq!(
            b.node().creation_instant(now, Creation::Open, &mut None),
            Some(anchor + I + W2),
            "no fact block due"
        );
        b.q_series(&std::format!("R{} tw{n}", 3 + n), all, "");
    }

    twin_session(b);

    world(b, "V", blocks);
    b.clock(40);
    b.mark("V tx candidate");
    b.tx(&pay(10, TEST_TRANSFER_FEE, 1), TX_ACCEPTED);
    let expiry = b.node().rank_instant(1).expect("armed") - b.anchor();
    assert_eq!(expiry, I + W2);
    // A driver following `NextCall` sends the replenishment request due
    // before the expiry (2 × ID 22, DEC-617), so the term's instant lies ahead of it.
    let at = 2 * ID22;
    assert!(at < expiry);
    b.clock(at);
    b.tick(
        &std::format!("V tick replenishment @{at}"),
        TICK_REPLENISHMENT,
    );
    b.clock(expiry);
    b.tick("V tick deviation", TICK_CREATED);
    let d = b.created();
    let view = d.view();
    assert_eq!(
        (view.sequence(), view.creator(), view.first_voted_node()),
        (6, 5, 1),
        "node 5's deviation form"
    );
    b.clock(expiry + 5);
    b.block("V orphan #9", &orphan(), 0);
    b.clock(expiry + 6);
    b.tick("V tick recovery", TICK_RECOVERY);
    let members = b.node().approval.members().to_vec();
    let r_eff = crate::approval::required_signers(members.len());
    b.clock(expiry + 10);
    b.mark(&std::format!("V support x{r_eff} of m={}", members.len()));
    for &member in &members[..r_eff] {
        let support = support_by(member, 5, 6, view.hash());
        b.record(KIND_SUPPORT, SUPPORT_ACCEPTED, &body_of(&support));
    }
    // The run case's exact armed set (review P6). No release term: inside
    // node 5's own open run every block but its own replays and evidence is
    // refused at intake (I-11, DEC-484 `RunContent`), before FR9 could hold
    // it, and a child of `d` cannot exist before `d`, whose hash carries
    // node 5's signature — so the head never has a held child here.
    b.clock(expiry + 20);
    let run_case = Armed {
        replenishment: true,
        recovery: true,
        grace: true,
        run: true,
        ..Armed::default()
    };
    b.q_series("V", run_case, "");
    b.clock(expiry + 30);
    b.tick("V tick evidence", TICK_CREATED);
    assert_eq!(b.created().view().payload_type(), PAYLOAD_TYPE_APPROVAL);
}

/// A real twin of the active block `x` (DEC-503: a held sibling by `x`'s
/// own creator): the same parent and header vote fields, so the same FR21
/// value, a node-#0 vote for `target` (its amount from `from`) instead of
/// `x`'s content, and FR21-lighter than `x`, so it stays a side branch.
fn real_twin(x: &Block, target: u32, from: u64) -> Block {
    let view = x.view();
    let seq = view.sequence();
    let prev: [u8; 32] = view.previous_hash().try_into().expect("32 bytes");
    let c = view.creator();
    lighter_twin(x, from, |salt| {
        let template = tx_block(seq, prev, 0, votes_to(seq, target, 1, salt));
        reheader(
            &template,
            c,
            view.consumed_votes(),
            view.first_voted_node(),
            view.consumed_votes_from_first_voted_node(),
            key_of(c),
        )
    })
}

/// The twin world (RD1 (a)): Story 6.4's support chain extended by
/// its creator-order tops from #5 to #12, the head. #6 is the fact block
/// for node 3's real twin `y5` of `a5` (`(3, 5)`), #7..=#11 fillers, #12
/// the fact block for the real twin `y11` of #11 — so, at the head #12,
/// `fact_unique` (`api/fact.rs`) ends its walk at #12 for `y11` (1 entry)
/// and at #6 for `y5` (7 entries, the farthest a fact block for a twin in
/// the scan's `[f − H, f − 1]` can lie at `H = 8`), each with one read.
/// Both twins lie in the scan's window `[5, 12]` at `f = 13`. Returns the
/// builder at #12, the chain #0..=#12 and the twins `[y11, y5]` (the
/// nearer fact block first).
fn twin_world() -> (SupportChain, Vec<Block>, [Block; 2]) {
    let (mut g, _, blocks) = creator_chain(1, 80);
    let y5 = real_twin(&blocks[5], 1, 7_000);
    let f6 = fact_at(&g, 5, blocks[5].view().hash(), &y5);
    assert_eq!(receive(&mut g, &f6), ReceiveBlockOutcome::AcceptedSilently);
    let mut chain = Vec::from(blocks);
    chain.push(f6);
    while head_of(&g).0 < 11 {
        chain.push(filler(&mut g, CREATORS));
    }
    let x11 = chain.last().expect("#11");
    let y11 = real_twin(x11, 2, 8_000);
    let f12 = fact_at(&g, 11, x11.view().hash(), &y11);
    assert_eq!(receive(&mut g, &f12), ReceiveBlockOutcome::AcceptedSilently);
    chain.push(f12);
    assert_eq!(head_of(&g).0, 12);
    (g, chain, [y11, y5])
}

/// The real twin `twin` as `due_twin_fact`'s candidate on `node`'s head:
/// held off the active chain, its parent active, the active block at its
/// sequence `s` by the same creator `c` — so `fact_unique` runs — and the
/// fact block for `(c, s)` already on the active chain, the first block on
/// the walk down from the head whose FR72 filter names `c`: one read ends
/// the walk, and no fact block is due. Returns the walk's length `d` in
/// entries (the head is the first).
fn twin_walk(node: &BenchChain, twin: &Block) -> u32 {
    let view = twin.view();
    let (s, c) = (view.sequence(), view.creator());
    let y = node.blocks.find(s, &view.hash()).expect("the twin held");
    let entry = node.blocks.get(y).expect("held");
    let parent = node
        .blocks
        .get(entry.parent_ref())
        .expect("its parent held");
    assert!(!entry.is_on_active_chain() && parent.is_on_active_chain());
    let head = node.active_chain_head_idx;
    let x = node
        .ancestor_at(head, s)
        .ok()
        .flatten()
        .expect("the active block at s");
    assert_eq!(
        node.header_at(x).map(|(creator, _)| creator),
        Some(c),
        "a real twin: the active block's own creator"
    );
    let (mut cur, mut d) = (head, 0);
    loop {
        let entry = node.blocks.get(cur).expect("an active block");
        d += 1;
        if entry.equivocator_filter() == Some(c as u16) {
            break;
        }
        cur = entry.parent_ref();
    }
    assert_eq!(
        node.fact_unique(head, d, c, s),
        Ok(false),
        "(c, s) recorded"
    );
    assert_eq!(node.fact_unique(head, d - 1, c, s), Ok(true), "at d");
    let f = node.blocks.get(head).expect("the head").sequence() + 1;
    assert!(node.due_twin_fact(head, f).is_none(), "no fact block due");
    d
}

/// R6–R8 (RD1 (a)), the direct case with real twins: node 5 on the twin
/// world's head #12 ([`twin_world`]), below the top there, with a candidate
/// (creation at trigger (b) not before its rank's expiry, grace armed), and
/// the cheap root at (6) no twin, (7) `y11` held (`fact_unique` walks
/// `d = 1`), (8) `y5` held too (`d = 7`). Each twin costs `ancestor_at`
/// down to its sequence (`d + 1` entries here), two header reads, the walk
/// and one fact-block read; R7 − R6 and R8 − R7 differ by the two RAM walks
/// alone (6 entries each). The creation term stays trigger (b)'s instant
/// throughout.
fn twin_session(b: &mut Builder) {
    let (g, chain, twins) = twin_world();
    // Node 5 holds no credit at #12: below the top, so its creation waits
    // for its rank's grace expiry, as in R.
    let rank = rank_of(&g.vote_engine, 5);
    assert!(rank >= 1, "node 5 is not the top at #12");
    world(b, "RT", &chain);
    b.clock(10);
    b.mark("RT tx candidate");
    b.tx(&pay(10, TEST_TRANSFER_FEE, 1), TX_ACCEPTED);
    let armed = Armed {
        replenishment: true,
        creation: true,
        grace: true,
        ..Armed::default()
    };
    let creation = |b: &Builder| {
        let (now, anchor) = (b.now(), b.anchor());
        let expiry = b.node().rank_instant(rank).expect("grace armed");
        assert_eq!(
            b.node().creation_instant(now, Creation::Open, &mut None),
            Some((anchor + I).max(expiry)),
            "trigger (b), not before node 5's rank's expiry; no fact block due"
        );
    };
    b.clock(20);
    creation(b);
    b.q_series("R6", armed, " d=0 tw=0");
    for (n, twin) in (1u64..).zip(&twins) {
        let view = twin.view();
        b.clock(20 + 10 * n);
        b.block(
            &std::format!("R{} #{} twin by {}", 6 + n, view.sequence(), view.creator()),
            twin,
            BLOCK_SILENT,
        );
        let d = twin_walk(b.node(), twin);
        b.clock(25 + 10 * n);
        creation(b);
        b.q_series(
            &std::format!("R{}", 6 + n),
            armed,
            &std::format!(" d={d} tw={n}"),
        );
    }
}

/// The subgroup of node 5's deviation `d@6` on `blocks`, as its own node
/// ranks it when it opens its accumulator (host only).
fn subgroup_of(blocks: &[Block; 6], d: &Block) -> Vec<u32> {
    let mut proposer = local_node(5, local_storage(5));
    for block in genesis_order(blocks).chain([d]) {
        assert_eq!(
            receive(&mut proposer, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let d_idx = proposer.blocks.find(6, &d.view().hash()).expect("d held");
    assert!(
        proposer.open_approval(d_idx).is_ok(),
        "node 5's accumulator opens"
    );
    proposer.approval.members().to_vec()
}

/// G (AC4, DEC-491): node 5's deviation `d@6` arrives at `ID 1 + 10`,
/// before rank 1's expiry, at `local` (a member of its subgroup ranked below
/// node 5, so it creates nothing): it opens a run, and no support is due at
/// intake. The tick at the expiry evaluates `d` (a child of the anchor #5 at
/// `P_g = 6`, its creator now admitted) and emits the support. The label
/// states the subgroup size, which must be `m` (review P6: the two sessions
/// give the per-member slope only at two sizes).
fn grace_session(b: &mut Builder, phase: &str, m: usize, g: &SupportChain, blocks: &[Block; 6]) {
    let d = deviation_after(g, &blocks[5], 5, 1);
    let members = subgroup_of(blocks, &d);
    assert_eq!(members.len(), m, "{phase}: the subgroup size");
    let local = [3, 4, 0, 2]
        .into_iter()
        .find(|n| members.contains(n))
        .expect("a member below node 5");
    assert!(rank_of(&g.vote_engine, local) > rank_of(&g.vote_engine, 5));
    b.identity(local);
    world(b, phase, blocks);
    b.clock(10);
    b.mark(&std::format!("{phase} tx candidate"));
    b.tx(&pay(10, TEST_TRANSFER_FEE, 1), TX_ACCEPTED);
    b.clock(I + 10);
    b.block(&std::format!("{phase} #6 deviation by 5"), &d, BLOCK_SILENT);
    // The replenishment request due before the expiry (the first one was
    // sent at 0), as in V.
    b.clock(2 * ID22);
    b.tick(
        &std::format!("{phase} tick replenishment @{}", 2 * ID22),
        TICK_REPLENISHMENT,
    );
    let expiry = b.node().rank_instant(1).expect("armed") - b.anchor();
    assert_eq!(expiry, I + W2);
    b.clock(expiry);
    b.tick(
        &std::format!("{phase} tick support m={}", members.len()),
        TICK_SUPPORT,
    );
    // Again at the same instant: `sibling_due` reads `d`'s header and
    // rewinds (another proposer's run open, `k(now) = 1`, the local node
    // below it), then nothing is due.
    b.tick(&std::format!("{phase} tick sibling_due idle"), TICK_IDLE);
}

/// Story 12.5's inputs: K1–K3, R, V and G1 / G2 (the support at two
/// subgroup sizes: the default ID 10 and ID 10 = 1).
fn generate_creation() -> Inputs {
    let mut b = Builder::new();
    let (g, _, blocks) = creator_chain(1, 80);
    creation_sessions(&mut b, &blocks);
    registry_sessions(&mut b, &g, &blocks);
    grace_session(&mut b, "G1", 3, &g, &blocks);
    let (g2, _, blocks2) = support_chain_on(3, local_storage(3), TEST_W, |c| {
        c.add_literal(parameter::BLOCK_FILL_THRESHOLD_PERCENT, &[80])
            .ok()
            .expect("a one-byte literal is well-formed");
        c.add_literal(parameter::REQUIRED_SUPPORT, &[1])
            .ok()
            .expect("a one-byte literal is well-formed");
    });
    grace_session(&mut b, "G2", 1, &g2, &blocks2);
    b.inputs
}

// -- The self-check: the bench's semantics on the host --

/// The seed of the 12.3 variants' self-check node: not the bench's, so no
/// outcome may depend on it.
fn main_seed() -> [u8; 32] {
    crate::test_seed(0x0123)
}

/// The bench's seed (`BENCH_SEED` in `moonblokz-node-rp2040`'s `bench.rs`):
/// the creation variant's replenishment jitter, and so its `NextCall`s,
/// depend on it.
const BENCH_SEED: [u8; 32] = [0x5A; 32];

fn bench_node(
    storage: BenchStorage,
    (id, key): (u32, [u8; PRIVATE_KEY_SIZE]),
    seed: [u8; 32],
) -> BenchChain {
    let crypto = Crypto::new(key).ok().expect("the identity's key");
    let mut slot = core::mem::MaybeUninit::uninit();
    BenchChain::init(
        &mut slot,
        crypto,
        storage,
        empty_chain_config(BenchChain::BUILD_LIMITS),
        id,
        node_zero_key(),
        seed,
    );
    // SAFETY: `init` returned, so every field of `slot` is initialized.
    unsafe { slot.assume_init() }
}

/// The clock record `i` is replayed at outside a clock session — the RP2040
/// bench's own (`moonblokz-node-rp2040/src/replay.rs`, Story 8.4 review
/// P5): one step of 2^32 ms per record, past any FR9 wait (ID 1 is a `u32`
/// of ms), so no block is paced and the expected outcomes are the unpaced
/// ones.
fn virtual_now(i: usize) -> u64 {
    (i as u64 + 1) << 32
}

fn block_code(outcome: &ReceiveBlockOutcome) -> u8 {
    use ReceiveBlockOutcome as O;
    match outcome {
        O::DuplicateKnown => 1,
        O::AcceptedSilently => 2,
        O::AcceptedAndSendSupport(_) => 3,
        O::AcceptedAndSendReDisseminatedTx(_) => 4,
        O::Rejected(RejectReason::OutOfWindow) => 5,
        O::Rejected(RejectReason::InvalidEvidence) => 6,
        O::Rejected(RejectReason::Unstorable) => 7,
        O::Deferred { .. } => 8,
    }
}

fn tx_code(outcome: &ReceiveTransactionOutcome) -> u8 {
    use ReceiveTransactionOutcome as O;
    match outcome {
        O::NotReady => 1,
        O::AcceptedToMempool => 2,
        O::AlreadyConfirmed => 3,
        O::DuplicateInMempool => 4,
        O::Deferred => 5,
        O::Rejected => 6,
    }
}

fn restart_code(outcome: &InitOutcome) -> u8 {
    match outcome {
        InitOutcome::StartedCollecting => 1,
        InitOutcome::ResumedReady => 2,
        InitOutcome::ResumedCollecting => 3,
        InitOutcome::Rejected(_) => 4,
    }
}

fn tick_code(outcome: &TickOutcome) -> u8 {
    match outcome {
        TickOutcome::Idle => 1,
        TickOutcome::RelayReleasedBlock(_) => 2,
        TickOutcome::SendCreatedBlock(_) => 3,
        TickOutcome::SendSupport(_) => 4,
        TickOutcome::SendParentRecoveryRequest(_) => 5,
        TickOutcome::SendMempoolReplenishmentRequest => 6,
    }
}

fn local_code(outcome: &LocalTransactionOutcome) -> u8 {
    use LocalRejectReason as R;
    match outcome {
        LocalTransactionOutcome::Created => 1,
        LocalTransactionOutcome::Held(HeldReason::Waiting) => 2,
        LocalTransactionOutcome::Held(HeldReason::NotChecked) => 3,
        LocalTransactionOutcome::Rejected(R::NotReady) => 4,
        LocalTransactionOutcome::Rejected(R::AlreadyConfirmed) => 5,
        LocalTransactionOutcome::Rejected(R::DuplicateInMempool) => 6,
        LocalTransactionOutcome::Rejected(R::OutputUnavailable) => 7,
        LocalTransactionOutcome::Rejected(R::Invalid) => 8,
        LocalTransactionOutcome::Rejected(R::MempoolFull) => 9,
    }
}

fn request_code(outcome: &ReplenishmentRequestOutcome) -> u8 {
    match outcome {
        ReplenishmentRequestOutcome::NotReady => 1,
        ReplenishmentRequestOutcome::Nothing => 2,
        ReplenishmentRequestOutcome::SendTransaction(_) => 3,
    }
}

fn state_code(state: &Result<TransactionState, TxStateQueryError>) -> u8 {
    match state {
        Err(_) => 1,
        Ok(TransactionState::Unknown) => 2,
        Ok(TransactionState::InMempool) => 3,
        Ok(TransactionState::Confirmed { .. }) => 4,
    }
}

/// The verification counters `counts.tsv` reports, in its column order.
fn verification_counts() -> [u32; 4] {
    use crate::approval::test_seams::DUPLICATE_SCAN_READS;
    [
        counted(&BLOCK_SIGNATURE_VERIFICATIONS),
        counted(&TX_SIGNATURE_VERIFICATIONS),
        counted(&AGGREGATE_VERIFICATIONS),
        counted(&DUPLICATE_SCAN_READS),
    ]
}

/// The FR46 deadline-registry terms (`settle_call`'s `next_call`, Story 8.4)
/// armed after a root that passes `Creation::Open` (every root but a tick),
/// each read through the function the registry calls: parent recovery
/// (`next_parent_recovery_call`), creation (`creation_instant`), the FR9
/// release (`release_call`), the run (`run_step`: the approval evidence, a
/// run replay or its FR29 wait, Story 9.2; tagged `evi` as in Story 12.5's
/// results), grace (`grace_term`) and replenishment (`replenishment_at`
/// while below).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Armed {
    recovery: bool,
    creation: bool,
    release: bool,
    run: bool,
    grace: bool,
    replenishment: bool,
}

impl Armed {
    fn of(bc: &BenchChain, now: u64) -> Self {
        Armed {
            recovery: matches!(bc.next_parent_recovery_call(), NextCall::At(_)),
            creation: bc
                .creation_instant(now, Creation::Open, &mut None)
                .is_some(),
            release: bc.release_call(now).is_some(),
            run: bc.run_step(now).is_some(),
            grace: bc.grace_term().is_some(),
            replenishment: bc.replenishment_at != u64::MAX && bc.replenishment_below(),
        }
    }

    /// The label tag: the armed terms' short names joined by `+`.
    fn tag(&self) -> String {
        let names = [
            (self.replenishment, "rep"),
            (self.recovery, "rec"),
            (self.creation, "cre"),
            (self.grace, "gra"),
            (self.release, "rel"),
            (self.run, "evi"),
        ];
        let armed: Vec<&str> = names
            .iter()
            .filter(|(on, _)| *on)
            .map(|(_, n)| *n)
            .collect();
        armed.join("+")
    }
}

/// The bench's semantics on the host, one record at a time: the self-check
/// replays a whole file with it, and the creation variant's builder runs one
/// beside the records it pushes (its mirror).
struct Replay {
    seed: [u8; 32],
    /// Whether `counts.tsv` carries the `next` column (the creation variant).
    next_column: bool,
    node: Option<BenchChain>,
    identity: Option<(u32, [u8; PRIVATE_KEY_SIZE])>,
    label: String,
    /// The session clock (Story 12.5): the anchor the session's first CLOCK
    /// fixed at its own `virtual_now`, and the latest CLOCK's offset.
    anchor: Option<u64>,
    offset: u64,
    /// The last block the session's ticks created or released.
    stored: Option<StoredBlock>,
    /// The last timed record's `next=` text inside a clock session (`None`
    /// otherwise): the builder copies it into the record ([`Record::next`]).
    last_next: Option<String>,
    /// What the last timed record answered, as text.
    answer: String,
    /// Whether every record's `next=` text must equal the one the builder's
    /// mirror recorded (the creation variant's self-check, AC1).
    check_next: bool,
    /// An IDENTITY was read and no ERASE has taken it yet: the session is
    /// over, so only MARKs (and another IDENTITY) may come before the ERASE.
    awaiting_erase: bool,
    tsv: String,
}

impl Replay {
    fn new(seed: [u8; 32], next_column: bool) -> Self {
        let mut tsv = String::from("idx\tkind\tlabel\tblock_sigs\ttx_sigs\taggregates\tscan_reads");
        if next_column {
            tsv.push_str("\tnext");
        }
        tsv.push('\n');
        Replay {
            seed,
            next_column,
            node: None,
            identity: None,
            label: String::new(),
            anchor: None,
            offset: 0,
            stored: None,
            last_next: None,
            answer: String::new(),
            check_next: false,
            awaiting_erase: false,
            tsv,
        }
    }

    /// The instant record `i` runs at.
    fn now(&self, i: usize) -> u64 {
        self.anchor
            .map_or(virtual_now(i), |anchor| anchor + self.offset)
    }

    fn node(&mut self) -> &mut BenchChain {
        self.node.as_mut().expect("ERASE first")
    }

    /// Runs record `i` with the bench's semantics, checks its expected code
    /// (and the scan reads and armed terms the generator attached), and
    /// appends its `counts.tsv` row. The code of a timed record; `None` for
    /// IDENTITY, MARK and CLOCK, which the bench does not time.
    fn step(&mut self, i: usize, record: &Record) -> Option<u8> {
        let payload = record.payload.as_slice();
        let label = self.label.clone();
        self.last_next = None;
        // An IDENTITY ends the session (Story 12.5 review P6): nothing runs
        // on the old node, and no CLOCK or RESTART, before the ERASE that
        // takes the new identity.
        assert!(
            !self.awaiting_erase || matches!(record.kind, KIND_MARK | KIND_IDENTITY | KIND_ERASE),
            "record {i} ({label}): kind {:#x} between an IDENTITY and its ERASE",
            record.kind
        );
        if matches!(record.kind, KIND_ERASE | KIND_RESTART) {
            // A new session: clock mode off; the opening record itself runs
            // at `virtual_now`.
            self.anchor = None;
            self.offset = 0;
            self.stored = None;
        }
        let now = self.now(i);
        let before = verification_counts();
        let (code, next) = match record.kind {
            KIND_IDENTITY => {
                let id = u32::from_le_bytes(payload[..4].try_into().expect("4"));
                self.identity = Some((id, payload[4..].try_into().expect("a private key")));
                self.awaiting_erase = true;
                return None;
            }
            KIND_MARK => {
                self.label = String::from(core::str::from_utf8(payload).expect("ASCII"));
                return None;
            }
            KIND_CLOCK => {
                let offset = u64::from_le_bytes(payload.try_into().expect("an 8-byte offset"));
                // The session's clock never runs backwards (review P6); the
                // first CLOCK of a session follows the reset offset 0.
                assert!(
                    offset >= self.offset,
                    "record {i} ({label}): CLOCK {offset} below the session's {}",
                    self.offset
                );
                self.anchor.get_or_insert(virtual_now(i));
                self.offset = offset;
                return None;
            }
            KIND_ERASE => {
                let identity = self.identity.expect("IDENTITY first");
                let mut storage = BenchStorage::new();
                storage
                    .init(identity.1, identity.0, [0u8; INIT_PARAMS_SIZE])
                    .ok()
                    .expect("storage initializes");
                let mut fresh = bench_node(storage, identity, self.seed);
                self.awaiting_erase = false;
                let outcome = fresh.initialize_from_storage(now).0;
                self.answer = std::format!("{outcome:?}");
                let code = restart_code(&outcome);
                assert_eq!(
                    code, 1,
                    "record {i} ({label}): an erased store starts Collecting"
                );
                self.node = Some(fresh);
                (code, None)
            }
            KIND_RESTART => {
                let identity = self.identity.expect("IDENTITY first");
                let old = self.node.take().expect("a node to restart");
                let mut fresh = bench_node(old.storage, identity, self.seed);
                let outcome = fresh.initialize_from_storage(now).0;
                self.answer = std::format!("{outcome:?}");
                let code = restart_code(&outcome);
                self.node = Some(fresh);
                (code, None)
            }
            KIND_BLOCK => {
                let view = BlockView::from_bytes(payload).ok().expect("a block");
                let (outcome, next) = self.node().receive_block(view, now);
                self.answer = std::format!("{outcome:?}");
                (block_code(&outcome), Some(next))
            }
            KIND_TX => {
                let view = TransactionView::from_bytes(payload).expect("a transaction");
                let (outcome, next) = self.node().receive_transaction(view, now);
                self.answer = std::format!("{outcome:?}");
                (tx_code(&outcome), Some(next))
            }
            KIND_SUPPORT => {
                let view = SupportView::from_bytes(payload).expect("a support");
                let (outcome, next) = self.node().receive_support(view, now);
                self.answer = std::format!("{outcome:?}");
                let code = match outcome {
                    ReceiveSupportOutcome::Accepted => 1,
                    ReceiveSupportOutcome::Rejected => 2,
                };
                (code, Some(next))
            }
            KIND_TICK => {
                // `on_tick` outside a clock session would run 2^32 ms after
                // the last record: every term due (review P6).
                assert!(
                    self.anchor.is_some(),
                    "record {i} ({label}): TICK outside a clock session"
                );
                let (outcome, next) = self.node().on_tick(now);
                let code = tick_code(&outcome);
                self.answer = std::format!("{outcome:?}");
                if let TickOutcome::SendCreatedBlock(stored)
                | TickOutcome::RelayReleasedBlock(stored) = outcome
                {
                    self.stored = Some(stored);
                }
                (code, Some(next))
            }
            _ => self.other(record.kind, payload, now),
        };
        if record.expect != 0 {
            assert_eq!(code, record.expect, "record {i} ({label}): outcome code");
        }
        let after = verification_counts();
        let [block_sigs, tx_sigs, aggregates, scan_reads] =
            core::array::from_fn(|c| after[c] - before[c]);
        if let Some(reads) = record.scan_reads {
            assert_eq!(scan_reads, reads, "record {i} ({label}): scan reads");
        }
        if let Some(armed) = record.armed {
            let node = self.node.as_ref().expect("a session");
            assert_eq!(
                Armed::of(node, now),
                armed,
                "record {i} ({label}): armed terms"
            );
        }
        self.tsv.push_str(&std::format!(
            "{i}\t{}\t{label}\t{block_sigs}\t{tx_sigs}\t{aggregates}\t{scan_reads}",
            record.kind
        ));
        self.last_next = match (self.anchor, next) {
            (Some(anchor), Some(next)) => Some(next_text(anchor, &next)),
            _ => None,
        };
        if self.check_next {
            assert_eq!(
                self.last_next, record.next,
                "record {i} ({label}): NextCall against the builder's mirror"
            );
        }
        if self.next_column {
            self.tsv.push('\t');
            self.tsv.push_str(self.last_next.as_deref().unwrap_or("-"));
        }
        self.tsv.push('\n');
        Some(code)
    }
}

impl Replay {
    /// The calls of Story 11.5: the code, and the `NextCall` of those that
    /// have one. A read gives 1 if it succeeds and 2 if not.
    fn other(&mut self, kind: u8, payload: &[u8], now: u64) -> (u8, Option<NextCall>) {
        let stored = self.stored.take();
        let node = self.node();
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = || TransactionView::from_bytes(payload).expect("a transaction");
        let number = || u32::from_le_bytes(payload.try_into().expect("a number"));
        let sequence_of = |view: BlockView<'_>| view.sequence();
        let read_code = |ok: bool| if ok { 1 } else { 2 };
        let (answer, code, next) = match kind {
            KIND_GENESIS => {
                let (currency, config) = payload.split_at(8);
                let currency = u64::from_le_bytes(currency.try_into().expect("8"));
                let founded = node.process_genesis(currency, config);
                assert!(founded.is_ok(), "genesis");
                (String::from("Genesis"), 1, None)
            }
            KIND_LOCAL_TX => {
                let (outcome, next) = node.submit_local_transaction(view(), now);
                let code = local_code(&outcome);
                (std::format!("{outcome:?}"), code, Some(next))
            }
            KIND_REQUEST => {
                let words: Vec<u32> = payload
                    .chunks(4)
                    .map(|word| u32::from_le_bytes(word.try_into().expect("4")))
                    .collect();
                let (outcome, next) =
                    node.receive_replenishment_request(words[0], &words[1..], now);
                let code = request_code(&outcome);
                (std::format!("{outcome:?}"), code, Some(next))
            }
            KIND_STORED => {
                let stored = stored.as_ref().expect("a block to be sent");
                let read = node.stored_block(stored, &mut buf).map(sequence_of);
                (std::format!("{read:?}"), read_code(read.is_some()), None)
            }
            KIND_STATE => {
                let state = node.query_transaction_state(&view());
                (std::format!("{state:?}"), state_code(&state), None)
            }
            KIND_BALANCE => {
                let read = node.query_balance(number());
                (std::format!("{read:?}"), read_code(read.is_ok()), None)
            }
            KIND_UTXOS => {
                let mut all = Vec::new();
                let address = payload.try_into().expect("an address");
                let read = node.query_address_utxos(address, |utxo| all.push(utxo));
                (
                    std::format!("{read:?} {all:?}"),
                    read_code(read.is_ok()),
                    None,
                )
            }
            KIND_BY_HASH => {
                let hash = payload.try_into().expect("a hash");
                let read = node.query_block_by_hash(hash, &mut buf).map(sequence_of);
                (std::format!("{read:?}"), read_code(read.is_ok()), None)
            }
            KIND_BY_SEQUENCE => {
                let read = node.query_block_by_sequence(number(), &mut buf);
                (
                    std::format!("{:?}", read.as_ref().map(|view| view.sequence())),
                    read_code(read.is_ok()),
                    None,
                )
            }
            other => panic!("unknown kind {other:#x}"),
        };
        self.answer = answer;
        self.stored = stored;
        (code, next)
    }
}

/// Whether a record of `kind` ends the session before it.
fn ends_a_session(kind: u8) -> bool {
    matches!(kind, KIND_IDENTITY | KIND_RESTART | KIND_ERASE)
}

/// `inputs` with the read calls at the end of every session (Story 11.5): the
/// balance of each known node and of one more, each block of the window by its
/// sequence and the one above, the head by its hash, the outputs of node #0,
/// the state of the file's last transaction so far. Each record gets the code
/// seen here, unless it has one.
fn with_reads(inputs: Inputs, seed: [u8; 32]) -> Inputs {
    let mut out = Inputs::default();
    let mut replay = Replay::new(seed, false);
    let mut last = far_transfer().as_bytes().to_vec();
    let mut records = inputs.records.into_iter().peekable();
    while records.peek().is_some() {
        // A MARK belongs to the record after it.
        let mut next = Vec::new();
        while let Some(mark) = records.next_if(|record| record.kind == KIND_MARK) {
            next.push(mark);
        }
        next.extend(records.next());
        if next
            .last()
            .is_some_and(|record| ends_a_session(record.kind))
        {
            reads(&mut out, &mut replay, &last);
        }
        for mut record in next {
            if matches!(record.kind, KIND_TX | KIND_LOCAL_TX) {
                last.clone_from(&record.payload);
            }
            let code = replay.step(out.records.len(), &record);
            let next = replay.last_next.take();
            // Only an instant from before the session's anchor moves with the
            // number of records.
            let before =
                |next: &Option<String>| next.as_ref().is_some_and(|next| next.starts_with('-'));
            assert!(
                record.next.is_none()
                    || record.next == next
                    || (before(&record.next) && before(&next)),
                "the reads moved a NextCall: {:?}, {next:?}",
                record.next
            );
            record.next = next;
            if record.expect == 0 {
                record.expect = code.unwrap_or(0);
            }
            out.records.push(record);
        }
    }
    reads(&mut out, &mut replay, &last);
    out
}

/// The read calls of [`with_reads`] for the session that ends here, if one is
/// open.
fn reads(out: &mut Inputs, replay: &mut Replay, last: &[u8]) {
    if replay.awaiting_erase {
        return;
    }
    let Some(node) = &replay.node else { return };
    let first = out.records.len();
    let (window, head) = match node.active_snake_chain_window() {
        Ok(window) => {
            let head = node.blocks.get(node.active_chain_head_idx);
            (window, *head.expect("a head").hash())
        }
        Err(_) => ((0, 0), [0; 32]),
    };
    let unknown = node.node_info.max_known_node_id() + 1;
    out.mark("reads");
    for id in 0..=unknown {
        out.push(KIND_BALANCE, 0, &id.to_le_bytes());
    }
    for sequence in window.0..=window.1 + 1 {
        out.push(KIND_BY_SEQUENCE, 0, &sequence.to_le_bytes());
    }
    out.push(KIND_BY_HASH, 0, &head);
    out.push(KIND_UTXOS, 0, &node_zero_key());
    out.push(KIND_STATE, 0, last);
    for at in first..out.records.len() {
        let code = replay.step(at, &out.records[at]);
        out.records[at].expect = code.unwrap_or(0);
    }
}

/// The bench's `next=` value (the Story 12.5 contract): `t − anchor`, signed
/// decimal, for `At(t)`; `idle` for `Idle`. Never a wrapped value.
fn next_text(anchor: u64, next: &NextCall) -> String {
    match *next {
        NextCall::Idle => String::from("idle"),
        NextCall::At(t) => {
            let d = i128::from(t) - i128::from(anchor);
            let d = i64::try_from(d).expect("a NextCall within i64 of the anchor");
            std::format!("{d}")
        }
    }
}

/// Replays `inputs` as the bench does from a fresh node, checks every
/// expected code (and the attached scan reads and armed terms) and returns
/// `counts.tsv`.
fn self_check(inputs: &Inputs, seed: [u8; 32], next_column: bool) -> String {
    assert_eq!(
        inputs.records.first().map(|r| r.kind),
        Some(KIND_IDENTITY),
        "IDENTITY is the first record"
    );
    let mut replay = Replay::new(seed, next_column);
    replay.check_next = next_column;
    for (i, record) in inputs.records.iter().enumerate() {
        replay.step(i, record);
    }
    replay.tsv
}

/// Writes `inputs.bin`, `node-zero.pk` and `counts.tsv` into `dir`.
fn write_inputs(dir: &std::path::Path, inputs: &Inputs, counts: &str) {
    std::fs::create_dir_all(dir).expect("the output directory");
    std::fs::write(dir.join("inputs.bin"), inputs.bytes()).expect("inputs.bin");
    std::fs::write(dir.join("node-zero.pk"), node_zero_key()).expect("node-zero.pk");
    std::fs::write(dir.join("counts.tsv"), counts).expect("counts.tsv");
}

/// Story 12.3 AC2: writes this scheme's bench inputs after the self-check.
#[test]
#[ignore = "writes the Story 12.3 bench inputs to $MOONBLOKZ_BENCH_INPUTS"]
fn writes_the_bench_inputs() {
    let root = std::env::var("MOONBLOKZ_BENCH_INPUTS")
        .expect("set MOONBLOKZ_BENCH_INPUTS to the bench-input directory");
    // The builders hold several chains; a roomy stack keeps them off the
    // default test thread's.
    let [
        (main, main_counts),
        (evidence, evidence_counts),
        (creation, creation_counts),
    ] = std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(|| {
            let main = with_reads(generate(), main_seed());
            let main_counts = self_check(&main, main_seed(), false);
            let evidence = with_reads(generate_evidence(), main_seed());
            let evidence_counts = self_check(&evidence, main_seed(), false);
            let creation = with_reads(generate_creation(), BENCH_SEED);
            let creation_counts = self_check(&creation, BENCH_SEED, true);
            [
                (main, main_counts),
                (evidence, evidence_counts),
                (creation, creation_counts),
            ]
        })
        .expect("a generator thread")
        .join()
        .expect("the inputs generate and self-check");
    let dir = std::path::Path::new(&root).join(scheme_name());
    write_inputs(&dir, &main, &main_counts);
    write_inputs(&dir.join("evidence"), &evidence, &evidence_counts);
    write_inputs(&dir.join("creation"), &creation, &creation_counts);
    parity::write(&dir.join("parity"));
}
