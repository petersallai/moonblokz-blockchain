//! Story 12.3 (AC2, DEC-414, DEC-415) — the RP2040 timing bench's inputs.
//!
//! An `#[ignore]` generator: built from the existing fixtures with the
//! build's real signature scheme, it writes `inputs.bin`, `node-zero.pk`
//! (node #0's raw public key, the bench build's
//! `MOONBLOKZ_NODE_ZERO_PUBLIC_KEY`) and `counts.tsv` to
//! `$MOONBLOKZ_BENCH_INPUTS/<scheme>/`, and the approval-evidence variant (an
//! evidence at 3 signers and one at 4, each received alone by a Ready node)
//! the same three files to `<scheme>/evidence/`. Test keys only; the output is
//! never committed. Run per scheme `S`:
//!
//! ```text
//! MOONBLOKZ_BENCH_INPUTS=/some/dir cargo test --lib --no-default-features \
//!     --features S,block-size-2015 bench_inputs -- --ignored
//! ```
//!
//! **Format (the generator ↔ bench contract).** `inputs.bin` is a sequence of
//! records, executed in order: `kind` u8, `expect` u8 (the expected outcome
//! code, 0 = not checked), `len` u16 LE, then `len` payload bytes. Kinds:
//! `0x01` IDENTITY (`own_node_id` u32 LE ‖ private key, first record), `0x02`
//! MARK (an ASCII label of at most 32 B that opens a phase; the bench prints
//! one result line per phase), `0x10` BLOCK (`receive_block`), `0x11` TX
//! (`receive_transaction`), `0x12` SUPPORT (`receive_support`, the bytes
//! `SupportView::from_bytes` parses), `0x20` RESTART (a fresh `Blockchain`
//! over the current storage, then `initialize_from_storage`), `0x21` ERASE
//! (`storage.init` with the identity, a fresh `Blockchain`, then
//! `initialize_from_storage`, which starts Collecting; the bench times it
//! under the ERASE record). Outcome codes: block 1 `DuplicateKnown`, 2
//! `AcceptedSilently`, 3 `AcceptedAndSendSupport`, 4
//! `AcceptedAndSendReDisseminatedTx`, 5 / 6 / 7 `Rejected(OutOfWindow /
//! InvalidEvidence / Unstorable)`; transaction 1 `NotReady`, 2
//! `AcceptedToMempool`, 3 `AlreadyConfirmed`, 4 `DuplicateInMempool`, 5
//! `Deferred`, 6 `Rejected`; support 1 `Accepted`, 2 `Rejected`; restart 1
//! `StartedCollecting`, 2 `ResumedReady`, 3 `ResumedCollecting`, 4
//! `Rejected`.
//!
//! **Self-check.** Before writing, the records are replayed through a host
//! node with the bench's semantics and a profile as close to production as
//! the generic parameters allow (mempool 20 160 B / 128 entries, 40
//! branches); every non-zero code must match, and every scan block's window
//! duplicate scan must make exactly the reads its label states. No outcome
//! depends on `MAX_NODES`, `SNAKE_CHAIN_LENGTH_MAX` or `MAX_BLOCKS` beyond
//! capacity (the chains declare at most 16 nodes, `W ≤ 16` and keep at most
//! `W + H = 24` blocks), nor on the node's seed: the self-check node runs on
//! another seed than the builders, and no record fills the mempool past its
//! capacity (the FR33 eviction draw) — FR13's draw picks *which* entry, never
//! *whether*.
//!
//! **`counts.tsv`.** The replay also records, per record the bench times (one
//! row per `R` line: every record after IDENTITY but the MARKs; `idx` is the
//! record's position in the file, IDENTITY = 0, as the bench numbers it), the
//! deltas of the test-seam counters: block-creator and transaction signature
//! checks, approval aggregates, window duplicate-scan reads. The signature
//! counters count calls of the check, including those that end before the
//! verification because the signer's key is not yet derivable. The counters
//! are thread-local, so tests running beside the generator cannot perturb
//! them.

use super::*;
use moonblokz_chain_types::{ApprovalView, NodeTransfer, TransactionView};
use std::string::String;
use std::vec::Vec;

const KIND_IDENTITY: u8 = 0x01;
const KIND_MARK: u8 = 0x02;
const KIND_BLOCK: u8 = 0x10;
const KIND_TX: u8 = 0x11;
const KIND_SUPPORT: u8 = 0x12;
const KIND_RESTART: u8 = 0x20;
const KIND_ERASE: u8 = 0x21;

const BLOCK_SILENT: u8 = 2;
const BLOCK_REDISSEMINATE: u8 = 4;
const TX_ACCEPTED: u8 = 2;
const TX_ALREADY_CONFIRMED: u8 = 3;
const TX_DUPLICATE: u8 = 4;
const TX_DEFERRED: u8 = 5;
const TX_REJECTED: u8 = 6;
const SUPPORT_ACCEPTED: u8 = 1;
const SUPPORT_REJECTED: u8 = 2;
const RESTART_READY: u8 = 2;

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
struct Record {
    kind: u8,
    expect: u8,
    payload: Vec<u8>,
    /// The window duplicate scan's reads for a scan block.
    scan_reads: Option<u32>,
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
        });
    }

    fn identity(&mut self) {
        let mut payload = BENCH_NODE.to_le_bytes().to_vec();
        payload.extend_from_slice(&bench_key());
        self.push(KIND_IDENTITY, 0, &payload);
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
    g.tail_obligation(g.snake_chain_tail_idx, true)
        .expect("the tail classifies")
}

/// The replay `g`'s next extension owes (FR49: the configuration; FR50:
/// every node's balance, so one later replay preserves them all), by the
/// top, or `None`.
fn owed_replay<S: StorageTrait>(g: &mut Chain16<S>) -> Option<Block> {
    let (s, prev) = next_slot(g);
    let template = match owed(g) {
        TailObligation::None => return None,
        TailObligation::ChainConfig => {
            let w = g.active_chain_length().expect("configured");
            chain_config_block_from(s, prev, &mut window_config_builder(w))
        }
        TailObligation::SeedSource => {
            let nodes: Vec<u32> = (0..=g.node_info.max_known_node_id()).collect();
            balance_snapshot(g, s, prev, &nodes)
        }
        TailObligation::Utxo => panic!("no fixture block carries a UTXO output"),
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
    assert!(proposer.open_approval(d_idx), "node 5's accumulator opens");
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
            if g.tail_obligation(after, true) == Ok(TailObligation::None) {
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
    assert!(l.open_approval(d_idx), "the proposer's accumulator opens");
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

// -- The self-check: the bench's semantics on the host --

fn bench_node(storage: BenchStorage) -> BenchChain {
    let crypto = Crypto::new(bench_key()).ok().expect("the bench key");
    let mut slot = core::mem::MaybeUninit::uninit();
    BenchChain::init(
        &mut slot,
        crypto,
        storage,
        empty_chain_config(BenchChain::BUILD_LIMITS),
        BENCH_NODE,
        node_zero_key(),
        crate::test_seed(0x0123),
    );
    // SAFETY: `init` returned, so every field of `slot` is initialized.
    unsafe { slot.assume_init() }
}

/// The clock record `i` is replayed at — the RP2040 bench's own
/// (`moonblokz-node-rp2040/src/bin/bench.rs`, Story 8.4 review P5): one step
/// of 2^32 ms per record, past any FR9 wait (ID 1 is a `u32` of ms), so no
/// block is paced and the expected outcomes are the unpaced ones.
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

/// Replays `inputs` as the bench does, checks every expected code and
/// returns `counts.tsv`.
fn self_check(inputs: &Inputs) -> String {
    let mut node: Option<BenchChain> = None;
    let mut identity: Option<(u32, [u8; PRIVATE_KEY_SIZE])> = None;
    let mut label = String::new();
    let mut tsv = String::from("idx\tkind\tlabel\tblock_sigs\ttx_sigs\taggregates\tscan_reads\n");
    for (i, record) in inputs.records.iter().enumerate() {
        let payload = record.payload.as_slice();
        let before = verification_counts();
        let code = match record.kind {
            KIND_IDENTITY => {
                assert_eq!(i, 0, "IDENTITY is the first record");
                let id = u32::from_le_bytes(payload[..4].try_into().expect("4"));
                identity = Some((id, payload[4..].try_into().expect("a private key")));
                continue;
            }
            KIND_MARK => {
                label = String::from(core::str::from_utf8(payload).expect("ASCII"));
                continue;
            }
            KIND_ERASE => {
                let (id, key) = identity.expect("IDENTITY first");
                let mut storage = BenchStorage::new();
                storage
                    .init(key, id, [0u8; INIT_PARAMS_SIZE])
                    .ok()
                    .expect("storage initializes");
                let mut fresh = bench_node(storage);
                let code = restart_code(&fresh.initialize_from_storage(virtual_now(i)).0);
                assert_eq!(
                    code, 1,
                    "record {i} ({label}): an erased store starts Collecting"
                );
                node = Some(fresh);
                code
            }
            KIND_RESTART => {
                let old = node.take().expect("a node to restart");
                let mut fresh = bench_node(old.storage);
                let code = restart_code(&fresh.initialize_from_storage(virtual_now(i)).0);
                node = Some(fresh);
                code
            }
            KIND_BLOCK => {
                let view = BlockView::from_bytes(payload).ok().expect("a block");
                block_code(
                    &node
                        .as_mut()
                        .expect("ERASE first")
                        .receive_block(view, virtual_now(i))
                        .0,
                )
            }
            KIND_TX => {
                let view = TransactionView::from_bytes(payload).expect("a transaction");
                tx_code(
                    &node
                        .as_mut()
                        .expect("ERASE first")
                        .receive_transaction(view, virtual_now(i))
                        .0,
                )
            }
            KIND_SUPPORT => {
                let view = SupportView::from_bytes(payload).expect("a support");
                match node
                    .as_mut()
                    .expect("ERASE first")
                    .receive_support(view, virtual_now(i))
                    .0
                {
                    ReceiveSupportOutcome::Accepted => 1,
                    ReceiveSupportOutcome::Rejected => 2,
                }
            }
            other => panic!("unknown kind {other:#x}"),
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
        tsv.push_str(&std::format!(
            "{i}\t{}\t{label}\t{block_sigs}\t{tx_sigs}\t{aggregates}\t{scan_reads}\n",
            record.kind
        ));
    }
    tsv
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
    let [(main, main_counts), (evidence, evidence_counts)] = std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(|| {
            [generate(), generate_evidence()].map(|inputs| {
                let counts = self_check(&inputs);
                (inputs, counts)
            })
        })
        .expect("a generator thread")
        .join()
        .expect("the inputs generate and self-check");
    let dir = std::path::Path::new(&root).join(scheme_name());
    write_inputs(&dir, &main, &main_counts);
    write_inputs(&dir.join("evidence"), &evidence, &evidence_counts);
}
