//! Deterministic replay (FR63, Story 11.4): a recorded sequence of events, run
//! again from the same initial state, gives the same answers, the same log and
//! the same node, field by field. The initial state is the node number with its
//! key, the seed, and a storage with a fixed list of accesses that fail
//! (DEC-631, DEC-660);
//! everything else from outside is an [`Event`]. The replays of configuration
//! blocks (FR49) are in `replay.rs`.

use super::super::fact::Op;
use super::creation::{INTERVAL, pay};
use super::fact::LongStorage;
use super::intake::transfer_by;
use super::logging::{heard, listen};
use super::schedule::crc32_ieee;
use super::*;
use moonblokz_chain_types::calculate_hash;
use std::cell::{Cell, RefCell};
use std::string::String;
use std::sync::OnceLock;
use std::vec::Vec;

const ON: bool = cfg!(feature = "logging");

// --- The comparison (DEC-632) ----------------------------------------------------

/// Gives the names of all fields of `Blockchain`, but the three whose types
/// have no equality, to the macro `$then`.
macro_rules! every_field {
    ($then:ident) => {
        $then! {
            local_node_id
            node_zero_public_key
            lifecycle_phase
            restart_refused
            blocks
            chain_heads
            node_info
            vote_engine
            last_parent_request_emit_timestamp
            t_accept
            grace_base
            grace_state
            grace_marker
            last_emit_ms
            run_obligation
            run_obligation_tip
            next_obligation
            active_chain_head_idx
            tentative_config_block_idx
            snake_chain_tail_idx
            active_branch_value
            circulating_currency
            active_set
            non_conflict
            support_dedupe
            approval
            active_open_run
            reentry_due
            reentry_cause
            slot_faults
            stalled
            creation_told
            approval_told
            support_off_told
            grace_told
            twins_told
            parent_told
            check_fault
            reevaluation_due
            mempool
            redissemination
            replenishment_at
            replenishment_jitter
            exchange
            recent_answers
        }
    };
}

/// The names of the fields in which two nodes differ, the parts of the storage
/// among them. `same_crypto` compares the keys.
pub(super) fn differences<
    K: CryptoTrait,
    S: StorageTrait,
    C: ChainConfigTrait,
    const MAX_NODES: usize,
    const SN: u32,
    const MB: usize,
    const BRANCHES: usize,
    const UTXO_BYTES: usize,
    const POOL_BYTES: usize,
    const POOL_ENTRIES: usize,
>(
    a: &mut Blockchain<K, S, C, MAX_NODES, SN, MB, BRANCHES, UTXO_BYTES, POOL_BYTES, POOL_ENTRIES>,
    b: &mut Blockchain<K, S, C, MAX_NODES, SN, MB, BRANCHES, UTXO_BYTES, POOL_BYTES, POOL_ENTRIES>,
    same_crypto: impl Fn(&K, &K) -> bool,
) -> Vec<&'static str> {
    let mut found = storage_differences(&mut a.storage, &mut b.storage);
    found.extend(field_differences(a, b, same_crypto));
    found
}

/// [`differences`] without the storage, which it neither reads nor changes. No
/// rest pattern: a new field does not compile until `every_field` names it.
fn field_differences<
    K: CryptoTrait,
    S: StorageTrait,
    C: ChainConfigTrait,
    const MAX_NODES: usize,
    const SN: u32,
    const MB: usize,
    const BRANCHES: usize,
    const UTXO_BYTES: usize,
    const POOL_BYTES: usize,
    const POOL_ENTRIES: usize,
>(
    a: &Blockchain<K, S, C, MAX_NODES, SN, MB, BRANCHES, UTXO_BYTES, POOL_BYTES, POOL_ENTRIES>,
    b: &Blockchain<K, S, C, MAX_NODES, SN, MB, BRANCHES, UTXO_BYTES, POOL_BYTES, POOL_ENTRIES>,
    same_crypto: impl Fn(&K, &K) -> bool,
) -> Vec<&'static str> {
    let mut found = Vec::new();
    if !same_crypto(&a.crypto, &b.crypto) {
        found.push("crypto");
    }
    let (x, y) = (&a.chain_config, &b.chain_config);
    if x.tentative_content() != y.tentative_content()
        || x.durable_content() != y.durable_content()
        || x.is_durable_locked() != y.is_durable_locked()
    {
        found.push("chain_config");
    }
    macro_rules! compare {
        ($($field:ident)*) => {
            let Blockchain { crypto: _, storage: _, chain_config: _, $($field: _),* } = a;
            $(if a.$field != b.$field {
                found.push(stringify!($field));
            })*
        };
    }
    every_field!(compare);
    found
}

/// Every slot with its flag, the head marks, and the control data.
fn storage_differences<S: StorageTrait>(a: &mut S, b: &mut S) -> Vec<&'static str> {
    use core::mem::discriminant;
    let mut found = Vec::new();
    if a.capacity() != b.capacity() {
        return std::vec!["capacity"];
    }
    let (mut x, mut y) = ([0u8; MAX_BLOCK_SIZE], [0u8; MAX_BLOCK_SIZE]);
    let (mut slots, mut marks) = (true, true);
    for idx in 0..a.capacity() {
        slots &= match (
            a.read_block_into(idx, &mut x),
            b.read_block_into(idx, &mut y),
        ) {
            (Ok(p), Ok(q)) => p == q && x == y,
            (Err(p), Err(q)) => discriminant(&p) == discriminant(&q),
            _ => false,
        };
        marks &= match (a.is_marked(idx), b.is_marked(idx)) {
            (Ok(p), Ok(q)) => p == q,
            (Err(p), Err(q)) => discriminant(&p) == discriminant(&q),
            _ => false,
        };
    }
    if !slots {
        found.push("slots");
    }
    if !marks {
        found.push("marks");
    }
    let control = match (a.load_control_data(), b.load_control_data()) {
        (Ok(p), Ok(q)) => {
            let parts = |data: ControlPlaneData| {
                let ControlPlaneData {
                    own_node_id,
                    init_params,
                    chain_configuration,
                } = data;
                let config = chain_configuration.map(|block| block.serialized_bytes().to_vec());
                (own_node_id, init_params, config)
            };
            parts(p) == parts(q)
        }
        (Err(p), Err(q)) => discriminant(&p) == discriminant(&q),
        _ => false,
    };
    if !control {
        found.push("control data");
    }
    found
}

// --- The initial state and the events --------------------------------------------

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Fault {
    /// This access fails and changes nothing; the next one can succeed.
    Fails(Op),
    /// This read of a block finds the slot's content lost, and so does every
    /// other until it is written again.
    Corrupt,
}

/// The accesses that fail: each fault with the number of the access among
/// those of its operation, from the start.
pub(super) type Faults = Vec<(Fault, u32)>;

pub(super) struct ListedFaults {
    inner: LongStorage,
    faults: Faults,
    /// The accesses so far, by [`Op`].
    counts: [Cell<u32>; 6],
    corrupt: RefCell<Vec<u32>>,
}

impl ListedFaults {
    fn count(&self, op: Op) -> &Cell<u32> {
        &self.counts[op as usize]
    }

    /// Counts the access; its number, or the error the list has for it.
    fn access(&self, op: Op) -> Result<u32, StorageError> {
        let count = self.count(op);
        let number = count.replace(count.get() + 1);
        if self.faults.contains(&(Fault::Fails(op), number)) {
            return Err(StorageError::BackendIo { code: 9 });
        }
        Ok(number)
    }
}

impl StorageTrait for ListedFaults {
    fn init(
        &mut self,
        private_key: [u8; PRIVATE_KEY_SIZE],
        own_node_id: u32,
        init_params: [u8; INIT_PARAMS_SIZE],
    ) -> Result<(), StorageError> {
        self.inner.init(private_key, own_node_id, init_params)
    }

    fn save_block(&mut self, idx: u32, block: &Block, flag: bool) -> Result<(), StorageError> {
        self.access(Op::Save)?;
        self.corrupt.get_mut().retain(|slot| *slot != idx);
        self.inner.save_block(idx, block, flag)
    }

    fn read_block_into(
        &self,
        idx: u32,
        out: &mut [u8; MAX_BLOCK_SIZE],
    ) -> Result<bool, StorageError> {
        let number = self.access(Op::Read)?;
        if self.faults.contains(&(Fault::Corrupt, number)) {
            self.corrupt.borrow_mut().push(idx);
        }
        if self.corrupt.borrow().contains(&idx) {
            return Err(StorageError::IntegrityFailure);
        }
        self.inner.read_block_into(idx, out)
    }

    fn mark_block(&mut self, idx: u32) -> Result<(), StorageError> {
        self.access(Op::Mark)?;
        self.inner.mark_block(idx)
    }

    fn is_marked(&self, idx: u32) -> Result<bool, StorageError> {
        self.access(Op::ReadMark)?;
        self.inner.is_marked(idx)
    }

    fn capacity(&self) -> u32 {
        self.inner.capacity()
    }

    fn set_chain_configuration(&mut self, block: &Block) -> Result<(), StorageError> {
        self.access(Op::ControlWrite)?;
        self.inner.set_chain_configuration(block)
    }

    fn load_control_data(&mut self) -> Result<ControlPlaneData, StorageError> {
        self.access(Op::ControlRead)?;
        self.inner.load_control_data()
    }
}

/// Everything from outside that can change a node (FR63).
#[derive(Clone, Debug)]
pub(super) enum Event {
    /// The start, or a restart over the same storage.
    Boot,
    /// The currency and the configuration.
    Genesis(u64, Vec<u8>),
    Block(Vec<u8>),
    Transaction(Vec<u8>),
    LocalTransaction(Vec<u8>),
    Support(Vec<u8>),
    /// A replenishment request: its sender, and what the sender holds.
    Request(u32, Vec<u32>),
    Tick,
    /// The read of the last block the node gave out to be sent.
    StoredBlock,
    State(Vec<u8>),
    Balance(u32),
    Utxos([u8; PUBLIC_KEY_SIZE]),
    ByHash([u8; HASH_SIZE]),
    BySequence(u32),
}

const KINDS: [&str; 14] = [
    "boot",
    "genesis",
    "block",
    "transaction",
    "local transaction",
    "support",
    "request",
    "tick",
    "stored block",
    "state",
    "balance",
    "utxos",
    "by hash",
    "by sequence",
];

impl Event {
    fn kind(&self) -> &'static str {
        KINDS[match self {
            Self::Boot => 0,
            Self::Genesis(..) => 1,
            Self::Block(_) => 2,
            Self::Transaction(_) => 3,
            Self::LocalTransaction(_) => 4,
            Self::Support(_) => 5,
            Self::Request(..) => 6,
            Self::Tick => 7,
            Self::StoredBlock => 8,
            Self::State(_) => 9,
            Self::Balance(_) => 10,
            Self::Utxos(_) => 11,
            Self::ByHash(_) => 12,
            Self::BySequence(_) => 13,
        }]
    }
}

// --- The runner ------------------------------------------------------------------

struct Run {
    node: Chain16<ListedFaults>,
    local: u32,
    seed: u64,
    /// What [`Event::StoredBlock`] reads.
    given_out: Option<StoredBlock>,
    /// The complete answer to each event, and the phase it leaves.
    answers: Vec<String>,
}

fn view(bytes: &[u8]) -> TransactionView<'_> {
    TransactionView::from_bytes(bytes).expect("a transaction")
}

/// The answer with its `NextCall`.
fn shown<T: core::fmt::Debug>((outcome, next): (T, NextCall)) -> String {
    match next {
        NextCall::At(at) => std::format!("{outcome:?} at {at}"),
        NextCall::Idle => std::format!("{outcome:?} idle"),
    }
}

impl Run {
    fn new(local: u32, seed: u64, faults: &Faults) -> Self {
        let mut inner = LongStorage::new();
        inner
            .init(
                [key_of(local); PRIVATE_KEY_SIZE],
                local,
                [0; INIT_PARAMS_SIZE],
            )
            .ok()
            .expect("the test backend initializes");
        let storage = ListedFaults {
            inner,
            faults: faults.clone(),
            counts: Default::default(),
            corrupt: RefCell::default(),
        };
        Self {
            node: seeded_node(local, storage, seed),
            local,
            seed,
            given_out: None,
            answers: Vec::new(),
        }
    }

    fn step(mut self, now: u64, event: &Event) -> Self {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let hash_of = |view: BlockView<'_>| calculate_hash(view.serialized_bytes());
        if matches!(event, Event::Boot) {
            self.node = seeded_node(self.local, self.node.storage, self.seed);
        }
        let node = &mut self.node;
        let answer = match event {
            Event::Boot => shown(node.initialize_from_storage(now)),
            Event::Genesis(currency, config) => match node.process_genesis(*currency, config) {
                Ok(blocks) => std::format!(
                    "Genesis {:?} {:?}",
                    hash_of(blocks.block_zero.view()),
                    hash_of(blocks.block_one.view())
                ),
                Err(_) => panic!("genesis"),
            },
            Event::Block(bytes) => {
                let block = Block::from_bytes(bytes).ok().expect("a block");
                shown(node.receive_block(block.view(), now))
            }
            Event::Transaction(tx) => shown(node.receive_transaction(view(tx), now)),
            Event::LocalTransaction(tx) => shown(node.submit_local_transaction(view(tx), now)),
            Event::Support(body) => {
                let body = SupportView::from_bytes(body).expect("a support");
                shown(node.receive_support(body, now))
            }
            Event::Request(requester, held) => {
                shown(node.receive_replenishment_request(*requester, held, now))
            }
            Event::Tick => {
                let (outcome, next) = node.on_tick(now);
                let answer = std::format!("{outcome:?}");
                if let TickOutcome::SendCreatedBlock(stored)
                | TickOutcome::RelayReleasedBlock(stored) = outcome
                {
                    self.given_out = Some(stored);
                }
                shown((std::format_args!("{answer}"), next))
            }
            Event::StoredBlock => {
                let stored = self.given_out.as_ref().expect("a block to be sent");
                std::format!("{:?}", node.stored_block(stored, &mut buf).map(hash_of))
            }
            Event::State(tx) => std::format!("{:?}", node.query_transaction_state(&view(tx))),
            Event::Balance(id) => std::format!("{:?}", node.query_balance(*id)),
            Event::Utxos(address) => {
                let mut all = Vec::new();
                let read = node.query_address_utxos(address, |utxo| all.push(utxo));
                std::format!("{read:?} {all:?}")
            }
            Event::ByHash(hash) => {
                std::format!(
                    "{:?}",
                    node.query_block_by_hash(hash, &mut buf).map(hash_of)
                )
            }
            Event::BySequence(sequence) => {
                let read = node.query_block_by_sequence(*sequence, &mut buf);
                std::format!("{:?}", read.map(hash_of))
            }
        };
        let phase = node.current_phase();
        self.answers.push(std::format!("{answer} {phase:?}"));
        self
    }

    fn all(self, events: &[(u64, Event)]) -> Self {
        events
            .iter()
            .fold(self, |run, (now, event)| run.step(*now, event))
    }

    /// Where the two nodes differ now, but for the content of the storage.
    fn differs(&self, other: &Self) -> Vec<&'static str> {
        let (a, b) = (&self.node.storage, &other.node.storage);
        let mut found = field_differences(&self.node, &other.node, |a, b| {
            a.public_key().serialize() == b.public_key().serialize()
        });
        if a.counts != b.counts {
            found.push("number of accesses");
        }
        if a.corrupt != b.corrupt {
            found.push("corrupt slots");
        }
        found
    }

    /// Where the storages of two finished runs differ, below the faults.
    fn stores_differ(&mut self, other: &mut Self) -> Vec<&'static str> {
        storage_differences(&mut self.node.storage.inner, &mut other.node.storage.inner)
    }
}

/// A recorded sequence with its initial state, but the seed.
pub(super) struct Session {
    pub(super) name: &'static str,
    pub(super) local: u32,
    faults: Faults,
    pub(super) events: Vec<(u64, Event)>,
    /// How many events come before the node makes anything of its own.
    receives: usize,
}

const SEED: u64 = 7;

impl Session {
    fn start(&self, seed: u64) -> Run {
        Run::new(self.local, seed, &self.faults)
    }

    fn run(&self, seed: u64) -> Run {
        self.start(seed).all(&self.events)
    }

    /// Only the events before the node makes something of its own.
    fn receive(&self, seed: u64) -> Run {
        self.start(seed).all(&self.events[..self.receives])
    }
}

/// Builds a session on a running node, whose state decides what comes next.
pub(super) struct Recorder {
    run: Option<Run>,
    pub(super) session: Session,
    now: u64,
}

impl Recorder {
    pub(super) fn new(name: &'static str, local: u32, faults: Faults) -> Self {
        let recorder = Self {
            run: Some(Run::new(local, SEED, &faults)),
            session: Session {
                name,
                local,
                faults,
                events: Vec::new(),
                receives: 0,
            },
            now: 0,
        };
        recorder.then(0, Event::Boot)
    }

    /// The event `after` ms later.
    pub(super) fn then(mut self, after: u64, event: Event) -> Self {
        self.now += after;
        let run = self.run.take().expect("runs").step(self.now, &event);
        self.run = Some(run);
        self.session.events.push((self.now, event));
        self
    }

    pub(super) fn block(self, after: u64, block: &Block) -> Self {
        self.then(after, Event::Block(block.serialized_bytes().to_vec()))
    }

    pub(super) fn support(self, message: &SupportMessage) -> Self {
        self.then(1, Event::Support(body_of(message).to_vec()))
    }

    pub(super) fn node(&self) -> &Chain16<ListedFaults> {
        &self.run.as_ref().expect("runs").node
    }

    fn answered(&self, what: &str) -> bool {
        let answers = &self.run.as_ref().expect("runs").answers;
        answers.last().expect("an event").contains(what)
    }

    /// Ticks until the node has created a block.
    pub(super) fn until_a_block(mut self) -> Self {
        for _ in 0..20 {
            self = self.then(200_000, Event::Tick);
            if self.answered("SendCreatedBlock") {
                return self;
            }
        }
        panic!("no block created");
    }

    /// The outputs of the test key.
    fn utxos(self) -> Self {
        let address = *test_crypto().public_key().serialize();
        self.then(0, Event::Utxos(address))
    }

    /// Every read call but the two that need a transaction or a block sent.
    pub(super) fn asked(mut self) -> Self {
        for sequence in 0..8 {
            self = self.then(0, Event::BySequence(sequence));
        }
        let head = head_of(self.node()).1;
        self.then(0, Event::ByHash(head))
            .then(0, Event::Balance(0))
            .then(0, Event::Balance(1))
            .utxos()
    }

    /// The end of every session: a restart between two rounds of questions.
    pub(super) fn restarted(self) -> Session {
        self.asked()
            .then(1, Event::Tick)
            .then(INTERVAL, Event::Tick)
            .then(1, Event::Boot)
            .asked()
            .then(1, Event::Tick)
            .then(INTERVAL, Event::Tick)
            .session
    }
}

// --- The sessions ----------------------------------------------------------------

pub(super) fn genesis_config() -> Vec<u8> {
    window_config_builder(16).content().to_vec()
}

/// Node #0 founds the chain, registers node #1 and creates a block.
fn founder() -> Session {
    let registration = registration_tx(1, 0, 1, NODE_ONE_KEY);
    Recorder::new("founder", 0, Vec::new())
        .then(5, Event::Genesis(CURRENCY, genesis_config()))
        .then(1, Event::Tick)
        .then(1, Event::LocalTransaction(registration.as_bytes().to_vec()))
        .then(INTERVAL, Event::Tick)
        .then(1, Event::StoredBlock)
        .restarted()
}

/// Node #3 supports a deviation, sends a transaction again, answers requests,
/// and switches from one deviation to the better one.
pub(super) fn supporter() -> Session {
    let (g, _, blocks) = support_chain(3);
    let mut to = Recorder::new("supporter", 3, Vec::new());
    for at in [1, 0, 2, 3, 4, 5] {
        to = to.block(INTERVAL, &blocks[at]);
    }
    let mut held = Vec::new();
    for (amount, fee) in [(50, 4), (60, 3), (61, 3), (62, 3)] {
        let tx = pay(amount, fee * TEST_TRANSFER_FEE, amount);
        held.push(crc32_ieee(&calculate_hash(tx.as_bytes())));
        to = to.then(1, Event::Transaction(tx.as_bytes().to_vec()));
    }
    for requester in 4..7 {
        to = to.then(1, Event::Request(requester, Vec::new()));
    }
    // One who lacks the last alone, asks again too soon, and lacks nothing.
    for known in [3, 3, 4] {
        to = to.then(1, Event::Request(7, held[..known].to_vec()));
    }
    let light = deviation_after(&g, &blocks[5], 2, 3);
    let heavy = deviation_after(&g, &blocks[5], 5, 4);
    to = to.block(INTERVAL, &light).block(1, &heavy);
    for member in [0, 1, 4] {
        to = to.support(&support_by(member, 5, 6, heavy.view().hash()));
    }
    to = to.support(&forged(support_by(1, 2, 6, light.view().hash())));
    let normal = normal_after(&g, &blocks[5], 1, 60);
    to = to.block(1, &normal).then(1, Event::Tick);
    to.session.receives = to.session.events.len();
    to.restarted()
}

/// Node #5 deviates, collects the supports and sends the approval.
fn proposer() -> Session {
    let (_, _, blocks) = support_chain(5);
    let mut to = Recorder::new("proposer", 5, Vec::new());
    for at in [1, 0, 2, 3, 4, 5] {
        to = to.block(INTERVAL, &blocks[at]);
    }
    let tx = pay(50, 4 * TEST_TRANSFER_FEE, 5);
    to = to
        .then(1, Event::Transaction(tx.as_bytes().to_vec()))
        .until_a_block()
        .then(0, Event::StoredBlock);
    let (sequence, hash) = head_of(to.node());
    let members = to.node().approval.members().to_vec();
    assert!(!members.is_empty(), "the block is a deviation");
    for member in members {
        to = to.support(&support_by(member, 5, sequence, hash));
    }
    to.until_a_block().then(1, Event::StoredBlock).restarted()
}

/// Node #1 joins with blocks out of order, fills its mempool past the limit,
/// answers requests, holds a transaction of its own and creates a block.
fn filled(name: &'static str, faults: Faults) -> Session {
    filled_with::<24>(name, faults).restarted()
}

/// [`filled`] with `N` transactions, before its end.
pub(super) fn filled_with<const N: usize>(name: &'static str, faults: Faults) -> Recorder {
    let (_, _, blocks) = support_chain(1);
    let mut to = Recorder::new(name, 1, faults);
    for at in [1, 0, 2, 4, 3, 5] {
        to = to.block(INTERVAL - 200_000, &blocks[at]);
        to = to.then(200_000, Event::Tick);
    }
    let txs: [_; N] = core::array::from_fn(|k| {
        let fee = TEST_TRANSFER_FEE + k as u32 % 5;
        pay(10 + k as u64, fee, k as u64)
    });
    let bytes = |tx: &NodeTransfer| tx.as_bytes().to_vec();
    for tx in &txs {
        to = to.then(1, Event::Transaction(bytes(tx)));
    }
    for requester in 3..6 {
        to = to.then(1, Event::Request(requester, Vec::new()));
    }
    for tx in &txs {
        to = to.then(0, Event::State(bytes(tx)));
    }
    to.session.receives = to.session.events.len();
    let own = transfer_by(1, key_of(1), 0, 9, 5, TEST_TRANSFER_FEE, 0, 1);
    to = to
        .then(1, Event::LocalTransaction(bytes(&own)))
        .until_a_block()
        .then(1, Event::StoredBlock)
        .then(1, Event::Tick);
    to
}

/// Node #3 follows a chain with UTXO outputs and switches between two blocks
/// that spend the same output (FR35, FR39).
pub(super) fn spender() -> Session {
    let (g, mint) = faulty_utxo_genesis();
    let spend = |outputs: &[Result<u64, (u32, u64)>]| {
        let tx = utxo_tx(5, &[(4, 0, 60 + CX_FEE)], None, outputs);
        complex_tx_block(5, mint.view().hash(), 0, 0, &[&tx])
    };
    let left = deviation_on(&g, &spend(&[Ok(60)]), 0);
    let taken = spend(&[Ok(30), Ok(30)]);
    let taken = resign(&taken, 1, vote_snapshot(1000), NODE_ONE_KEY);
    let mut to = Recorder::new("spender", 3, Vec::new());
    for sequence in 0..=4 {
        to = to.block(INTERVAL, &active_block_at(&g, sequence));
    }
    to = to.utxos().block(INTERVAL, &left).utxos();
    to = to.block(1, &taken).utxos();
    to.session.receives = to.session.events.len();
    to.restarted()
}

/// [`filled`] with two faults of a read: a passing one while the node releases
/// a held block, and a slot that is corrupt when the created block is read to
/// be sent. The node loses that block, goes back to Collecting and comes to
/// Ready again.
fn faulty() -> Session {
    let reads_before = |session: &Session, reached: &dyn Fn(&Event, &str) -> bool| {
        let mut run = session.start(SEED);
        for (now, event) in &session.events {
            let reads = run.node.storage.count(Op::Read).get();
            run = run.step(*now, event);
            if reached(event, run.answers.last().expect("an answer")) {
                return reads;
            }
        }
        panic!("the session gets there");
    };
    let whole = filled("filled", Vec::new());
    let release = reads_before(&whole, &|_, answer| answer.contains("RelayReleasedBlock"));
    let mut faults = std::vec![(Fault::Fails(Op::Read), release)];
    // The first fault moves the reads that follow it.
    let once = filled("faulty", faults.clone());
    let sent = reads_before(&once, &|event, _| matches!(event, Event::StoredBlock));
    faults.push((Fault::Corrupt, sent));
    filled("faulty", faults)
}

/// Node #3 on a storage that fails now and then, one fault for each operation
/// but the read of a block: a block is not saved, the configuration is not
/// locked, a head is not marked, a mark is not read, and one restart finds no
/// control plane.
fn worn() -> Session {
    let (_, _, blocks) = support_chain(3);
    let faults = std::vec![
        (Fault::Fails(Op::Save), 2),
        (Fault::Fails(Op::ControlWrite), 0),
        (Fault::Fails(Op::Mark), 1),
        (Fault::Fails(Op::ReadMark), 9),
        (Fault::Fails(Op::ControlRead), 1),
    ];
    let mut to = Recorder::new("worn", 3, faults);
    for at in [0, 1, 2, 2, 3, 4, 5] {
        to = to.block(INTERVAL, &blocks[at]);
    }
    to = to.then(1, Event::Tick);
    to.session.receives = to.session.events.len();
    to.then(1, Event::Boot).then(1, Event::Boot).restarted()
}

/// What a session answers, and what stands in its storage at the end.
fn result_of(session: &Session) -> Vec<u8> {
    let mut all = Vec::new();
    let mut run = session.run(SEED);
    for answer in &run.answers {
        all.extend_from_slice(answer.as_bytes());
        all.push(b'\n');
    }
    let storage = &mut run.node.storage.inner;
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    for idx in 0..storage.capacity() {
        match storage.read_block_into(idx, &mut buf) {
            Ok(flag) => {
                all.push(1 + u8::from(flag));
                all.extend_from_slice(&buf);
            }
            Err(_) => all.push(0),
        }
        all.push(u8::from(matches!(storage.is_marked(idx), Ok(true))));
    }
    let config = storage.load_control_data().ok().expect("control data");
    if let Some(block) = config.chain_configuration {
        all.extend_from_slice(block.serialized_bytes());
    }
    all
}

/// The sessions, recorded once.
fn sessions() -> &'static [Session] {
    static SESSIONS: OnceLock<Vec<Session>> = OnceLock::new();
    SESSIONS.get_or_init(|| {
        std::vec![
            founder(),
            supporter(),
            proposer(),
            spender(),
            filled("filled", Vec::new()),
            faulty(),
            worn(),
        ]
    })
}

fn session(name: &str) -> &'static Session {
    let mut all = sessions().iter();
    all.find(|session| session.name == name).expect("a session")
}

// --- The same seed --------------------------------------------------------------

/// Two runs of each session agree after every event: the answer, the records,
/// and every field; at the end the storage too.
#[test]
fn a_session_repeats_itself() {
    roomy(|| {
        for session in sessions() {
            let (mut a, mut b) = (session.start(SEED), session.start(SEED));
            for (at, (now, event)) in session.events.iter().enumerate() {
                let which = std::format!("{} {at}: {}", session.name, event.kind());
                listen();
                a = a.step(*now, event);
                let told = heard();
                listen();
                b = b.step(*now, event);
                assert_eq!(told, heard(), "{which}");
                assert_eq!(a.answers.last(), b.answers.last(), "{which}");
                assert_eq!(a.differs(&b), [""; 0], "{which}");
            }
            assert_eq!(a.stores_differ(&mut b), [""; 0], "{}", session.name);
        }
    });
}

/// The sessions still reach what they are for: every kind of event, and the
/// paths of FR63. A change of the code that turns a session elsewhere fails
/// here.
#[test]
fn the_sessions_reach_every_path() {
    roomy(|| {
        let mut kinds = Vec::new();
        for session in sessions() {
            listen();
            let run = session.run(SEED);
            let records = heard();
            for ((_, event), answer) in session.events.iter().zip(&run.answers) {
                kinds.push(event.kind());
                kinds.sort_unstable();
                kinds.dedup();
                assert!(!answer.contains("NoUsableTree"), "{}", session.name);
            }
            // What an event of the kind answers, and what the log tells of it.
            let (answers, told): (&[(&str, &str)], &[&str]) = match session.name {
                "founder" => (
                    &[
                        ("genesis", "Genesis"),
                        ("local transaction", "Created"),
                        ("tick", "SendCreatedBlock"),
                        ("stored block", "Some("),
                        ("by hash", "Ok("),
                        ("boot", "ResumedReady"),
                    ],
                    &[" kind=ordinary rank="],
                ),
                "supporter" => (
                    &[
                        ("transaction", "AcceptedToMempool"),
                        ("request", "SendTransaction"),
                        ("request", "Nothing"),
                        ("block", "ReDisseminatedTx"),
                        ("support", "Accepted"),
                        ("support", "Rejected"),
                    ],
                    &["undone=1 applied=1 result=done", "resent "],
                ),
                "proposer" => (
                    &[("support", "Accepted"), ("tick", "SendCreatedBlock")],
                    &[" kind=approval rank="],
                ),
                "spender" => (
                    &[
                        ("utxos", "block_sequence: 5, output_index: 0, amount: 60 }"),
                        ("utxos", "block_sequence: 5, output_index: 1, amount: 30 }"),
                    ],
                    &["undone=1 applied=1 result=done"],
                ),
                "filled" => (
                    &[
                        ("tick", "SendParentRecoveryRequest"),
                        ("tick", "SendMempoolReplenishmentRequest"),
                        ("transaction", "Deferred"),
                        ("state", "Ok(InMempool)"),
                        ("state", "Ok(Unknown)"),
                        ("local transaction", "Held(Waiting)"),
                        ("tick", "RelayReleasedBlock"),
                        ("tick", "SendCreatedBlock"),
                    ],
                    &["change=evicted", "parent state=asked"],
                ),
                "faulty" => (
                    &[
                        ("stored block", "None"),
                        ("tick", "SendCreatedBlock"),
                        ("boot", "ResumedReady"),
                    ],
                    &["storage-error ", "slot-released "],
                ),
                "worn" => (
                    &[
                        ("boot", "Rejected(ControlPlaneUnreadable)"),
                        ("boot", "ResumedReady"),
                    ],
                    &["op=save ", "op=control-write ", "op=mark ", "op=read-mark "],
                ),
                other => panic!("{other}"),
            };
            for (kind, needle) in answers {
                let hit = |((_, event), answer): (&(u64, Event), &String)| {
                    event.kind() == *kind && answer.contains(needle)
                };
                assert!(
                    session.events.iter().zip(&run.answers).any(hit),
                    "{}: {kind} {needle}",
                    session.name
                );
            }
            for needle in told {
                assert!(
                    !ON || records.iter().any(|line| line.contains(needle)),
                    "{}: {needle}",
                    session.name
                );
            }
        }
        let mut all = KINDS;
        all.sort_unstable();
        assert_eq!(kinds, all);
    });
}

/// The paths that the answers show only together, so that they are checked
/// with the log off too.
#[test]
fn the_sessions_take_their_turns() {
    roomy(|| {
        // The phases a session goes through before its last restart.
        let phases = |name: &str| {
            let session = session(name);
            let run = session.run(SEED);
            let mut events = session.events.iter();
            let last = events.rposition(|(_, event)| matches!(event, Event::Boot));
            let mut phases: Vec<String> = run.answers[..last.expect("a restart")]
                .iter()
                .map(|answer| answer.rsplit(' ').next().expect("a phase").into())
                .collect();
            phases.dedup();
            phases
        };
        assert_eq!(phases("filled"), ["Collecting", "Ready"]);
        // Ready is lost with the corrupt slot, and comes again without a restart.
        assert_eq!(
            phases("faulty"),
            ["Collecting", "Ready", "Collecting", "Ready"]
        );
        // A switch: another block at the height of the head.
        for name in ["supporter", "spender"] {
            let session = session(name);
            let mut run = session.start(SEED);
            let (mut head, mut switches) = (None, 0);
            for (now, event) in &session.events[..session.receives] {
                run = run.step(*now, event);
                let new = run.node.is_ready().then(|| head_of(&run.node));
                if let (Some((s, old)), Some((t, new))) = (head, new) {
                    switches += u32::from(t <= s && old != new);
                }
                head = new;
            }
            assert!(switches > 0, "{name}");
        }
        // The approval of the proposer stands on its storage.
        let run = session("proposer").run(SEED);
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        assert!((0..run.node.storage.capacity()).any(|idx| {
            let read = run.node.storage.inner.read_block_into(idx, &mut buf);
            let view = Chain16::<LongStorage>::exact_view(&buf);
            read.is_ok()
                && view.is_some_and(|view| {
                    view.payload_type() == moonblokz_chain_types::PAYLOAD_TYPE_APPROVAL
                })
        }));
        // An eviction: fewer transactions are held than were taken in.
        let filled = session("filled");
        let run = filled.receive(SEED);
        let count = |kind: &str, texts: &[&str]| {
            let events = filled.events.iter().zip(&run.answers);
            events
                .filter(|((_, event), answer)| {
                    event.kind() == kind && texts.iter().any(|text| answer.contains(text))
                })
                .count()
        };
        let taken = count("transaction", &["AcceptedToMempool", "Deferred"]);
        assert!(count("state", &["Ok(InMempool)"]) < taken);
    });
}

/// Without any one of its faults a session runs differently: no fault is
/// listed that nothing meets.
#[test]
fn every_listed_fault_changes_the_run() {
    roomy(|| {
        for name in ["faulty", "worn"] {
            let session = session(name);
            for left_out in 0..session.faults.len() {
                let mut faults = session.faults.clone();
                let (fault, number) = faults.remove(left_out);
                let mut a = session.start(SEED);
                let mut b = Run::new(session.local, SEED, &faults);
                let mut differs = false;
                for (now, event) in &session.events {
                    a = a.step(*now, event);
                    b = b.step(*now, event);
                    differs |= match fault {
                        // These change no answer: a head stays without its mark,
                        // and a mark that was not read is written once more.
                        Fault::Fails(Op::Mark) => !a.stores_differ(&mut b).is_empty(),
                        Fault::Fails(Op::ReadMark) => {
                            a.node.storage.count(Op::Mark) != b.node.storage.count(Op::Mark)
                        }
                        _ => a.answers.last() != b.answers.last(),
                    };
                }
                assert!(differs, "{name}: fault {left_out}, access {number}");
            }
        }
    });
}

// --- Another seed ---------------------------------------------------------------

/// What a random choice may change in a node that only receives.
const CHOICES: [&str; 7] = [
    "support_dedupe",
    "mempool",
    "redissemination",
    "replenishment_at",
    "replenishment_jitter",
    "exchange",
    "recent_answers",
];

/// While a node only receives, another seed changes nothing but the five
/// choices: chain, balances, votes and storage are the same.
#[test]
fn another_seed_leaves_the_chain_alone() {
    roomy(|| {
        for name in ["supporter", "spender", "filled"] {
            let session = session(name);
            for seed in 8..14 {
                let (mut a, mut b) = (session.start(SEED), session.start(seed));
                for (now, event) in &session.events[..session.receives] {
                    a = a.step(*now, event);
                    b = b.step(*now, event);
                    let mut found = a.differs(&b);
                    assert!(found.contains(&"mempool"), "the seed arrives");
                    found.retain(|field| !CHOICES.contains(field));
                    assert_eq!(found, [""; 0], "{name}, seed {seed}, {}", event.kind());
                }
                assert_eq!(a.stores_differ(&mut b), [""; 0], "{name}, seed {seed}");
            }
        }
    });
}

/// Each of the five choices comes out differently under some other seed.
#[test]
fn every_choice_depends_on_the_seed() {
    roomy(|| {
        // The answers to one kind of event; the wake-up time is not the choice.
        let picks = |name: &str, kind: &str, seed: u64| -> Vec<String> {
            let session = session(name);
            let run = session.receive(seed);
            let answers = session.events.iter().zip(run.answers);
            answers
                .filter(|((_, event), _)| event.kind() == kind)
                .map(|(_, answer)| {
                    let next = answer.rfind(" at ").or(answer.rfind(" idle"));
                    answer[..next.unwrap_or(answer.len())].into()
                })
                .collect()
        };
        for (what, name, kind) in [
            ("eviction (FR33)", "filled", "state"),
            ("the transaction sent again (FR13)", "supporter", "block"),
            ("the exchange (FR43)", "supporter", "request"),
        ] {
            let usual = picks(name, kind, SEED);
            let other = (8..40).any(|seed| picks(name, kind, seed) != usual);
            assert!(other, "{what}");
        }
        let start = |seed| session("filled").start(seed).node;
        let (a, b) = (start(SEED), start(8));
        assert!(a.support_dedupe != b.support_dedupe, "the salt (FR26)");
        // Block #0 makes the node Ready; the first request waits the jitter.
        let due = |seed| {
            let supporter = session("supporter");
            let run = supporter.start(seed).all(&supporter.events[..3]);
            assert!(run.node.is_ready());
            run.node.replenishment_at
        };
        assert!(
            (8..40).any(|seed| due(seed) != due(SEED)),
            "the time (FR46)"
        );
    });
}

/// A node that creates a block after an eviction creates another one under
/// another seed, and a peer takes either.
#[test]
fn another_seed_can_make_another_valid_block() {
    roomy(|| {
        let filled = session("filled");
        let sent = filled
            .events
            .iter()
            .position(|(_, event)| matches!(event, Event::StoredBlock))
            .expect("a block is sent");
        let made = |seed| {
            let node = filled.start(seed).all(&filled.events[..sent]).node;
            active_block_at(&node, 6)
        };
        let usual = made(SEED);
        let other = (8..60)
            .map(made)
            .find(|block| block.view().hash() != usual.view().hash())
            .expect("a seed with another block");
        for block in [&usual, &other] {
            assert_eq!(block.view().creator(), 1);
            // Node #3 heard the same from the radio, node #1's own transaction
            // included, and ticked as often; pacing may hold the block a while.
            let (heard, rest) = filled.events[..sent].split_at(filled.receives);
            let mut peer = Run::new(3, SEED, &Vec::new()).all(heard);
            for (now, event) in rest {
                let event = match event {
                    Event::LocalTransaction(own) => Event::Transaction(own.clone()),
                    other => other.clone(),
                };
                peer = peer.step(*now, &event);
            }
            let now = filled.events[sent].0;
            let bytes = block.serialized_bytes().to_vec();
            let peer = peer
                .step(now, &Event::Block(bytes))
                .step(now + INTERVAL, &Event::Tick);
            assert_eq!(head_of(&peer.node), (6, block.view().hash()));
        }
    });
}

// --- The fixed result (FR63) -----------------------------------------------------

/// The digest of every answer of the sessions and of what they store. Two runs
/// in one build cannot show that the node behaves as it did yesterday; this
/// constant does, over versions of the dependencies, with the log on and off,
/// and before and after a move of the sources (DEC-658). For the 2015 B tier,
/// the only one whose tests run.
const DIGEST: &str = if cfg!(feature = "schnorr") {
    "d4f168058da8173ea96434e4123eff579d1e0cfa3d69471547d4d2b4c3802dac"
} else if cfg!(feature = "bls-min-sig") {
    "cfb6b93846cd820916746b1bf2e47a94dfb346bbaa23cb5d0cdb56d5144a3e72"
} else {
    "7b3b4d4bf70186d07bd7cb7c180c2cac3a6873b9bbc2db25a755a018d8b8badd"
};

#[test]
fn the_sessions_end_as_they_always_did() {
    roomy(|| {
        let hex = |bytes: &[u8]| -> String {
            let digest = calculate_hash(bytes);
            digest
                .iter()
                .map(|byte| std::format!("{byte:02x}"))
                .collect()
        };
        let (mut all, mut each) = (Vec::new(), String::new());
        for session in sessions() {
            // The recorder follows the node, so the events can change as well.
            let mut events = Vec::new();
            for (now, event) in &session.events {
                events.extend_from_slice(std::format!("{now} {event:?}\n").as_bytes());
            }
            let result = result_of(session);
            let (events, answers) = (&hex(&events)[..8], &hex(&result)[..8]);
            each += &std::format!("\n{}: events {events}, result {answers}", session.name);
            all.extend_from_slice(&result);
        }
        assert_eq!(
            hex(&all),
            DIGEST,
            "the node answers or stores something else than before. The parts, to \
             compare with those of an earlier commit (put a wrong `DIGEST` there):\
             {each}\n\
             If a story changes this on purpose (a renamed outcome counts), put the \
             left value into `DIGEST`, for each of the three schemes, and write the \
             reason into its Completion Notes. Otherwise find the change."
        );
    });
}

// --- The comparison finds what differs --------------------------------------------

/// Each field is compared, and named: a field taken from a node with another
/// history is found, and nothing else is.
#[test]
fn a_difference_in_any_field_is_named() {
    roomy(|| {
        let run = |seed| session("supporter").receive(seed).node;
        let (a, mut b) = (run(SEED), run(SEED));
        // The faulty session, up to the read that meets the corrupt slot.
        let faulty = session("faulty");
        let mut other = faulty.start(8);
        for (now, event) in &faulty.events {
            other = other.step(*now, event);
            if matches!(event, Event::StoredBlock) {
                break;
            }
        }
        let mut other = other.node;
        // What the two histories have in common.
        other.node_zero_public_key[0] ^= 1;
        other.lifecycle_phase = LifecyclePhase::Collecting;
        other.restart_refused ^= true;
        other.grace_marker ^= 1;
        other.last_emit_ms ^= 1;
        other.active_open_run ^= 1;
        other.grace_state = match a.grace_state {
            GraceState::Armed => GraceState::Unarmed,
            GraceState::Unarmed => GraceState::Armed,
        };
        other.run_obligation = Some(TailObligation::ChainConfig);
        other.run_obligation_tip ^= 1;
        other.next_obligation = Some(TailObligation::ChainConfig);
        other.tentative_config_block_idx ^= 1;
        other.snake_chain_tail_idx ^= 1;
        other.active_branch_value ^= 1;
        other.circulating_currency ^= 1;
        other
            .active_set
            .invalidate(crate::logging::cause("another"));
        other.non_conflict.raise_floor(u32::MAX);
        assert!(other.approval.open(6, &[9; HASH_SIZE], &[1]));
        other.reentry_due ^= true;
        other.reentry_cause = crate::logging::cause("another");
        other.stalled.changes_to((9, 9));
        let why = crate::logging::cause("another");
        if let Some(why) = why.get() {
            other.creation_told.changes_to(("another", "another", why));
        }
        other.approval_told.changes_to(9);
        other.support_off_told.changes_to(());
        other.grace_told.changes_to(9);
        other.twins_told.is_new(9);
        other.parent_told.changes_to(());
        other.check_fault.fail(why);
        other.reevaluation_due ^= true;
        let same_key = |_: &Crypto, _: &Crypto| true;
        assert_eq!(field_differences(&a, &b, same_key), [""; 0]);
        let mut equal = Vec::new();
        macro_rules! swapped {
            ($($field:ident)*) => {$(
                core::mem::swap(&mut b.$field, &mut other.$field);
                match field_differences(&a, &b, same_key)[..] {
                    [] => equal.push(stringify!($field)),
                    [name] => assert_eq!(name, stringify!($field)),
                    ref more => panic!("{more:?}"),
                }
                core::mem::swap(&mut b.$field, &mut other.$field);
            )*};
        }
        every_field!(swapped);
        // What the feature `logging` alone fills.
        let told = [
            "reentry_cause",
            "stalled",
            "creation_told",
            "approval_told",
            "support_off_told",
            "grace_told",
            "twins_told",
            "parent_told",
            "check_fault",
        ];
        assert_eq!(equal, if ON { &[][..] } else { &told[..] });
        assert_eq!(field_differences(&a, &b, |_, _| false), ["crypto"]);
        // The configuration: none, tentative, locked, and locked with another
        // content.
        let crypto = test_crypto();
        let configs = [(0, 16), (1, 16), (2, 16), (2, 6)].map(|(state, w)| {
            let mut node = session("supporter").start(SEED).node;
            let mut content = window_config_builder(w);
            let content = content.build_signed(&crypto);
            let loaded = match state {
                0 => Ok(()),
                1 => node.chain_config.load_tentative(content),
                _ => node.chain_config.load_durable(content),
            };
            assert!(loaded.is_ok());
            node
        });
        for (at, a) in configs.iter().enumerate() {
            for (other, b) in configs.iter().enumerate() {
                let found = field_differences(a, b, same_key);
                assert_eq!(found, ["chain_config"][usize::from(at == other)..]);
            }
        }
    });
}

/// The key, the node number and what the storage met count too.
#[test]
fn a_difference_in_the_run_is_named() {
    roomy(|| {
        let run = |local| Run::new(local, SEED, &Vec::new());
        let a = run(3);
        assert_eq!(a.differs(&run(3)), [""; 0]);
        assert_eq!(a.differs(&run(4)), ["crypto", "local_node_id", "mempool"]);
        let b = run(3);
        b.node.storage.count(Op::Save).set(1);
        assert_eq!(a.differs(&b), ["number of accesses"]);
        let b = run(3);
        b.node.storage.corrupt.borrow_mut().push(9);
        assert_eq!(a.differs(&b), ["corrupt slots"]);
        let (mut a, mut b) = (run(3).node, run(4).node);
        assert_eq!(
            differences(&mut a, &mut b, |_, _| true),
            ["control data", "local_node_id", "mempool"]
        );
    });
}

/// A listed fault hits the read of its number; a corrupt slot stays so until
/// it is written again.
#[test]
fn a_listed_fault_hits_its_read() {
    roomy(|| {
        let faults = std::vec![(Fault::Fails(Op::Read), 1), (Fault::Corrupt, 2)];
        let mut storage = Run::new(3, SEED, &faults).node.storage;
        let (_, _, blocks) = support_chain(3);
        for idx in [0, 1] {
            assert!(storage.save_block(idx, &blocks[2], false).is_ok());
        }
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let mut read = |storage: &ListedFaults, idx| storage.read_block_into(idx, &mut buf);
        assert!(read(&storage, 0).is_ok());
        assert!(matches!(
            read(&storage, 0),
            Err(StorageError::BackendIo { .. })
        ));
        for _ in 0..2 {
            assert!(matches!(
                read(&storage, 0),
                Err(StorageError::IntegrityFailure)
            ));
        }
        assert!(read(&storage, 1).is_ok());
        assert!(storage.save_block(0, &blocks[2], false).is_ok());
        assert!(read(&storage, 0).is_ok());
    });
}

/// Each part of the storage is compared, and named.
#[test]
fn a_difference_in_the_storage_is_named() {
    roomy(|| {
        let store = || {
            let run = session("supporter").receive(SEED);
            run.node.storage.inner
        };
        let (_, _, blocks) = support_chain(3);
        let check = |change: fn(&mut LongStorage, &[Block; 6]), expected: &[&str]| {
            let (mut a, mut b) = (store(), store());
            change(&mut b, &blocks);
            assert_eq!(storage_differences(&mut a, &mut b), expected);
        };
        check(|_, _| {}, &[]);
        // An empty slot now holds a block; a held one's flag changes.
        check(
            |store, blocks| assert!(store.save_block(20, &blocks[2], false).is_ok()),
            &["slots"],
        );
        check(
            |store, _| {
                let mut buf = [0u8; MAX_BLOCK_SIZE];
                // Slot 0 holds block #1, whose head mark goes with the save.
                let flag = store.read_block_into(0, &mut buf).ok().expect("held");
                let view = Chain16::<LongStorage>::exact_view(&buf).expect("a block");
                let block = Block::from_bytes(view.serialized_bytes())
                    .ok()
                    .expect("copy");
                assert!(store.save_block(0, &block, !flag).is_ok());
                assert!(store.mark_block(0).is_ok());
            },
            &["slots"],
        );
        check(
            |store, blocks| {
                assert!(store.save_block(20, &blocks[2], false).is_ok());
                assert!(store.mark_block(20).is_ok());
            },
            &["slots", "marks"],
        );
        // These nodes have locked their configuration; a new one has none.
        let new = || Run::new(3, SEED, &Vec::new()).node.storage.inner;
        let (mut a, mut b) = (new(), new());
        assert_eq!(storage_differences(&mut a, &mut b), [""; 0]);
        assert!(b.set_chain_configuration(&blocks[1]).is_ok());
        assert_eq!(storage_differences(&mut a, &mut b), ["control data"]);
    });
}

// --- Many nodes in one process (FR62) --------------------------------------------

/// The seven sessions side by side in one thread, one event of each in turn,
/// answer as each does alone.
#[test]
fn nodes_in_one_thread_do_not_disturb_each_other() {
    roomy(|| {
        let mut runs: Vec<_> = sessions().iter().map(|s| Some(s.start(SEED))).collect();
        let longest = sessions().iter().map(|s| s.events.len()).max();
        for at in 0..longest.expect("sessions") {
            for (run, session) in runs.iter_mut().zip(sessions()) {
                if let Some((now, event)) = session.events.get(at) {
                    *run = run.take().map(|run| run.step(*now, event));
                }
            }
        }
        for (run, session) in runs.iter().zip(sessions()) {
            let (run, alone) = (run.as_ref().expect("runs"), session.run(SEED));
            assert_eq!(run.answers, alone.answers, "{}", session.name);
            assert_eq!(run.differs(&alone), [""; 0], "{}", session.name);
        }
    });
}

/// So do nodes in threads of their own, all running at the same time.
#[test]
fn nodes_in_threads_of_their_own_do_not_disturb_each_other() {
    roomy(|| {
        let together = std::sync::Barrier::new(sessions().len());
        let answers = |session: &Session| {
            together.wait();
            session.run(SEED).answers
        };
        let all: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = sessions()
                .iter()
                .map(|session| {
                    std::thread::Builder::new()
                        .stack_size(64 << 20)
                        .spawn_scoped(scope, || answers(session))
                        .expect("a thread")
                })
                .collect();
            let ended = threads.into_iter().map(|thread| thread.join());
            ended.map(|answers| answers.expect("ends")).collect()
        });
        for (answers, session) in all.iter().zip(sessions()) {
            assert_eq!(*answers, session.run(SEED).answers, "{}", session.name);
        }
    });
}

/// A node borrows a storage that is a local variable: it is built, used and
/// dropped, and the next one over the same storage goes on from there. Nothing
/// has to live as long as the program.
#[test]
fn a_node_needs_nothing_static() {
    roomy(|| {
        let mut storage = local_storage(0);
        let head = {
            let mut node: Chain16<&mut _> = local_node(0, &mut storage);
            node.initialize_from_storage(0);
            let founded = node.process_genesis(CURRENCY, &genesis_config());
            assert!(founded.is_ok());
            head_of(&node)
        };
        let mut node: Chain16<&mut _> = local_node(0, &mut storage);
        assert_eq!(node.initialize_from_storage(1).0, InitOutcome::ResumedReady);
        assert_eq!(head_of(&node), head);
    });
}
