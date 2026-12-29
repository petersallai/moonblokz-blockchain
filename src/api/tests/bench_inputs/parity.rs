//! The `parity` variant of the bench inputs (Story 11.5): sessions chosen for
//! the answers they reach, not for their times. The board, the computer and
//! the emulated 32-bit processor play them, and every answer must be the same.
//! The recorded sessions of `rerun.rs` are their source; the ones here add the
//! answers those do not reach, and amounts that need more than 32 bits.

use super::super::creation::INTERVAL;
use super::super::intake::transfer_by;
use super::super::rerun::{
    Event, Recorder, Session, filled_with, genesis_config, spender, supporter,
};
use super::*;

/// A supply that needs 43 bits: a value cut to 32 bits shows.
const LARGE: u64 = 5_000_000_000_000;

/// Transactions sent to a mempool of 128.
const CROWD: usize = 140;

fn bytes(tx: &NodeTransfer) -> Vec<u8> {
    tx.as_bytes().to_vec()
}

fn new(name: &'static str, local: u32) -> Recorder {
    Recorder::new(name, local, Vec::new())
}

/// Node #0 founds a chain with a large supply, registers node #1 and sends it
/// more than 2^32.
fn wealthy() -> Session {
    let registration = registration_tx(1, 0, 1, NODE_ONE_KEY);
    let gift = transfer_by(0, 1, 1, LARGE / 5, 1, TEST_TRANSFER_FEE, 1, 0);
    let mut to = new("wealthy", 0)
        .then(5, Event::Genesis(LARGE, genesis_config()))
        .then(1, Event::LocalTransaction(registration.as_bytes().to_vec()))
        .until_a_block()
        .then(1, Event::LocalTransaction(bytes(&gift)))
        .until_a_block();
    for id in 0..2 {
        to = to.then(0, Event::Balance(id));
    }
    to.restarted()
}

/// Node #3 on no chain: nothing is served, and a restart with a lone block
/// goes on collecting.
fn stranger() -> Session {
    let tx = bytes(&pay(10, TEST_TRANSFER_FEE, 1));
    let head = support_chain(3).2;
    new("stranger", 3)
        .then(1, Event::Transaction(tx.clone()))
        .then(1, Event::LocalTransaction(tx.clone()))
        .then(1, Event::Request(1, Vec::new()))
        .then(1, Event::State(tx))
        .then(0, Event::Balance(0))
        .then(0, Event::BySequence(0))
        .then(0, Event::Utxos(node_zero_key()))
        .block(1, &head[5])
        .then(1, Event::Boot)
        .then(1, Event::Tick)
        .session
}

/// Node #3 on the support chain, #1 before #0.
fn follows(name: &'static str, blocks: &[Block; 6]) -> Recorder {
    genesis_order(blocks).fold(new(name, 3), |to, block| to.block(INTERVAL, block))
}

/// Node #3 meets what it refuses or knows already, and supports a deviation at
/// once, because the grace period of its creator is over.
fn critic() -> Session {
    let (g, _, blocks) = support_chain(3);
    let far = node_transfer_block(5 + TEST_W, 3, 4 + TEST_W, 7);
    let mut forged = blocks[4].serialized_bytes().to_vec();
    *forged.last_mut().expect("a signature") ^= 1;
    let confirmed = bytes_of_a_transfer(&blocks);
    let tx = pay(10, TEST_TRANSFER_FEE, 1);
    follows("critic", &blocks)
        .block(1, &blocks[5])
        .block(1, &far)
        .then(1, Event::Block(forged))
        .then(0, Event::Balance(99))
        .then(0, Event::BySequence(77))
        .then(0, Event::State(confirmed.clone()))
        .then(1, Event::Transaction(confirmed.clone()))
        .then(1, Event::LocalTransaction(confirmed))
        .then(1, Event::Transaction(bytes(&tx)))
        .then(1, Event::Transaction(bytes(&tx)))
        .then(1, Event::LocalTransaction(bytes(&tx)))
        .then(1, Event::Transaction(bytes(&far_transfer())))
        .then(1, Event::LocalTransaction(bytes(&far_transfer())))
        .block(4 * INTERVAL, &deviation_after(&g, &blocks[5], 5, 1))
        .restarted()
}

/// The first transaction of the chain that is a transfer.
fn bytes_of_a_transfer(blocks: &[Block]) -> Vec<u8> {
    let transactions = blocks.iter().rev().filter_map(|block| {
        let all = block.view().transactions()?;
        let first = all.iter().next()?.as_bytes().to_vec();
        Some(first)
    });
    transactions.into_iter().next().expect("a transaction")
}

/// Node #3 is asked for a payment from an output that is spent.
fn late_spender() -> Session {
    let (g, mint) = faulty_utxo_genesis();
    let inputs = [(4, 0, 60 + CX_FEE)];
    let spend = utxo_tx(5, &inputs, None, &[Err((1, 60))]);
    let again = utxo_tx(5, &inputs, None, &[Err((0, 60))]);
    let spent = by_top(
        &g,
        &complex_tx_block(5, mint.view().hash(), 0, 0, &[&spend]),
    );
    let mut to = new("late spender", 3);
    for sequence in 0..=4 {
        to = to.block(INTERVAL, &active_block_at(&g, sequence));
    }
    to.block(INTERVAL, &spent)
        .then(1, Event::LocalTransaction(again.as_bytes().to_vec()))
        .then(1, Event::Transaction(again.as_bytes().to_vec()))
        .restarted()
}

/// Node #3 has a deviation that comes too soon, and supports it when the grace
/// period of its creator is over.
fn patient() -> Session {
    let (g, _, blocks) = support_chain(3);
    let tx = pay(10, TEST_TRANSFER_FEE, 1);
    let mut to = follows("patient", &blocks)
        .then(1, Event::Transaction(bytes(&tx)))
        .block(1, &deviation_after(&g, &blocks[5], 5, 1));
    for _ in 0..12 {
        to = to.then(INTERVAL / 6, Event::Tick);
    }
    to.restarted()
}

/// Node #1 with more transactions than its mempool takes. When it is full, a
/// transaction of another node that has to wait is refused: it is the first
/// one that would have to go.
fn crowded() -> Session {
    let mut to = filled_with::<CROWD>("crowded", Vec::new());
    for k in 0..24 {
        let tx = pay(1_000 + k, TEST_TRANSFER_FEE, 1_000 + k);
        to = to.then(1, Event::Transaction(bytes(&tx)));
    }
    let waiting = transfer_by(0, 1, 1, 5, 5, TEST_TRANSFER_FEE, 9, 0);
    to.then(1, Event::LocalTransaction(bytes(&waiting)))
        .restarted()
}

/// The sessions as records. A CLOCK stands before each change of the time; a
/// restart ends the clock session, so the time is counted from it again.
fn generate() -> Inputs {
    let sessions = [
        wealthy(),
        supporter(),
        spender(),
        late_spender(),
        critic(),
        patient(),
        stranger(),
        crowded(),
    ];
    let mut inputs = Inputs::default();
    for session in &sessions {
        inputs.identity_of(session.local, [key_of(session.local); PRIVATE_KEY_SIZE]);
        inputs.mark(session.name);
        let (mut start, mut offset) = (0, None);
        for (at, (now, event)) in session.events.iter().enumerate() {
            if matches!(event, Event::Boot) {
                let kind = if at == 0 { KIND_ERASE } else { KIND_RESTART };
                inputs.push(kind, 0, &[]);
                (start, offset) = (*now, None);
                continue;
            }
            if offset != Some(now - start) {
                offset = Some(now - start);
                inputs.clock(now - start);
            }
            let (kind, payload) = match event {
                Event::Boot => unreachable!("above"),
                Event::Genesis(currency, config) => (
                    KIND_GENESIS,
                    [&currency.to_le_bytes(), &config[..]].concat(),
                ),
                Event::Block(bytes) => (KIND_BLOCK, bytes.clone()),
                Event::Transaction(tx) => (KIND_TX, tx.clone()),
                Event::LocalTransaction(tx) => (KIND_LOCAL_TX, tx.clone()),
                Event::Support(body) => (KIND_SUPPORT, body.clone()),
                Event::Request(requester, held) => {
                    let words = [requester].into_iter().chain(held);
                    (
                        KIND_REQUEST,
                        words.flat_map(|word| word.to_le_bytes()).collect(),
                    )
                }
                Event::Tick => (KIND_TICK, Vec::new()),
                Event::StoredBlock => (KIND_STORED, Vec::new()),
                Event::State(tx) => (KIND_STATE, tx.clone()),
                Event::Balance(id) => (KIND_BALANCE, id.to_le_bytes().to_vec()),
                Event::Utxos(address) => (KIND_UTXOS, address.to_vec()),
                Event::ByHash(hash) => (KIND_BY_HASH, hash.to_vec()),
                Event::BySequence(sequence) => (KIND_BY_SEQUENCE, sequence.to_le_bytes().to_vec()),
            };
            inputs.push(kind, 0, &payload);
        }
    }
    with_reads(inputs, BENCH_SEED)
}

/// Writes the variant into `dir`. It has no `next` column: the digest of an
/// answer covers its `NextCall`.
pub(super) fn write(dir: &std::path::Path) {
    let dir = dir.to_path_buf();
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            let inputs = generate();
            write_inputs(&dir, &inputs, &self_check(&inputs, BENCH_SEED, false));
        })
        .expect("a thread")
        .join()
        .expect("the variant generates");
}

/// Every answer the variant is for is reached, on the production mempool. Not
/// among them: `Unstorable` and the answers `Unreadable`, which need a fault of
/// the storage or a full table, and the refusals of a restart or a genesis.
#[test]
fn the_variant_reaches_its_answers() {
    roomy(|| {
        let inputs = generate();
        let mut replay = Replay::new(BENCH_SEED, false);
        let (mut reached, mut switched, mut codes) = (Vec::new(), Vec::new(), Vec::new());
        let head = |replay: &Replay| {
            let node = replay.node.as_ref()?;
            let head = node.blocks.get(node.active_chain_head_idx)?;
            Some((head.sequence(), *head.hash()))
        };
        for (at, record) in inputs.records.iter().enumerate() {
            let before = head(&replay);
            codes.push(replay.step(at, record));
            if codes[at].is_some() {
                reached.push((record.kind, replay.answer.clone()));
            }
            if let (KIND_BLOCK, Some(old), Some(new)) = (record.kind, before, head(&replay))
                && old.0 == new.0
                && old.1 != new.1
            {
                switched.push(replay.label.clone());
            }
        }
        // Of the crowd, the mempool of 128 has evicted some, and says so.
        let mut crowd = inputs.records.iter().zip(&codes);
        crowd.find(|(record, _)| record.payload == b"crowded");
        let states: Vec<u8> = crowd
            .take_while(|(record, _)| record.kind != KIND_LOCAL_TX)
            .filter(|(record, _)| record.kind == KIND_STATE)
            .map(|(_, code)| code.expect("a state"))
            .collect();
        let of = |code| states.iter().filter(|state| **state == code).count();
        const { assert!(CROWD > 128) };
        assert_eq!((of(3), of(2)), (128, CROWD - 128));
        // A chain switch between two deviations, and one that takes back a
        // spent output. How many there are depends on the hashes.
        switched.dedup();
        assert_eq!(switched, ["supporter", "spender"]);
        let has = |kind: u8, start: &str| {
            let hit = |(of, answer): &(u8, String)| *of == kind && answer.starts_with(start);
            reached.iter().any(hit)
        };
        let expected: [(u8, &[&str]); 16] = [
            (KIND_GENESIS, &["Genesis"]),
            (KIND_ERASE, &["StartedCollecting"]),
            (KIND_RESTART, &["ResumedReady", "ResumedCollecting"]),
            (
                KIND_BLOCK,
                &[
                    "DuplicateKnown",
                    "AcceptedSilently",
                    "AcceptedAndSendSupport",
                    "AcceptedAndSendReDisseminatedTx",
                    "Rejected(OutOfWindow)",
                    "Rejected(InvalidEvidence)",
                    "Deferred",
                ],
            ),
            (
                KIND_TX,
                &[
                    "NotReady",
                    "AcceptedToMempool",
                    "AlreadyConfirmed",
                    "DuplicateInMempool",
                    "Deferred",
                    "Rejected",
                ],
            ),
            (
                KIND_LOCAL_TX,
                &[
                    "Created",
                    "Held(Waiting)",
                    "Rejected(NotReady)",
                    "Rejected(AlreadyConfirmed)",
                    "Rejected(DuplicateInMempool)",
                    "Rejected(OutputUnavailable)",
                    "Rejected(Invalid)",
                    "Rejected(MempoolFull)",
                ],
            ),
            (KIND_SUPPORT, &["Accepted", "Rejected"]),
            (KIND_REQUEST, &["NotReady", "Nothing", "SendTransaction"]),
            (
                KIND_TICK,
                &[
                    "Idle",
                    "RelayReleasedBlock",
                    "SendCreatedBlock",
                    "SendSupport",
                    "SendParentRecoveryRequest",
                    "SendMempoolReplenishmentRequest",
                ],
            ),
            (KIND_STORED, &["Some"]),
            (
                KIND_STATE,
                &[
                    "Err(NotReady)",
                    "Ok(Unknown)",
                    "Ok(InMempool)",
                    "Ok(Confirmed",
                ],
            ),
            (KIND_BALANCE, &["Err(NotReady)", "Err(UnknownNode)", "Ok("]),
            (KIND_UTXOS, &["Err(NotReady)", "Ok(()) [AddressUtxo"]),
            (KIND_BY_HASH, &["Ok("]),
            (
                KIND_BY_SEQUENCE,
                &["Err(NotReady)", "Err(NotAvailable)", "Ok("],
            ),
            (KIND_MARK, &[]),
        ];
        let missing: Vec<_> = expected
            .iter()
            .flat_map(|(kind, all)| all.iter().map(move |start| (*kind, *start)))
            .filter(|(kind, start)| !has(*kind, start))
            .collect();
        assert!(missing.is_empty(), "not reached: {missing:x?}");
        // The replay on the production profile is held to these codes.
        for (record, code) in inputs.records.iter().zip(&codes) {
            assert_eq!(record.expect, code.unwrap_or(0));
        }
        // A balance above 2^32, of a node that got it in one transfer.
        let node_one = std::format!("{:?}", LARGE / 5);
        const { assert!(LARGE / 5 > 1 << 32) };
        let balances = reached.iter().filter(|(kind, _)| *kind == KIND_BALANCE);
        let mut large = balances.filter(|(_, answer)| answer.contains(&node_one));
        assert!(large.next().is_some(), "{node_one}");
    });
}

/// The reads stand at the end of every session.
#[test]
fn every_session_ends_with_reads() {
    roomy(|| {
        let mut inputs = Inputs::default();
        inputs.identity();
        let (_, blocks) = super::super::evidence::w8_long_segment();
        evidence_session(&mut inputs, "E3", &blocks[..=W8_DEVIATION + 1], 13);
        inputs.restart("E3 restart");
        inputs.erase("empty erase");
        let inputs = with_reads(inputs, main_seed());
        self_check(&inputs, main_seed(), false);
        let kinds: Vec<u8> = inputs.records.iter().map(|record| record.kind).collect();
        let of = |kind| kinds.iter().filter(|of| **of == kind).count();
        assert_eq!((of(KIND_BY_HASH), of(KIND_STATE)), (3, 3));
        for (at, kind) in kinds.iter().enumerate().skip(2) {
            if matches!(*kind, KIND_RESTART | KIND_ERASE) && at > 3 {
                assert_eq!(kinds[at - 2..at], [KIND_STATE, KIND_MARK]);
            }
        }
        assert_eq!(kinds.last(), Some(&KIND_STATE));
    });
}
