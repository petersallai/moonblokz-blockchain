//! Story 8.3 — FR45 ordinary transactional block creation: the creation root
//! and its gates, the triggers and the one `NextCall` rule, the greedy fill,
//! the header, the creation admission and the created-block outcome
//! (DEC-405, DEC-406, DEC-443..451).

use super::intake::transfer_by;
use super::mempool_drive::{hash_of, in_pool, is_deferred, submit};
use super::*;
use crate::creator::admitted;

type O = ReceiveTransactionOutcome;
const F: u32 = TEST_TRANSFER_FEE;
/// ID 1's code-baked default (DEC-411): trigger (b)'s interval.
pub(super) const INTERVAL: u64 = 900_000;

// --- Fixtures ------------------------------------------------------------------

/// Node #0's transfer of `amount` to node #1 at `fee`, anchored at the support
/// chain's head #5 and voting for node #1 (DEC-190).
pub(super) fn pay(amount: u64, fee: u32, comment: u64) -> NodeTransfer {
    transfer_by(0, 1, 1, amount, 5, fee, 1, comment)
}

/// Node #1's transfer of `amount` to node #0 at `fee`, anchored at #5.
fn repay(amount: u64, fee: u32, comment: u64) -> NodeTransfer {
    transfer_by(1, key_of(1), 0, amount, 5, fee, 0, comment)
}

/// The support chain (`support_chain`) with the local node `local` and
/// ID 20 at `percent`: at its head #5 node #1 is the creator-order top and
/// node #5 the second (equal votes, the higher id).
pub(super) fn creator_chain(local: u32, percent: u8) -> (SupportChain, SupportChain, [Block; 6]) {
    creator_chain_on(local, local_storage(local), percent)
}

pub(super) fn creator_chain_on<S: StorageTrait>(
    local: u32,
    storage: S,
    percent: u8,
) -> (SupportChain, Chain16<S>, [Block; 6]) {
    let (mut g, mut l, blocks) = support_chain_on(local, storage, TEST_W, |c| {
        c.add_literal(parameter::BLOCK_FILL_THRESHOLD_PERCENT, &[percent])
            .ok()
            .expect("a one-byte literal is well-formed");
    });
    park_clock(&mut g);
    park_clock(&mut l);
    (g, l, blocks)
}

/// The creation tests' clock (Story 8.4): the head accepted at 0, and the
/// FR46 replenishment request scheduled at [`PARKED`] — a future instant the
/// end-of-root rule keeps while the content is below the threshold — so the
/// returned `NextCall` shows the creation term. Replenishment has its own
/// tests (`schedule`).
pub(super) fn park_clock<S: StorageTrait>(bc: &mut Chain16<S>) {
    bc.t_accept = 0;
    bc.replenishment_at = PARKED;
}

/// The parked replenishment instant ([`park_clock`]).
pub(super) const PARKED: u64 = u64::MAX - 1;

/// [`creator_chain`] at ID 20's default (80 %): one or two transfers never
/// reach it, so creation waits for trigger (b).
pub(super) fn creator(local: u32) -> SupportChain {
    creator_chain(local, 80).1
}

/// The ID 20 percentage that two transfers reach and one does not, against
/// the code-baked 2015 B limit.
pub(super) fn two_transfer_percent() -> u8 {
    let two = 2 + 2 * NODE_TRANSFER_SIZE;
    let percent = (two * 100 / 2015) as u8;
    assert!(2 + NODE_TRANSFER_SIZE < usize::from(percent) * 2015 / 100);
    percent
}

pub(super) fn submit_at<S: StorageTrait>(
    bc: &mut Chain16<S>,
    bytes: &[u8],
    now: u64,
) -> (O, NextCall) {
    let tx = TransactionView::from_bytes(bytes).expect("a transaction");
    bc.receive_transaction(tx, now)
}

/// The returned instant; `None` for `Idle` and for the parked replenishment
/// request ([`park_clock`]).
pub(super) fn at(next: NextCall) -> Option<u64> {
    match next {
        NextCall::At(at) if at != PARKED => Some(at),
        NextCall::At(_) | NextCall::Idle => None,
    }
}

/// The block `on_tick(now)` created, read through the accessor, and the
/// returned call; `None` for any other outcome.
pub(super) fn tick<S: StorageTrait, const SN: u32, const MB: usize>(
    bc: &mut ChainCap<S, SN, MB>,
    now: u64,
) -> (Option<Block>, NextCall) {
    let (outcome, next) = bc.on_tick(now);
    assert_head_marked(bc);
    let block = match outcome {
        TickOutcome::SendCreatedBlock(created) => {
            let mut buf = [0u8; MAX_BLOCK_SIZE];
            let view = bc.stored_block(&created, &mut buf).expect("readable");
            Some(
                Block::from_bytes(view.serialized_bytes())
                    .ok()
                    .expect("a block"),
            )
        }
        _ => None,
    };
    (block, next)
}

/// Accepted with no FR13 addendum. Exactly `AcceptedSilently`: under a due
/// support FR13 does not run (DEC-378), so that outcome would hide it.
fn silent(outcome: &ReceiveBlockOutcome) -> bool {
    *outcome == ReceiveBlockOutcome::AcceptedSilently
}

/// The transactions of `block`, as bytes, in order.
fn txs_of(block: &Block) -> std::vec::Vec<std::vec::Vec<u8>> {
    block
        .view()
        .transactions()
        .expect("a transaction block")
        .iter()
        .map(|tx| tx.as_bytes().to_vec())
        .collect()
}

/// The derived state a fill must leave as it found it, and a peer's
/// acceptance must reach.
fn same_state<S: StorageTrait, T: StorageTrait>(a: &Chain16<S>, b: &Chain16<T>) -> bool {
    a.node_info == b.node_info
        && a.vote_engine == b.vote_engine
        && a.circulating_currency == b.circulating_currency
        && a.active_branch_value == b.active_branch_value
        && a.active_open_run == b.active_open_run
        && head_of(a) == head_of(b)
        && a.blocks.get(a.snake_chain_tail_idx).map(|e| *e.hash())
            == b.blocks.get(b.snake_chain_tail_idx).map(|e| *e.hash())
}

// --- AC1: the creation root and its gates -----------------------------------------

/// AC1 (DEC-440) — the top of the head's creator order creates; the second
/// ranked node, holding the same candidate, does not: its only term is the
/// grace schedule's first expiry (Story 8.5, DEC-491), not the top's
/// creation instant.
#[test]
fn only_the_top_creates() {
    let tx = pay(10, F, 1);
    let mut top = creator(1);
    let mut second = creator(5);
    assert!(admitted(&second.vote_engine, 5, 1), "precondition: second");
    for bc in [&mut top, &mut second] {
        assert_eq!(submit(bc, tx.as_bytes()), O::AcceptedToMempool);
    }
    let (block, _) = tick(&mut top, INTERVAL);
    let block = block.expect("the top creates");
    assert_eq!(block.view().creator(), 1);
    assert_eq!(txs_of(&block), [tx.as_bytes().to_vec()]);

    let expiry = second.rank_instant(1).expect("armed by the candidate");
    assert!(expiry > INTERVAL, "after the top's creation instant");
    assert_eq!(
        at(submit_at(&mut second, pay(11, F, 2).as_bytes(), 0).1),
        Some(expiry),
        "no creation call for a node that is not the top"
    );
    let (block, next) = tick(&mut second, INTERVAL);
    assert!(block.is_none());
    assert_eq!(at(next), Some(expiry));
}

/// AC1 (DEC-446, M8) — a node whose signing key is not its registered key
/// creates nothing, though it is the top: its own admission would skip the
/// signature peers refuse. An unregistered local node creates nothing.
#[test]
fn a_node_signing_with_another_key_or_unregistered_creates_nothing() {
    let mut bc = creator(1);
    bc.crypto = Crypto::new([key_of(2); PRIVATE_KEY_SIZE])
        .ok()
        .expect("a key");
    assert!(admitted(&bc.vote_engine, 1, 0), "precondition: the top");
    let (outcome, next) = submit_at(&mut bc, pay(10, F, 1).as_bytes(), 0);
    assert_eq!(outcome, O::AcceptedToMempool);
    // Story 8.5 (DEC-491): only the grace expiry, for the support arm.
    assert_eq!(
        at(next),
        Some(bc.rank_instant(1).expect("armed: the grace term"))
    );
    assert!(tick(&mut bc, INTERVAL).0.is_none());
    assert_eq!(bc.blocks.len(), 6, "nothing built or stored");

    // An unregistered node never ranks: the rank gate refuses it before the
    // key comparison (DEC-440), so this half pins the gate, not D4.
    let mut unregistered = creator(7);
    assert!(unregistered.node_info.public_key_of(7).is_none());
    assert!(!admitted(&unregistered.vote_engine, 7, 0));
    submit(&mut unregistered, pay(10, F, 1).as_bytes());
    assert!(tick(&mut unregistered, INTERVAL).0.is_none());
}

/// AC1 — outside Ready nothing new happens: no creation, no creation call.
#[test]
fn nothing_is_created_outside_ready() {
    let mut bc = new_test_chain();
    let (outcome, next) = bc.on_tick(INTERVAL);
    assert_eq!(outcome, TickOutcome::Idle);
    assert_eq!(at(next), None);
}

// --- AC2: the triggers and the one NextCall rule ------------------------------------

/// AC2 — trigger (a): the transaction that brings the bound to ID 20 %
/// returns `At(now)`, and the tick at it creates the block at once.
#[test]
fn trigger_a_creates_at_the_fill_threshold() {
    let (_, mut bc, _) = creator_chain(1, two_transfer_percent());
    let (first, second) = (pay(10, F, 1), pay(11, F, 2));
    assert_eq!(
        at(submit_at(&mut bc, first.as_bytes(), 7).1),
        Some(INTERVAL)
    );
    assert_eq!(at(submit_at(&mut bc, second.as_bytes(), 9).1), Some(9));
    let block = tick(&mut bc, 9).0.expect("trigger (a)");
    assert_eq!(txs_of(&block).len(), 2);
}

/// AC2 — trigger (b): one small transaction waits until `t_accept + ID 1`
/// (the head was accepted at 0): the tick before it creates nothing and
/// returns the instant again; the tick at it creates.
#[test]
fn trigger_b_creates_at_the_interval() {
    let mut bc = creator(1);
    let tx = pay(10, F, 1);
    assert_eq!(at(submit_at(&mut bc, tx.as_bytes(), 5).1), Some(INTERVAL));
    let (block, next) = tick(&mut bc, INTERVAL - 1);
    assert!(block.is_none(), "below the threshold before the instant");
    assert_eq!(at(next), Some(INTERVAL));
    assert!(
        !is_deferred(&bc, tx.as_bytes()),
        "a short fill defers nothing"
    );
    let block = tick(&mut bc, INTERVAL).0.expect("trigger (b)");
    assert_eq!(txs_of(&block), [tx.as_bytes().to_vec()]);
    assert!(!in_pool(&bc, tx.as_bytes()), "FR32: included, removed");
}

/// AC2 — every state-changing entry returns the creation instant, so an
/// unrelated call between the transaction and the instant does not lose it:
/// a support, a duplicate block, a side block (admitted, Tier 2 judged,
/// `Connected`, the head unmoved), a tick.
#[test]
fn every_entry_returns_the_creation_instant() {
    set_grace_admits(true);
    let (g, mut bc, blocks) = creator_chain(1, 80);
    submit(&mut bc, pay(10, F, 1).as_bytes());
    let body = body_of(&support_by(3, 4, 6, blocks[5].view().hash()));
    let (_, next) = bc.receive_support(SupportView::from_bytes(&body).expect("one body"), 3);
    assert_eq!(at(next), Some(INTERVAL), "receive_support");
    let (outcome, next) = bc.receive_block(blocks[4].view(), 4);
    assert_eq!(outcome, ReceiveBlockOutcome::DuplicateKnown);
    assert_eq!(at(next), Some(INTERVAL), "receive_block");
    let side = deviation_after(&g, &blocks[4], 2, 2);
    let (outcome, next) = bc.receive_block(side.view(), 4);
    assert!(silent(&outcome));
    assert_eq!(status_of(&bc, &side), Some(BlockStatus::Connected));
    assert_eq!(head_of(&bc).1, blocks[5].view().hash(), "a side block");
    assert_eq!(at(next), Some(INTERVAL), "receive_block, a side block");
    set_grace_admits(false);
    let (block, next) = tick(&mut bc, 5);
    assert!(block.is_none());
    assert_eq!(at(next), Some(INTERVAL), "on_tick");
}

/// AC2 — a driver that only follows the returned `NextCall` creates the
/// block at the instant, and then has nothing left to call for.
#[test]
fn a_driver_following_next_call_creates_the_block() {
    let mut bc = creator(1);
    let mut next = at(submit_at(&mut bc, pay(10, F, 1).as_bytes(), 0).1);
    let mut created = None;
    for _ in 0..4 {
        let Some(now) = next else { break };
        let (block, after) = tick(&mut bc, now);
        next = at(after);
        if let Some(block) = block {
            created = Some((now, block));
        }
    }
    let (now, block) = created.expect("created by following NextCall");
    assert_eq!(now, INTERVAL);
    assert_eq!(block.view().sequence(), 6);
    assert_eq!(head_of(&bc).1, block.view().hash());
    assert_eq!(next, None, "nothing left to create, no Stored head");
}

/// AC8 (FR45) — no progress is not an error: with an empty mempool the node
/// ticks across several intervals as `Idle`, arms nothing, changes nothing.
#[test]
fn an_empty_mempool_creates_nothing() {
    let mut bc = creator(1);
    let replica = creator(1);
    for k in 0..4 {
        let (outcome, next) = bc.on_tick(k * INTERVAL);
        assert_eq!(outcome, TickOutcome::Idle);
        assert_eq!(at(next), None);
    }
    assert!(same_state(&bc, &replica));
    assert_eq!(bc.blocks.len(), replica.blocks.len());
}

// --- AC5: the header ------------------------------------------------------------------

/// AC5 (DEC-156, DEC-433) — every header field against its inbound
/// expectation, and the block passes a fresh node's `receive_block` (I-09
/// header form, I-10 entitlement).
#[test]
fn the_header_is_the_normal_form_of_the_top() {
    let (g, mut bc, blocks) = creator_chain(1, 80);
    let consumed = bc
        .vote_engine
        .grown(bc.vote_engine.accumulated_vote_of(1))
        .expect("parameterized");
    submit(&mut bc, pay(10, F, 1).as_bytes());
    let block = tick(&mut bc, INTERVAL).0.expect("created");
    let view = block.view();
    assert_eq!(view.version(), 1);
    assert_eq!(view.sequence(), 6);
    assert_eq!(view.creator(), 1);
    assert_eq!(view.first_voted_node(), 1);
    assert_eq!(view.consumed_votes_from_first_voted_node(), 0);
    assert_eq!(view.consumed_votes(), consumed);
    assert_eq!(view.mined_amount(), 0, "the code-baked mining reward");
    assert_eq!(view.previous_hash(), &blocks[5].view().hash()[..]);
    assert_eq!(view.payload_type(), PAYLOAD_TYPE_TRANSACTION);
    let mut peer = g;
    assert!(silent(&receive(&mut peer, &block)));
    assert_eq!(head_of(&peer).1, view.hash(), "a peer makes it its head");
}

/// AC5 — `mined_amount` is ID 5 at the head's chain-info: on a chain that
/// declares `mining_reward = 3` the founder's block carries 3, and a fresh
/// peer on the same genesis accepts it as its head.
#[test]
fn the_header_carries_the_chains_mining_reward() {
    let mut config = window_config_builder(TEST_W);
    config
        .add_literal(parameter::MINING_REWARD, &3u32.to_le_bytes())
        .ok()
        .expect("a four-byte literal is well-formed");
    let (crypto, storage, chain_config) = test_backends();
    let mut bc = new_chain(crypto, storage, chain_config, 0, 0);
    let genesis = bc
        .process_genesis(CURRENCY, config.content())
        .ok()
        .expect("genesis succeeds");
    submit(&mut bc, own(1, 1, F, 1).as_bytes());
    let block = tick(&mut bc, INTERVAL).0.expect("created");
    assert_eq!(block.view().mined_amount(), 3, "ID 5");
    let mut peer = local_node(5, local_storage(5));
    for b in [&genesis.block_one, &genesis.block_zero, &block] {
        assert!(silent(&receive(&mut peer, b)));
    }
    assert_eq!(head_of(&peer).1, block.view().hash(), "a peer accepts it");
}

// --- AC7: the outcome -------------------------------------------------------------------

/// AC7 (DEC-447) — the outcome names the stored block: the accessor returns
/// its exact bytes, and `None` once the slot no longer holds that hash.
#[test]
fn the_outcome_resolves_to_the_created_bytes() {
    let mut bc = creator(1);
    submit(&mut bc, pay(10, F, 1).as_bytes());
    let (TickOutcome::SendCreatedBlock(created), _) = bc.on_tick(INTERVAL) else {
        panic!("a created block");
    };
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = bc.stored_block(&created, &mut buf).expect("held");
    assert_eq!(view.hash(), created.hash);
    assert_eq!(created.idx, bc.active_chain_head_idx);
    let stale = StoredBlock {
        idx: created.idx,
        hash: [7; 32],
    };
    assert!(bc.stored_block(&stale, &mut buf).is_none(), "another hash");
}

/// Story 9.9 — a creation refused by a corrupt slot is due again when the slot
/// is released: the returned call names its instant.
#[test]
fn a_refusal_does_not_outlive_the_corrupt_slot() {
    let mut bc = creator(1);
    submit(&mut bc, pay(10, F, 1).as_bytes());
    receive(&mut bc, &node_transfer_block(9, 3, 8, 7));
    let side = (0..TEST_MAX_BLOCKS as u32)
        .find(|idx| bc.blocks.get(*idx).is_some_and(|b| b.sequence() == 9))
        .expect("held");
    for (corrupt, due) in [(NONE_REF, None), (side, Some(INTERVAL))] {
        bc.slot_faults.corrupt.set(corrupt);
        let before = bc.begin_call(0);
        // The fragment's parent is asked for only once the block is there.
        let next = bc.settle_call(before, 0, Creation::Refused, false, None);
        assert!(bc.is_ready());
        if corrupt == NONE_REF {
            assert_ne!(at(next), Some(INTERVAL));
        } else {
            assert_eq!(at(next), due);
        }
    }
}

// --- AC3: the greedy fill -------------------------------------------------------------

/// A registration of `new_node_id` (key from `pk_byte`) by `initializer`,
/// signed with its fixture key, at `fee`, anchored at #5.
pub(super) fn registration_by(
    initializer: u32,
    new_node_id: u32,
    pk_byte: u8,
    fee: u64,
) -> Registration {
    let init_signer = Crypto::new([key_of(initializer); PRIVATE_KEY_SIZE])
        .ok()
        .expect("init key");
    let new_signer = Crypto::new([pk_byte; PRIVATE_KEY_SIZE])
        .ok()
        .expect("new key");
    let new_pk = *new_signer.public_key().serialize();
    let mut pop = [0u8; SIGNATURE_SIZE];
    pop.copy_from_slice(&new_signer.prove_possession().serialize()[..SIGNATURE_SIZE]);
    let vote = u32::from(initializer == 0);
    let build = |sig: &[u8; SIGNATURE_SIZE]| {
        Registration::new(
            vote,
            5,
            initializer,
            new_node_id,
            TEST_REGISTRATION_PRICE,
            fee,
            &new_pk,
            &pop,
            sig,
        )
    };
    let unsigned = build(&[0u8; SIGNATURE_SIZE]);
    let mut sig = [0u8; SIGNATURE_SIZE];
    sig.copy_from_slice(&init_signer.sign(unsigned.as_bytes()).serialize()[..SIGNATURE_SIZE]);
    build(&sig)
}

/// A complex transaction of `initializer`'s balance (anchored at `seq − 1`)
/// into `outputs`, voting for `vote`, paying exactly `fee_per_byte` per byte, signed with the
/// initializer's fixture key.
pub(super) fn complex_at(
    seq: u32,
    initializer: u32,
    vote: u32,
    fee_per_byte: u64,
    outputs: &[Result<u64, (u32, u64)>],
) -> moonblokz_chain_types::ComplexTransaction {
    let signer = Crypto::new([key_of(initializer); PRIVATE_KEY_SIZE])
        .ok()
        .expect("key");
    let paid: u64 = outputs
        .iter()
        .map(|o| o.map_or_else(|(_, a)| a, |a| a))
        .sum();
    let len = utxo_tx_signed(0, seq, &[], Some((initializer, paid)), outputs, &signer)
        .as_bytes()
        .len() as u64;
    utxo_tx_signed(
        vote,
        seq,
        &[],
        Some((initializer, paid + fee_per_byte * len)),
        outputs,
        &signer,
    )
}

/// A node-#0 genesis node on `config` (node #0 alone: always the top), Ready
/// at #1.
pub(super) fn founder_on(config: &ChainConfigPayloadBuilder) -> TestChain {
    let (crypto, storage, chain_config) = test_backends();
    let mut bc = new_chain(crypto, storage, chain_config, 0, 0);
    bc.process_genesis(CURRENCY, config.content())
        .ok()
        .expect("genesis succeeds");
    bc
}

/// Node #0's self-transfer of `amount` at `fee`, anchored at `anchor`
/// (voting for itself: it is alone, DEC-190).
fn own(anchor: u32, amount: u64, fee: u32, comment: u64) -> NodeTransfer {
    transfer_by(0, 1, 0, amount, anchor, fee, 0, comment)
}

/// AC3 (M1) — skip and continue: a candidate that no longer fits is skipped
/// and the walk goes on, so a smaller, cheaper one after it is included. The
/// limit is block #0's size (genesis must fit it); the large candidate fits
/// alone but not after the first transfer.
#[test]
fn the_fill_skips_what_does_not_fit_and_continues() {
    let t = NODE_TRANSFER_SIZE;
    let room = REGISTRATION_SIZE + t;
    let limit = (HEADER_SIZE + 2 + room) as u32;
    let mut config = window_config_builder(TEST_W);
    config
        .add_literal(parameter::BLOCK_SIZE_LIMIT, &limit.to_le_bytes())
        .ok()
        .expect("literal");
    config
        .add_literal(parameter::REQUIRED_SUPPORT, &[1])
        .ok()
        .expect("literal");
    let mut bc = founder_on(&config);
    let big = (1..)
        .map(|n| {
            let outputs: std::vec::Vec<_> = (0..n).map(|i| Err((0, 1 + i))).collect();
            complex_at(2, 0, 0, 2, &outputs)
        })
        .find(|cx| cx.as_bytes().len() > room - t)
        .expect("a size");
    assert!(big.as_bytes().len() <= room, "precondition: it fits alone");
    let (high, low) = (own(1, 1, 3 * F, 1), own(1, 2, F, 2));
    for bytes in [high.as_bytes(), big.as_bytes(), low.as_bytes()] {
        assert_eq!(submit(&mut bc, bytes), O::AcceptedToMempool);
    }
    let block = tick(&mut bc, INTERVAL).0.expect("created");
    assert_eq!(
        txs_of(&block),
        [high.as_bytes().to_vec(), low.as_bytes().to_vec()]
    );
    assert!(in_pool(&bc, big.as_bytes()) && !is_deferred(&bc, big.as_bytes()));
}

/// AC3 (6) — two transfers spending one balance: each is valid alone, the
/// second fails on the first's post-state, is marked Deferred and is not
/// included (DEC-382).
#[test]
fn a_candidate_invalid_after_the_included_ones_is_deferred() {
    let mut bc = creator(1);
    let (first, second) = (pay(600_000_000, 2 * F, 1), pay(600_000_001, F, 2));
    for tx in [&first, &second] {
        assert_eq!(submit(&mut bc, tx.as_bytes()), O::AcceptedToMempool);
    }
    let block = tick(&mut bc, INTERVAL).0.expect("created");
    assert_eq!(txs_of(&block), [first.as_bytes().to_vec()]);
    assert!(is_deferred(&bc, second.as_bytes()));
}

/// AC3 (2), D7 (DEC-449) — the content class is dynamic, in both orders: the
/// first included registration or complex transaction fixes the kind, and
/// the other kind is skipped, never deferred.
#[test]
fn the_first_included_kind_fixes_the_class() {
    for complex_first in [false, true] {
        let mut bc = creator(1);
        let reg = registration_by(0, 6, key_of(6), 3 * REGISTRATION_SIZE as u64);
        let cx = complex_at(6, 0, 1, if complex_first { 4 } else { 2 }, &[Err((1, 10))]);
        for bytes in [reg.as_bytes(), cx.as_bytes()] {
            assert_eq!(submit(&mut bc, bytes), O::AcceptedToMempool);
        }
        let block = tick(&mut bc, INTERVAL).0.expect("created");
        let (kept, skipped) = if complex_first {
            (cx.as_bytes(), reg.as_bytes())
        } else {
            (reg.as_bytes(), cx.as_bytes())
        };
        assert_eq!(
            txs_of(&block),
            [kept.to_vec()],
            "complex first: {complex_first}"
        );
        assert!(in_pool(&bc, skipped) && !is_deferred(&bc, skipped));
    }
}

/// AC3 (2), D7 (M5) — the first-ranked registration-or-complex candidate
/// fails (6) on the included prefix, so the block's kind is still open and
/// the other kind's candidate is included (the static rule would lock the
/// block to the failed kind and leave it out).
#[test]
fn a_first_ranked_kind_that_fails_does_not_fix_the_class() {
    let mut bc = creator(1);
    let drain = repay(900_000, 5 * F, 1);
    let cx = complex_at(6, 1, 0, 3, &[Err((0, 500_000))]);
    let reg = registration_by(0, 6, key_of(6), 2 * REGISTRATION_SIZE as u64);
    for bytes in [drain.as_bytes(), cx.as_bytes(), reg.as_bytes()] {
        assert_eq!(submit(&mut bc, bytes), O::AcceptedToMempool);
    }
    let block = tick(&mut bc, INTERVAL).0.expect("created");
    assert_eq!(
        txs_of(&block),
        [drain.as_bytes().to_vec(), reg.as_bytes().to_vec()]
    );
    assert!(is_deferred(&bc, cx.as_bytes()), "failed (6) on the prefix");
}

/// AC3 (2), DEC-358 — two registrations of one key under different sponsors
/// (two mempool keys): the walk includes one and skips the other, without
/// deferring it.
#[test]
fn one_key_is_registered_once_per_block() {
    let mut bc = creator(1);
    let by_zero = registration_by(0, 6, key_of(6), 3 * REGISTRATION_SIZE as u64);
    let by_one = registration_by(1, 6, key_of(6), 2 * REGISTRATION_SIZE as u64);
    for bytes in [by_zero.as_bytes(), by_one.as_bytes()] {
        assert_eq!(submit(&mut bc, bytes), O::AcceptedToMempool);
    }
    let (none, _) = tick(&mut bc, INTERVAL - 1);
    assert!(none.is_none(), "a fill below the threshold");
    assert!(
        !is_deferred(&bc, by_one.as_bytes()),
        "skipped, not deferred"
    );
    let block = tick(&mut bc, INTERVAL).0.expect("created");
    assert_eq!(txs_of(&block), [by_zero.as_bytes().to_vec()]);
}

/// AC3 (1) — a candidate referencing the block's own sequence or above is
/// skipped, not deferred (it enters the pool non-Deferred only by a path
/// FR14 does not take: here, directly).
#[test]
fn a_future_reference_is_skipped() {
    let mut bc = creator(1);
    let future = transfer_by(0, 1, 1, 10, 6, 2 * F, 1, 1);
    let tx = TransactionView::from_bytes(future.as_bytes()).expect("a transaction");
    assert!(matches!(
        bc.mempool
            .try_add(tx, u64::from(2 * F), false, false, false),
        AddResult::Admitted
    ));
    let now = pay(10, F, 2);
    submit(&mut bc, now.as_bytes());
    let block = tick(&mut bc, INTERVAL).0.expect("created");
    assert_eq!(txs_of(&block), [now.as_bytes().to_vec()]);
    assert!(in_pool(&bc, future.as_bytes()) && !is_deferred(&bc, future.as_bytes()));
}

/// AC3 (5) (M2) — the per-block UTXO-output cap is judged before the dry-run:
/// a candidate over it is skipped, not deferred — seen on a fill that creates
/// nothing (no head change, so no FR15 pass could clear a wrong mark) — and
/// the block takes the other one.
#[test]
fn the_output_cap_skips_without_deferring() {
    let (_, mut bc, _) = support_chain_on(1, local_storage(1), TEST_W, |c| {
        c.add_literal(parameter::MAX_BLOCK_UTXO_OUTPUT, &3u16.to_le_bytes())
            .ok()
            .expect("literal");
    });
    park_clock(&mut bc);
    assert_eq!(bc.enforceable_max_utxo_outputs(), 3);
    let first = complex_at(6, 0, 1, 3, &[Ok(10), Ok(11)]);
    let second = complex_at(6, 0, 1, 2, &[Ok(12), Ok(13)]);
    for tx in [&first, &second] {
        assert_eq!(submit(&mut bc, tx.as_bytes()), O::AcceptedToMempool);
    }
    assert!(
        tick(&mut bc, INTERVAL - 1).0.is_none(),
        "trigger (b) not yet"
    );
    assert!(
        !is_deferred(&bc, second.as_bytes()),
        "skipped, not deferred"
    );
    let block = tick(&mut bc, INTERVAL).0.expect("created");
    assert_eq!(txs_of(&block), [first.as_bytes().to_vec()]);
    assert!(in_pool(&bc, second.as_bytes()) && !is_deferred(&bc, second.as_bytes()));
}

/// AC3 (M10) — a fill that creates nothing leaves the derived state exactly
/// as it found it: balances, keys and the watermark (a registration), the
/// vote engine, and the available-UTXO bits of a spent output.
#[test]
fn a_fill_without_creation_restores_the_state() {
    // Balances, keys, the watermark, votes.
    let mut bc = creator(1);
    let mut replica = creator(1);
    let (reg, tx) = (
        registration_by(0, 6, key_of(6), 2 * REGISTRATION_SIZE as u64),
        pay(10, F, 1),
    );
    for chain in [&mut bc, &mut replica] {
        submit(chain, reg.as_bytes());
        submit(chain, tx.as_bytes());
    }
    assert!(tick(&mut bc, INTERVAL - 1).0.is_none());
    assert!(same_state(&bc, &replica));
    assert!(bc.blocks == replica.blocks);

    // A UTXO output spent and restored.
    let config = window_config_builder(TEST_W);
    let mut founder = founder_on(&config);
    let mut replica = founder_on(&config);
    let mint = complex_at(2, 0, 0, 2, &[Ok(1_000)]);
    let spend = utxo_tx(3, &[(2, 0, 1_000)], None, &[Err((0, 1_000 - CX_FEE))]);
    for chain in [&mut founder, &mut replica] {
        submit(chain, mint.as_bytes());
        assert!(tick(chain, INTERVAL).0.is_some(), "the mint, #2");
        let (outcome, _) = submit_at(chain, spend.as_bytes(), INTERVAL);
        assert_eq!(outcome, O::AcceptedToMempool);
    }
    let mint_idx = founder.active_chain_head_idx;
    assert!(
        tick(&mut founder, INTERVAL + 1).0.is_none(),
        "below the threshold"
    );
    assert_eq!(founder.blocks.utxo_available(mint_idx, 0), Some(true));
    assert!(same_state(&founder, &replica));
    assert!(founder.blocks == replica.blocks);
}

/// AC12 (DEC-360, deferred-work 905) — intake refuses a complex transaction
/// whose own UTXO outputs exceed the per-block cap (no block could carry
/// it) and admits one at the cap.
#[test]
fn intake_refuses_a_transaction_over_the_output_cap() {
    let (_, mut bc, _) = support_chain_on(1, local_storage(1), TEST_W, |c| {
        c.add_literal(parameter::MAX_BLOCK_UTXO_OUTPUT, &3u16.to_le_bytes())
            .ok()
            .expect("literal");
    });
    let over = complex_at(6, 0, 1, 1, &[Ok(1), Ok(2), Ok(3), Ok(4)]);
    let at_cap = complex_at(6, 0, 1, 1, &[Ok(1), Ok(2), Ok(3)]);
    assert_eq!(submit(&mut bc, over.as_bytes()), O::Rejected);
    assert_eq!(submit(&mut bc, at_cap.as_bytes()), O::AcceptedToMempool);
}

// --- AC6: the creation admission --------------------------------------------------------

/// The FR13-residual shape (DEC-376): `drain` (highest) leaves node #1 too
/// little for `late` (middle), which the fill defers; `refund` (lowest)
/// pays node #1 back, so on the block's post-state `late` is valid again
/// and FR15 promotes it — a held candidate FR13 qualifies.
fn residual_shape() -> [NodeTransfer; 3] {
    [
        repay(900_000, 5 * F, 1),
        repay(500_000, 3 * F, 2),
        pay(1_000_000, F, 3),
    ]
}

/// AC6 (NFR5, D4) — created-then-accepted ≡ inbound-accepted: the creator's
/// state after its own block equals a second node's after receiving it; the
/// creator's mempool loses the included transactions.
#[test]
fn a_created_block_is_accepted_as_a_peer_accepts_it() {
    let mut bc = creator(1);
    let mut peer = creator(1);
    let (reg, tx) = (
        registration_by(0, 6, key_of(6), 2 * REGISTRATION_SIZE as u64),
        pay(10, F, 1),
    );
    for chain in [&mut bc, &mut peer] {
        submit(chain, reg.as_bytes());
        submit(chain, tx.as_bytes());
    }
    let block = tick(&mut bc, INTERVAL).0.expect("created");
    assert_eq!(txs_of(&block).len(), 2);
    assert!(silent(&peer.receive_block(block.view(), INTERVAL).0));
    assert!(same_state(&bc, &peer));
    assert!(bc.chain_heads == peer.chain_heads);
    assert!(bc.active_set == peer.active_set);
    assert_eq!(bc.mempool.entry_count(), 0, "FR32: both included, removed");
    assert_eq!(peer.mempool.entry_count(), 0);
    let idx = bc.active_chain_head_idx;
    assert!(
        bc.blocks
            .get(idx)
            .is_some_and(|entry| entry.is_signatures_accepted()),
        "DEC-420: the own block is written with the flag"
    );
}

/// AC6 (M11) — FR13 does not run on the own block: a held candidate that
/// qualifies against it (FR15 promoted it on the post-state) is not drawn,
/// and the stream is untouched; a peer receiving the same block chooses it
/// (AC4's positive control).
#[test]
fn fr13_does_not_run_on_the_own_block() {
    let mut bc = creator(1);
    let mut peer = creator(1);
    let fresh = creator(1);
    let [drain, late, refund] = residual_shape();
    for chain in [&mut bc, &mut peer] {
        for tx in [&drain, &late, &refund] {
            assert_eq!(submit(chain, tx.as_bytes()), O::AcceptedToMempool);
        }
    }
    let block = tick(&mut bc, INTERVAL).0.expect("created");
    assert_eq!(
        txs_of(&block),
        [drain.as_bytes().to_vec(), refund.as_bytes().to_vec()]
    );
    assert!(
        in_pool(&bc, late.as_bytes()) && !is_deferred(&bc, late.as_bytes()),
        "FR15"
    );
    assert!(
        bc.redissemination == fresh.redissemination,
        "the stream is untouched"
    );
    assert_eq!(
        peer.receive_block(block.view(), INTERVAL).0,
        ReceiveBlockOutcome::AcceptedAndSendReDisseminatedTx(hash_of(late.as_bytes())),
        "a peer's FR13 chooses it"
    );
}

// --- AC4: FR13 ≡ FR45 -------------------------------------------------------------------

/// The support chain's builder `g` (node #0) and the creator (node #1, the
/// top), both Ready at #5, on the configuration `extra` adds.
fn creator_and_peer(
    extra: impl FnOnce(&mut ChainConfigPayloadBuilder),
) -> (SupportChain, SupportChain) {
    let (mut g, mut l, _) = support_chain_on(1, local_storage(1), TEST_W, extra);
    park_clock(&mut g);
    park_clock(&mut l);
    (l, g)
}

/// Submits each transaction to both nodes; each is accepted by both.
fn submit_both(a: &mut SupportChain, b: &mut SupportChain, txs: &[&[u8]]) {
    for bytes in txs {
        assert_eq!(submit(a, bytes), O::AcceptedToMempool);
        assert_eq!(submit(b, bytes), O::AcceptedToMempool);
    }
}

/// A node-#0 complex transaction at `fee_per_byte` of at least `len` bytes:
/// balance outputs to node #1 (the first carrying `salt`, so each is its own
/// key) until it is that long.
fn complex_sized(
    fee_per_byte: u64,
    len: usize,
    salt: u64,
) -> moonblokz_chain_types::ComplexTransaction {
    (1..)
        .map(|n| {
            let outputs: std::vec::Vec<_> = (0..n).map(|i| Err((1, salt + i))).collect();
            complex_at(6, 0, 1, fee_per_byte, &outputs)
        })
        .find(|cx| cx.as_bytes().len() >= len)
        .expect("a size")
}

/// AC4 — a full block: a candidate the creator skipped for size (a cheaper
/// one after it included) is not under-disseminated for the receiver either.
#[test]
fn fr13_agrees_on_a_full_block() {
    let limit = (HEADER_SIZE + 2 + 5 * REGISTRATION_SIZE + NODE_TRANSFER_SIZE) as u32;
    let (mut l, mut g) = creator_and_peer(|c| {
        c.add_literal(parameter::BLOCK_SIZE_LIMIT, &limit.to_le_bytes())
            .ok()
            .expect("literal");
        c.add_literal(parameter::REQUIRED_SUPPORT, &[1])
            .ok()
            .expect("literal");
    });
    let room = limit as usize - HEADER_SIZE - 2;
    let a = complex_sized(5, 2 * room / 5, 100);
    let b = complex_sized(4, 2 * room / 5, 200);
    let c = complex_sized(3, 3 * room / 10, 300);
    let d = pay(10, 2 * F, 4);
    assert!(a.as_bytes().len() + b.as_bytes().len() + c.as_bytes().len() > room);
    submit_both(
        &mut l,
        &mut g,
        &[a.as_bytes(), b.as_bytes(), c.as_bytes(), d.as_bytes()],
    );
    let block = tick(&mut l, INTERVAL).0.expect("created");
    assert_eq!(
        txs_of(&block),
        [
            a.as_bytes().to_vec(),
            b.as_bytes().to_vec(),
            d.as_bytes().to_vec()
        ]
    );
    assert!(silent(&receive(&mut g, &block)));
}

/// AC4 — a cap-bound block, with distinct and with equal fee-per-byte
/// candidates: the one the output cap left out is not chosen by the
/// receiver.
#[test]
fn fr13_agrees_on_a_cap_bound_block() {
    for equal in [false, true] {
        let (mut l, mut g) = creator_and_peer(|c| {
            c.add_literal(parameter::MAX_BLOCK_UTXO_OUTPUT, &3u16.to_le_bytes())
                .ok()
                .expect("literal");
        });
        let a = complex_at(6, 0, 1, 4, &[Ok(10), Ok(11)]);
        let c = complex_at(6, 0, 1, if equal { 4 } else { 3 }, &[Ok(12), Ok(13)]);
        let d = complex_at(6, 0, 1, 2, &[Ok(14)]);
        submit_both(&mut l, &mut g, &[a.as_bytes(), c.as_bytes(), d.as_bytes()]);
        let block = tick(&mut l, INTERVAL).0.expect("created");
        let txs = txs_of(&block);
        assert_eq!(txs.len(), 2, "equal: {equal}");
        assert_eq!(txs[1], d.as_bytes().to_vec(), "equal: {equal}");
        assert!(silent(&receive(&mut g, &block)), "equal: {equal}");
    }
}

/// AC3 (3) (M3) and AC4 (M4) — a clean slot (DEC-265, DEC-502): a block
/// at `s ≡ K − 1 (mod K)`, `K = clean_slot_spacing(H)`; on `TEST_W` the
/// horizon is 8, so `K = 4` and #7 is a slot, created by node #5 after the
/// clean #6 ([`support_to_clean_slot`]). With only an unclean candidate (a
/// registration) nothing is created and no creation call is armed; with a
/// clean transfer beside it the block holds the transfer alone, and the
/// receiver does not choose the registration, though it pays more (FR13
/// (f)).
#[test]
fn a_clean_slot_takes_only_clean_candidates() {
    let (mut g, mut l, blocks) = support_chain_on(5, local_storage(5), TEST_W, |_| {});
    support_to_clean_slot(&mut g, &mut l, &blocks[5]);
    park_clock(&mut g);
    park_clock(&mut l);
    assert_eq!(l.verification_horizon(), Some(TEST_H));
    let reg = registration_by(0, 6, key_of(6), 3 * REGISTRATION_SIZE as u64);
    let (_, next) = submit_at(&mut l, reg.as_bytes(), 0);
    assert_eq!(submit(&mut g, reg.as_bytes()), O::AcceptedToMempool);
    assert_eq!(at(next), None, "no clean candidate, no creation call");
    assert!(tick(&mut l, INTERVAL).0.is_none());
    assert!(!is_deferred(&l, reg.as_bytes()), "skipped, not deferred");

    let clean = pay(10, F, 1);
    submit_both(&mut l, &mut g, &[clean.as_bytes()]);
    let block = tick(&mut l, INTERVAL).0.expect("created");
    assert_eq!(block.view().sequence(), 7);
    assert_eq!(txs_of(&block), [clean.as_bytes().to_vec()]);
    assert!(silent(&receive(&mut g, &block)));
    assert!(in_pool(&g, reg.as_bytes()) && !is_deferred(&g, reg.as_bytes()));
}

// --- AC10: FR70 prevention (D9) ---------------------------------------------------------

/// AC10 (DEC-451, M7) — node #0 alone (always the top) on `H = 4`: its own
/// #6 is left Stored by `Extension::Local` (the step's liveness read of
/// #2, `6 − H`, fails) and not emitted; while it is the head's stored child
/// the node creates no second one; once the fault clears, the next
/// admission promotes it (FR6's continuation) and creation resumes on top of
/// it.
#[test]
fn a_stored_own_child_blocks_a_second_child() {
    let storage = FaultyStorage {
        inner: local_storage(0),
        failing_read_slot: NONE_REF,
        corrupt: false,
        fail_saves: false,
    };
    let mut bc = local_node(0, storage);
    bc.process_genesis(CURRENCY, window_horizon_config_builder(TEST_W, 4).content())
        .ok()
        .expect("genesis succeeds");
    park_clock(&mut bc);
    let mut now = 0;
    for seq in 2..=5 {
        submit_at(&mut bc, own(seq - 1, 0, F, u64::from(seq)).as_bytes(), now);
        now += INTERVAL;
        let (block, _) = tick(&mut bc, now);
        assert_eq!(
            block.map(|b| b.view().sequence()),
            Some(seq),
            "precondition"
        );
    }
    let head = bc.active_chain_head_idx;
    let a2 = (0..TEST_MAX_BLOCKS as u32)
        .find(|&idx| bc.blocks.get(idx).is_some_and(|e| e.sequence() == 2))
        .expect("#2");
    let first = own(5, 0, F, 6);
    submit_at(&mut bc, first.as_bytes(), now);

    bc.storage.failing_read_slot = a2;
    now += INTERVAL;
    super::logging::listen();
    let (outcome, next) = bc.on_tick(now);
    assert_eq!(outcome, TickOutcome::Idle, "not emitted");
    super::logging::said(
        &["created", "not-created"],
        &["WARN not-created kind=ordinary seq=6 step=not-head cause=storage-read"],
    );
    // No creation call after a refused block; the stored child is small, so
    // its FR9 release is armed (Story 8.4), at once.
    assert_eq!(at(next), Some(now), "the release, no creation call");
    assert_eq!(bc.active_chain_head_idx, head, "the head did not move");
    let child = (0..TEST_MAX_BLOCKS as u32)
        .find(|&idx| bc.blocks.get(idx).is_some_and(|e| e.parent_ref() == head))
        .expect("stored under the head");
    assert_eq!(
        bc.blocks.get(child).map(|e| e.status()),
        Some(BlockStatus::Stored)
    );
    let (outcome, next) = bc.on_tick(now + INTERVAL);
    assert_eq!(outcome, TickOutcome::Idle, "no second child");
    assert_eq!(at(next), None, "no creation instant either");
    assert_eq!(bc.blocks.len(), 7, "one child only");

    bc.storage.failing_read_slot = NONE_REF;
    // Story 8.4 D3 (DEC-456): the child is a small transaction block, so the
    // continuation leaves it to the FR9 release; an unrelated block does
    // not promote it, the tick at the instant does.
    let unrelated = node_transfer_block(9, 3, 8, 7);
    assert!(silent(&receive(&mut bc, &unrelated)));
    assert_eq!(bc.active_chain_head_idx, head, "held by pacing");
    let release = bc.t_accept + INTERVAL;
    let (outcome, _) = bc.on_tick(release);
    assert!(
        matches!(outcome, TickOutcome::RelayReleasedBlock(ref b) if b.idx == child),
        "released: {outcome:?}"
    );
    assert_eq!(bc.active_chain_head_idx, child, "promoted by the release");
    assert!(!in_pool(&bc, first.as_bytes()), "committed with it");
    now = release;

    now += 2 * INTERVAL;
    submit_at(&mut bc, own(6, 0, F, 7).as_bytes(), now);
    let (block, _) = tick(&mut bc, now + INTERVAL);
    assert_eq!(
        block.map(|b| b.view().sequence()),
        Some(7),
        "creation resumes"
    );
}

/// AC2 — a restart measures the interval from its own instant: the resumed
/// head was accepted at `initialize_from_storage`'s `now`, not at a stored
/// or pre-restart time.
#[test]
fn a_restart_measures_the_interval_from_its_own_instant() {
    const T0: u64 = 5_000_000;
    let bc = creator(1);
    let head = head_of(&bc);
    let mut restarted = local_node(1, bc.storage);
    let (_, next) = restarted.initialize_from_storage(T0);
    assert!(restarted.is_ready());
    assert_eq!(head_of(&restarted), head, "precondition: same head");
    // Story 8.4: only the first replenishment request, jittered from the
    // restart (DEC-461), then parked for the creation instant below.
    assert_eq!(
        at(next),
        Some(restarted.replenishment_at),
        "nothing to create yet"
    );
    assert!(restarted.replenishment_at <= T0 + 500_000);
    restarted.replenishment_at = PARKED;
    let (outcome, next) = submit_at(&mut restarted, pay(10, F, 1).as_bytes(), T0 + 5);
    assert_eq!(outcome, O::AcceptedToMempool);
    assert_eq!(at(next), Some(T0 + INTERVAL));
}

/// DEC-390 (DEC-371) — `on_tick` admits through the per-block step, so it is
/// a root: a re-entry the step asked for runs before it returns. Set directly,
/// as the restart's test does (`currency.rs`); the re-entry clears the
/// mempool (DEC-315), and the spine reaches Ready again.
#[test]
fn a_tick_consumes_a_pending_reentry_at_its_root() {
    let mut bc = creator(1);
    let tx = pay(10, F, 1);
    submit(&mut bc, tx.as_bytes());
    bc.reentry_due = true;
    let (block, _) = tick(&mut bc, INTERVAL - 1);
    assert!(block.is_none(), "a short fill");
    assert!(!bc.reentry_due, "consumed at the root");
    assert!(
        !in_pool(&bc, tx.as_bytes()),
        "re-entered: the mempool restarts"
    );
    assert!(bc.is_ready(), "the spine reached Ready again");
}
