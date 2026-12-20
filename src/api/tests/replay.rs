//! Story 9.2 — the FR49 chain-config replay (`api/replay.rs`; DEC-512,
//! DEC-448 narrowed): the builder and its credit check, the gate lift, the
//! replay ahead of a due fact block, and the FR53 ceiling.
//!
//! The world is the W6 genesis chain of node #0, the top: blocks #2..#5 are
//! its transfers and #6 a snapshot replaying #0 (FR50), so the next block
//! #7 drops the chain-config #1 and owes its replay.

use super::*;
use crate::api::creation::Creation;

/// Extends node #0's W6 genesis chain (`b1` its block #1) with the
/// transfers #2..#5 and the snapshot #6: the head is #6 and #7 owes #1's
/// replay. Returns #2..=#6.
fn owing<S: StorageTrait>(bc: &mut Chain16<S>, b1: &Block) -> std::vec::Vec<Block> {
    let mut above: std::vec::Vec<Block> = std::vec::Vec::new();
    let mut prev = b1.view().hash();
    for seq in 2..=5 {
        let block = transfer(seq, prev, 0, 5 + u64::from(seq));
        assert_eq!(receive(bc, &block), ReceiveBlockOutcome::AcceptedSilently);
        prev = block.view().hash();
        above.push(block);
    }
    let six = snapshot_block(bc, 6, prev);
    assert_eq!(receive(bc, &six), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        head_of(bc),
        (6, six.view().hash()),
        "precondition: #6 the head"
    );
    above.push(six);
    assert_eq!(bc.next_obligation, Some(TailObligation::ChainConfig));
    above
}

/// The created block a tick returned, owned.
fn created<S: StorageTrait>(bc: &Chain16<S>, outcome: TickOutcome) -> Block {
    let TickOutcome::SendCreatedBlock(created) = outcome else {
        panic!("a created block: {outcome:?}");
    };
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = bc.stored_block(&created, &mut buf).expect("readable");
    Block::from_bytes(view.serialized_bytes())
        .ok()
        .expect("a block")
}

/// AC1, AC2 (FR49, DEC-512, DEC-521) — with an empty mempool the top's
/// creation term is `At(now)` (no fill), and the tick makes #1's replay at
/// #7 in the normal form: its payload byte-equal to #1's, no transaction.
/// A fresh peer on the same genesis admits it at once — FR9 exempts a
/// chain-config replay from pacing — passing Tier 1 (node #0's content
/// signature) and `derive_block`'s content identity, and credits node #0
/// `mined_amount + replay_block_reward` (FR36 (c)).
#[test]
fn the_top_makes_the_replay_at_once_and_a_peer_admits_it() {
    let (mut bc, b0, b1) = ready_genesis_w6();
    let above = owing(&mut bc, &b1);
    assert_eq!(
        bc.mempool.entry_count(),
        0,
        "precondition: an empty mempool"
    );
    let now = bc.t_accept;
    assert_eq!(
        bc.creation_instant(now, Creation::Open),
        Some(now),
        "At(now)"
    );
    let (outcome, _) = bc.on_tick(now);
    let replay = created(&bc, outcome);
    let view = replay.view();
    assert_eq!(view.sequence(), 7);
    assert_eq!(view.payload_type(), PAYLOAD_TYPE_CHAIN_CONFIG);
    assert_eq!(view.payload(), b1.view().payload(), "byte-equal (DEC-512)");
    assert_eq!(
        (
            view.creator(),
            view.first_voted_node(),
            view.consumed_votes_from_first_voted_node()
        ),
        (0, 0, 0),
        "the top's normal form"
    );
    assert_eq!(head_of(&bc), (7, view.hash()));

    let mut peer = local_node(5, local_storage(5));
    for block in [&b1, &b0].into_iter().chain(above.iter()) {
        assert_eq!(
            receive(&mut peer, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let t = peer.t_accept;
    assert_eq!(peer.pace_wait(&view, t), None, "FR9's exemption");
    let before = peer.node_info.balance_of(0);
    let (outcome, _) = peer.receive_block(replay.view(), t);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&peer), (7, view.hash()), "a peer accepts it");
    let reward = peer
        .chain_config
        .active_configuration()
        .expect("configured")
        .replay_block_reward();
    assert!(reward > 0, "precondition: a replay reward to credit");
    assert_eq!(
        peer.node_info.balance_of(0) - before,
        u64::from(view.mined_amount()) + reward,
        "FR36 (c)"
    );
}

/// AC1 (DEC-493, M12) — FR36's credit is checked before signing: with node
/// #0's balance one below overflowing by the replay's credit, the tick
/// signs and stores nothing, and the creation term stays off until the next
/// state-changing call (DEC-452); the `create_block` refusal assertion is
/// never reached.
#[test]
fn an_overflowing_credit_refuses_the_replay() {
    let (mut bc, _, b1) = ready_genesis_w6();
    owing(&mut bc, &b1);
    let (_, _, mined) = bc.creation_parameters().expect("parameters");
    let reward = bc
        .chain_config
        .active_configuration()
        .expect("configured")
        .replay_block_reward();
    let credit = u64::from(mined) + reward;
    let balance = bc.node_info.balance_of(0);
    bc.node_info.credit(0, u64::MAX - balance - credit + 1);
    let stored = bc.blocks.len();
    let now = bc.t_accept;
    let (outcome, _) = bc.on_tick(now);
    assert!(
        !matches!(outcome, TickOutcome::SendCreatedBlock(_)),
        "{outcome:?}"
    );
    assert_eq!(bc.blocks.len(), stored, "nothing signed or stored");
    bc.node_info.debit(0, 1);
    let (outcome, _) = bc.on_tick(now);
    assert!(matches!(outcome, TickOutcome::SendCreatedBlock(_)), "fits");
}

/// AC1 (C3) — an unreadable dropping block refuses the replay: nothing is
/// signed or stored, and no release is attempted (DEC-320's release and
/// re-fetch is Story 9.9's); readable again, the next tick makes it.
#[test]
fn an_unreadable_dropping_block_refuses_the_replay() {
    let (mut bc, b1) = failing_genesis(W6);
    owing(&mut bc, &b1);
    let c1 = bc.blocks.find(1, &b1.view().hash()).expect("#1 retained");
    bc.storage.failing_slot = c1;
    bc.storage.reads_left.set(0);
    let stored = bc.blocks.len();
    let now = bc.t_accept;
    let (outcome, _) = bc.on_tick(now);
    assert!(
        !matches!(outcome, TickOutcome::SendCreatedBlock(_)),
        "{outcome:?}"
    );
    assert_eq!(bc.blocks.len(), stored, "nothing signed or stored");
    assert!(bc.blocks.get(c1).is_some(), "#1 kept");
    bc.storage.failing_slot = NONE_REF;
    let (outcome, _) = bc.on_tick(now);
    let replay = created(&bc, outcome);
    assert_eq!(replay.view().payload(), b1.view().payload());
}

/// AC2 (FR49, no lookahead) — the obligation is the next block's only: at
/// the head #5, #6 drops the seed source #0 (Story 9.3's replay), and #1's
/// replay, owed by #7, is not made early; the tick makes nothing.
#[test]
fn no_replay_is_made_before_its_drop() {
    let (mut bc, _, b1) = ready_genesis_w6();
    let mut prev = b1.view().hash();
    for seq in 2..=5 {
        let block = transfer(seq, prev, 0, 5 + u64::from(seq));
        assert_eq!(
            receive(&mut bc, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        prev = block.view().hash();
    }
    assert_eq!(bc.next_obligation, Some(TailObligation::SeedSource));
    let now = bc.t_accept;
    assert_eq!(bc.creation_instant(now, Creation::Open), None);
    let stored = bc.blocks.len();
    let (outcome, _) = bc.on_tick(now);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(bc.blocks.len(), stored);
}

/// AC2 (FR53, deferred-work 1058) — at the head `u32::MAX − 1` no block
/// follows: an owed chain-config replay (the obligation set directly — the
/// ceiling chain's last drop owes nothing) opens no gate, arms no creation
/// term and makes nothing. The gate is the fact block's too, so neither is
/// built.
#[test]
fn no_replay_is_made_at_the_sequence_ceiling() {
    let (mut bc, _) = super::window::w6_extended_to_as(0, u32::MAX - 1);
    bc.next_obligation = Some(TailObligation::ChainConfig);
    assert_eq!(bc.creation_gate_open(), None);
    let now = bc.t_accept;
    assert_eq!(bc.creation_instant(now, Creation::Open), None);
    let stored = bc.blocks.len();
    let (outcome, _) = bc.on_tick(now);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(bc.blocks.len(), stored);
}

/// AC2 (FR45, deferred-work 1058, M2) — a due replay goes before a due twin
/// fact block: with node #0's twin `y` of #5 stored beside the active #5,
/// the fact block is due at #7 too; the tick makes #1's replay at #7, and
/// the next tick the fact block at #8 (`f ≤ s + H`).
#[test]
fn a_due_replay_goes_before_a_due_fact_block() {
    let (mut bc, _, b1) = ready_genesis_w6();
    let above = owing(&mut bc, &b1);
    let y = transfer(5, above[2].view().hash(), 0, 99);
    assert_eq!(receive(&mut bc, &y), ReceiveBlockOutcome::AcceptedSilently);
    let head = bc.active_chain_head_idx;
    assert!(
        bc.due_twin_fact(head, 7).is_some(),
        "precondition: a fact due at #7"
    );
    let now = bc.t_accept;
    let (outcome, _) = bc.on_tick(now);
    let replay = created(&bc, outcome);
    assert_eq!(replay.view().sequence(), 7);
    assert_eq!(replay.view().payload_type(), PAYLOAD_TYPE_CHAIN_CONFIG);
    let now = bc.t_accept;
    let (outcome, _) = bc.on_tick(now);
    let fact = created(&bc, outcome);
    assert_eq!(fact.view().sequence(), 8);
    assert_eq!(fact.view().payload_type(), PAYLOAD_TYPE_TWIN_FACT);
}
