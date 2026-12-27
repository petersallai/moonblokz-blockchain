//! Story 9.2 — the FR49 chain-config replay (`api/replay.rs`; DEC-512,
//! DEC-448 narrowed): the builder and its credit check, the gate lift, the
//! replay ahead of a due fact block, and the FR53 ceiling.
//!
//! The world is the W6 genesis chain of node #0, the top: blocks #2..#5 are
//! its transfers and #6 a snapshot replaying #0 (FR50), so the next block
//! #7 drops the chain-config #1 and owes its replay.

use super::creation::PARKED;
use super::fact::LongStorage;
use super::pacing::instant;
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
        bc.creation_instant(now, Creation::Open, &mut None),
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
    super::logging::listen();
    let (outcome, next) = bc.on_tick(now);
    // Told once, however often it is tried.
    bc.on_tick(now);
    super::logging::said(
        &["not-created"],
        &["WARN not-created kind=chain-config seq=7 step=build cause=credit-overflow"],
    );
    assert!(
        !matches!(outcome, TickOutcome::SendCreatedBlock(_)),
        "{outcome:?}"
    );
    assert_eq!(bc.blocks.len(), stored, "nothing signed or stored");
    assert_eq!(
        bc.creation_instant(now, Creation::Open, &mut None),
        Some(now),
        "the replay is due now"
    );
    let next = instant(next);
    assert!(
        next.is_none_or(|t| t > now),
        "but the call returns no creation call at {now}: {next:?}"
    );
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
    super::logging::listen();
    let (outcome, _) = bc.on_tick(now);
    super::logging::said(
        &["not-created"],
        &["WARN not-created kind=chain-config seq=7 step=build cause=unreadable"],
    );
    assert!(
        !matches!(outcome, TickOutcome::SendCreatedBlock(_)),
        "{outcome:?}"
    );
    assert_eq!(bc.blocks.len(), stored, "nothing signed or stored");
    assert!(bc.blocks.get(c1).is_some(), "#1 kept");
    bc.storage.failing_slot = NONE_REF;
    super::logging::listen();
    let (outcome, _) = bc.on_tick(now);
    let replay = created(&bc, outcome);
    super::logging::tells_created(&replay, "chain-config", "0");
    assert_eq!(replay.view().payload(), b1.view().payload());
}

/// AC2 (FR49 / FR50, no lookahead; Story 9.3 AC2) — the obligation is the
/// next block's only: at the head #4 nothing drops (#5 < `W`), so with an
/// empty mempool no creation term is armed and the tick makes nothing,
/// though #6 will owe #0's balance replay; at the head #5 the tick makes
/// that balance replay at #6 — not #1's chain-config replay, owed by #7.
#[test]
fn no_replay_is_made_before_its_drop() {
    let (mut bc, _, b1) = ready_genesis_w6();
    let mut prev = b1.view().hash();
    let extend = |bc: &mut Chain16<W6Storage>, seq: u32, prev: [u8; 32]| {
        let block = transfer(seq, prev, 0, 5 + u64::from(seq));
        assert_eq!(receive(bc, &block), ReceiveBlockOutcome::AcceptedSilently);
        block.view().hash()
    };
    for seq in 2..=4 {
        prev = extend(&mut bc, seq, prev);
    }
    assert_eq!(bc.next_obligation, Some(TailObligation::None));
    let now = bc.t_accept;
    assert_eq!(bc.creation_instant(now, Creation::Open, &mut None), None);
    let stored = bc.blocks.len();
    let (outcome, _) = bc.on_tick(now);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(bc.blocks.len(), stored, "nothing made one block early");
    extend(&mut bc, 5, prev);
    assert_eq!(bc.next_obligation, Some(TailObligation::Balance));
    let now = bc.t_accept;
    let (outcome, _) = bc.on_tick(now);
    let replay = created(&bc, outcome);
    assert_eq!(
        (replay.view().sequence(), replay.view().payload_type()),
        (6, PAYLOAD_TYPE_BALANCE),
        "#0's balance replay, not #1's"
    );
}

/// AC2 (FR53, deferred-work 1058) — at the head `u32::MAX − 1` no block
/// follows. Node #0's twin `y` of the head (a self-transfer of nothing,
/// evaluable there) is held beside it, so a fact block is due at
/// `u32::MAX` (`due_twin_fact`). With the chain's own
/// obligation (its last drop owes nothing) and then with an owed
/// chain-config or balance replay (set directly), the gate stays closed, no creation
/// term is armed and the tick makes nothing: neither the fact block nor the
/// replay is built.
#[test]
fn no_replay_is_made_at_the_sequence_ceiling() {
    let (mut bc, x) = super::window::w6_extended_to_as(0, u32::MAX - 1);
    let parent: [u8; 32] = x.view().previous_hash().try_into().expect("32 bytes");
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let nt = NodeTransfer::new_signed(1, u32::MAX - 2, 0, 0, 0, TEST_TRANSFER_FEE, 0, &signer);
    let y = tx_block(u32::MAX - 1, parent, 0, |b| {
        b.add_node_transfer(&nt).ok().expect("add transfer");
    });
    assert_eq!(receive(&mut bc, &y), ReceiveBlockOutcome::AcceptedSilently);
    let head = bc.active_chain_head_idx;
    assert_eq!(
        bc.blocks.get(head).map(|entry| entry.sequence()),
        Some(u32::MAX - 1)
    );
    assert!(
        bc.due_twin_fact(head, u32::MAX).is_some(),
        "precondition: a fact due at u32::MAX"
    );
    assert_eq!(bc.next_obligation, Some(TailObligation::None));
    for owed in [
        TailObligation::None,
        TailObligation::ChainConfig,
        TailObligation::Balance,
    ] {
        bc.next_obligation = Some(owed);
        assert_eq!(
            bc.creation_gate_open(),
            Err(GateClosed::SequenceCeiling),
            "{owed:?}"
        );
        let now = bc.t_accept;
        assert_eq!(
            bc.creation_instant(now, Creation::Open, &mut None),
            None,
            "{owed:?}"
        );
        let stored = bc.blocks.len();
        let (outcome, _) = bc.on_tick(now);
        assert!(
            !matches!(outcome, TickOutcome::SendCreatedBlock(_)),
            "{owed:?}: {outcome:?}"
        );
        assert_eq!(bc.blocks.len(), stored, "{owed:?}: nothing stored");
    }
}

/// AC2 (FR45, deferred-work 1058; Story 9.3 AC2) — a due balance replay
/// goes before a due twin fact block: at the head #5, #6 drops node #0's
/// seed source #0, and with node #0's twin `y` of #5 held beside it a fact
/// block is due at #6; the tick makes the balance replay at #6, the next
/// tick #1's chain-config replay owed at #7, and the third the fact block at
/// #8 (`f ≤ s + H`). The Utxo half: Story 9.5's
/// `carry_forward::a_due_carry_forward_goes_before_a_due_fact_block`.
#[test]
fn a_due_balance_replay_goes_before_a_due_fact_block() {
    let (mut bc, _, b1) = ready_genesis_w6();
    let mut prev = b1.view().hash();
    let mut parent = prev;
    for seq in 2..=5 {
        let block = transfer(seq, prev, 0, 5 + u64::from(seq));
        assert_eq!(
            receive(&mut bc, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        parent = prev;
        prev = block.view().hash();
    }
    let y = transfer(5, parent, 0, 99);
    assert_eq!(receive(&mut bc, &y), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(bc.next_obligation, Some(TailObligation::Balance));
    let head = bc.active_chain_head_idx;
    assert!(
        bc.due_twin_fact(head, 6).is_some(),
        "precondition: a fact due at #6"
    );
    let now = bc.t_accept;
    assert_eq!(
        bc.creation_instant(now, Creation::Open, &mut None),
        Some(now),
        "the replay at once, no fill"
    );
    super::logging::listen();
    let (outcome, _) = bc.on_tick(now);
    let replay = created(&bc, outcome);
    super::logging::tells_created(&replay, "balance", "0");
    assert_eq!(
        (replay.view().sequence(), replay.view().payload_type()),
        (6, PAYLOAD_TYPE_BALANCE)
    );
    let now = bc.t_accept;
    let (outcome, _) = bc.on_tick(now);
    let config = created(&bc, outcome);
    assert_eq!(
        (config.view().sequence(), config.view().payload_type()),
        (7, PAYLOAD_TYPE_CHAIN_CONFIG)
    );
    let now = bc.t_accept;
    let (outcome, _) = bc.on_tick(now);
    let fact = created(&bc, outcome);
    assert_eq!(
        (fact.view().sequence(), fact.view().payload_type()),
        (8, PAYLOAD_TYPE_TWIN_FACT)
    );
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

/// The [`config_run_chain`] world's geometry: the head #22 owes nothing at
/// #23, and the blocks a run at #23 would drop at #24..=#26 are the
/// chain-config #8..=#10.
#[test]
fn the_config_run_chain_owes_chain_config_replays_above_p() {
    let (_, l, blocks) = config_run_chain(2);
    assert_eq!(l.next_obligation, Some(TailObligation::None));
    for (k, seq) in (8..=10).enumerate() {
        let view = blocks[seq].view();
        assert_eq!(view.payload_type(), PAYLOAD_TYPE_CHAIN_CONFIG, "#{seq}");
        assert_eq!(seq as u32 + TEST_W, CONFIG_RUN_P + 1 + k as u32);
    }
}

/// AC1, AC3 (FR27, FR29; DEC-459, M3, M4) — node #2's direct run at #23 on
/// [`config_run_chain`]: its positions #24..=#26 owe chain-config replays.
/// From the deviation's emission (`last_emit_ms`) the first replay is due
/// ID 27 later (`WaitUntil`, the registry's term), each next one ID 27 after
/// the previous; each is the override form, byte-equal to the block it
/// replays, and a peer admits it. At #26 the next position owes nothing:
/// with the package complete the evidence follows at once, never paced.
#[test]
fn the_direct_runs_replays_are_paced_by_fr29_and_the_evidence_is_not() {
    let (mut g, mut l, blocks) = config_run_chain(2);
    l.replenishment_at = PARKED;
    let d = deviation_after(&g, &blocks[22], 2, 1);
    for chain in [&mut g, &mut l] {
        assert_eq!(receive(chain, &d), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(l.active_open_run, CONFIG_RUN_P);
    let d_idx = l.active_chain_head_idx;
    accumulate(&mut l, &d, d_idx, 1);
    let delay = insertion_delay(&l);
    assert!(delay > 0, "precondition: a pacing delay");
    let mut emitted = l.t_accept;
    l.last_emit_ms = emitted;
    for k in 0..3usize {
        let tip = l.active_chain_head_idx;
        let due = emitted + delay;
        assert_eq!(
            l.run_step(due - 1),
            Some((tip, ApprovalStep::WaitUntil(due))),
            "replay {k}: paced"
        );
        let (outcome, next) = l.on_tick(due - 1);
        assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
        assert_eq!(instant(next), Some(due), "the run term");
        let (outcome, _) = l.on_tick(due);
        let replay = created(&l, outcome);
        let view = replay.view();
        assert_eq!(view.sequence(), CONFIG_RUN_P + 1 + k as u32);
        assert_eq!(view.payload(), blocks[8 + k].view().payload(), "byte-equal");
        assert_eq!(
            (
                view.creator(),
                view.first_voted_node(),
                view.consumed_votes(),
                view.consumed_votes_from_first_voted_node()
            ),
            (2, 2, 0, 0),
            "the override form"
        );
        assert_eq!(l.last_emit_ms, due);
        assert_eq!(
            receive(&mut g, &replay),
            ReceiveBlockOutcome::AcceptedSilently,
            "a peer admits replay {k}"
        );
        emitted = due;
    }
    assert_eq!(l.run_step(emitted), None, "incomplete: hold");
    let (_, r_eff, _) = l.approval.counts();
    let members: std::vec::Vec<u32> = l.approval.members().to_vec();
    for &member in &members[1..usize::from(r_eff)] {
        assert_eq!(
            intake(
                &mut l,
                &support_by(member, 2, CONFIG_RUN_P, d.view().hash())
            ),
            ReceiveSupportOutcome::Accepted
        );
    }
    let tip = l.active_chain_head_idx;
    assert_eq!(l.run_step(emitted), Some((tip, ApprovalStep::Evidence)));
    let (outcome, _) = l.on_tick(emitted);
    let evidence = created(&l, outcome);
    assert_eq!(evidence.view().payload_type(), PAYLOAD_TYPE_APPROVAL);
    assert_eq!(evidence.view().sequence(), CONFIG_RUN_P + 4);
    // AC11 (deferred-work 675): the run's obligated positions end at the
    // clean slot, where the evidence lands, within `p + H`.
    let at = evidence.view().sequence();
    assert!(crate::api::evidence::is_clean_slot(at, Some(TEST_H)));
    assert!(at <= CONFIG_RUN_P + TEST_H);
    assert_eq!(
        receive(&mut g, &evidence),
        ReceiveBlockOutcome::AcceptedSilently,
        "a peer admits the evidence over the replays"
    );
}

/// AC3, AC4, AC9 (DEC-200's off-chain case, DEC-513, RD-B) — node #2's
/// deviation `d` at #23 is held beside node #0's deviation `y` on the
/// same `u`, which outweighs it by value (no hash tie). The local run on `d` owes the drop at its #24: the
/// classification at the off-chain tip is ChainConfig (exact off the active
/// branch, DEC-513), so
/// the run step paces a replay there (FR29), built on `d` in the override
/// form, handed out while it stays a side block, and admitted by a peer.
/// Its replays judged (Connected), the complete package's evidence is built
/// on the own tip #26 (RD-B) and switches the node to `d`'s branch.
#[test]
fn the_sibling_runs_replays_are_built_at_its_off_chain_tip() {
    let (mut g, mut l, blocks) = config_run_chain(2);
    l.replenishment_at = PARKED;
    let d = deviation_after(&g, &blocks[22], 2, 1);
    let y = deviation_after(&g, &blocks[22], 0, 4);
    assert!(
        g.vote_engine.accumulated_vote_of(0) > g.vote_engine.accumulated_vote_of(2),
        "precondition: y outweighs d by value, never by a hash tie"
    );
    for chain in [&mut g, &mut l] {
        for block in [&d, &y] {
            assert_eq!(receive(chain, block), ReceiveBlockOutcome::AcceptedSilently);
        }
    }
    assert_eq!(
        head_of(&l),
        (CONFIG_RUN_P, y.view().hash()),
        "y the heavier"
    );
    let d_idx = slot(&l, &d);
    assert!(!l.blocks.get(d_idx).expect("d").is_on_active_chain());
    accumulate(&mut l, &d, d_idx, 1);
    let (tip, obligation) = l.evidence_run_tip(d_idx, CONFIG_RUN_P).expect("a tip");
    assert_eq!(
        (tip, obligation),
        (d_idx, Ok(TailObligation::ChainConfig)),
        "DEC-513: exact off the active branch"
    );
    let delay = insertion_delay(&l);
    let mut emitted = l.t_accept;
    l.last_emit_ms = emitted;
    let mut own = Block::from_bytes(d.view().serialized_bytes())
        .ok()
        .expect("d");
    for k in 0..3usize {
        let due = emitted + delay;
        let tip = slot(&l, &own);
        assert_eq!(
            l.run_step(due),
            Some((tip, ApprovalStep::Replay)),
            "replay {k}"
        );
        assert_eq!(
            l.dropped_by_extension(tip, l.snake_chain_tail_idx, TEST_W),
            Ok(Some(slot(&l, &blocks[8 + k]))),
            "DEC-513: the exact block above the active tail"
        );
        let (outcome, _) = l.on_tick(due);
        let replay = created(&l, outcome);
        let view = replay.view();
        assert_eq!(
            view.previous_hash(),
            &own.view().hash()[..],
            "on the own tip"
        );
        assert_eq!(view.payload(), blocks[8 + k].view().payload());
        assert_eq!((view.creator(), view.first_voted_node()), (2, 2));
        assert_eq!(
            status_of(&l, &replay),
            Some(BlockStatus::Connected),
            "a judged side block"
        );
        assert_eq!(
            receive(&mut g, &replay),
            ReceiveBlockOutcome::AcceptedSilently,
            "a peer admits replay {k}"
        );
        emitted = due;
        own = replay;
    }
    let (_, r_eff, _) = l.approval.counts();
    let members: std::vec::Vec<u32> = l.approval.members().to_vec();
    for &member in &members[1..usize::from(r_eff)] {
        assert_eq!(
            intake(
                &mut l,
                &support_by(member, 2, CONFIG_RUN_P, d.view().hash())
            ),
            ReceiveSupportOutcome::Accepted
        );
    }
    let own_idx = slot(&l, &own);
    assert_eq!(l.run_step(emitted), Some((own_idx, ApprovalStep::Evidence)));
    let (outcome, _) = l.on_tick(emitted);
    let evidence = created(&l, outcome);
    assert_eq!(evidence.view().payload_type(), PAYLOAD_TYPE_APPROVAL);
    assert_eq!(evidence.view().previous_hash(), &own.view().hash()[..]);
    assert_eq!(head_of(&l), (CONFIG_RUN_P + 4, evidence.view().hash()));
    assert_eq!(
        receive(&mut g, &evidence),
        ReceiveBlockOutcome::AcceptedSilently,
        "a peer admits the evidence"
    );
    assert_eq!(head_of(&g), head_of(&l), "and switches to d's branch");
}

/// AC9 (DEC-513) — on [`config_run_chain`] carried to #23 by the top, #24
/// drops the chain-config #8. Node #0's deviation-form replay `y` at #24
/// carries it on the active side; node #2's own replay `d` at #24 is its
/// DEC-200 sibling, held beside the heavier `y` (by value, no hash tie).
/// Both classifications give ChainConfig off the active branch: a peer's
/// `extension_preserves` admits `d` as preserving its drop (support), and
/// the local `evidence_run_tip` classifies `d`'s next position (#25 drops
/// #9) as ChainConfig. The run carries that replay on `d`, a peer admits it.
#[test]
fn a_sibling_owes_the_chain_config_replay_its_active_twin_carried() {
    let (mut g, mut l, blocks) = config_run_chain(2);
    l.replenishment_at = PARKED;
    let a23 = by_top(
        &g,
        &tx_block(23, blocks[22].view().hash(), 0, votes_to(23, 4, 1, 1023)),
    );
    for chain in [&mut g, &mut l] {
        assert_eq!(receive(chain, &a23), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert!(
        g.vote_engine.accumulated_vote_of(0) > g.vote_engine.accumulated_vote_of(2),
        "precondition: y outweighs d by value, never by a hash tie"
    );
    let template = chain_config_anchor_block(24, a23.view().hash());
    let d = deviation_on(&g, &template, 2);
    let y = deviation_on(&g, &template, 0);
    // The owed replay arms the grace schedule (DEC-535), so a peer may
    // support either deviation.
    for chain in [&mut g, &mut l] {
        for block in [&d, &y] {
            assert!(matches!(
                receive(chain, block),
                ReceiveBlockOutcome::AcceptedSilently
                    | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
            ));
        }
    }
    assert_eq!(head_of(&l), (24, y.view().hash()), "y carries the replay");
    let dropped = slot(&g, &blocks[8]);
    assert_eq!(g.tail_obligation(dropped), Ok(TailObligation::ChainConfig));
    assert!(
        g.extension_preserves(slot(&g, &d), dropped),
        "a peer: d preserves its drop"
    );
    let d_idx = slot(&l, &d);
    accumulate(&mut l, &d, d_idx, 1);
    assert_eq!(
        l.evidence_run_tip(d_idx, 24),
        Some((d_idx, Ok(TailObligation::ChainConfig))),
        "the local run: #25 drops #9"
    );
    l.last_emit_ms = l.t_accept;
    let due = l.t_accept + insertion_delay(&l);
    let (outcome, _) = l.on_tick(due);
    let replay = created(&l, outcome);
    assert_eq!(replay.view().sequence(), 25);
    assert_eq!(replay.view().previous_hash(), &d.view().hash()[..]);
    assert_eq!(replay.view().payload(), blocks[9].view().payload());
    assert_eq!(
        receive(&mut g, &replay),
        ReceiveBlockOutcome::AcceptedSilently,
        "a peer admits the sibling's replay"
    );
}

// --- AC5 / AC6: the sibling past the opener (DEC-534), grace arming (DEC-535)

/// AC1 (the fallback's form), AC6 (DEC-535, `armedFallbackMakesTheReplayTest`)
/// — on [`replay_world`] the top (node #4) is silent and every mempool is
/// empty. The owed replay arms the schedule, so rank 1 (node #0) makes it at
/// its first rank instant in deviation form (`first_voted_node` the top,
/// both grown snapshots), byte-equal to #8, opens its accumulator and stamps
/// the emission. A peer with an empty mempool (node #3, no `grace_admits`
/// override) admits it and sends its support.
#[test]
fn a_silent_tops_replay_is_made_by_rank_one_in_deviation_form() {
    roomy(rank_one_replays);
}

fn rank_one_replays() {
    let (_, mut l, blocks) = replay_world(0);
    assert_eq!(l.grace_state, GraceState::Armed, "armed by the owed replay");
    assert_eq!(l.mempool.entry_count(), 0);
    assert_eq!(crate::creator::rank_of(&l.vote_engine, 0), 1);
    let at = l.rank_instant(1).expect("rank 1's instant");
    let (top_cv, own_cv) = (grown_of(&l, 4), grown_of(&l, 0));
    let (outcome, next) = l.on_tick(at - 1);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(instant(next), Some(at), "the creation term");
    super::logging::listen();
    let (outcome, _) = l.on_tick(at);
    let replay = created(&l, outcome);
    super::logging::tells_created(&replay, "chain-config", "1");
    super::logging::told_once("INFO approval state=opened", &replay, "needed=3");
    let view = replay.view();
    assert_eq!(view.payload(), blocks[8].view().payload(), "byte-equal");
    assert_eq!(
        (
            view.sequence(),
            view.creator(),
            view.first_voted_node(),
            view.consumed_votes(),
            view.consumed_votes_from_first_voted_node()
        ),
        (24, 0, 4, own_cv, top_cv),
        "the deviation form"
    );
    assert_eq!(l.approval.deviation(), Some((24, &view.hash())));
    assert_eq!(l.last_emit_ms, at, "the accumulator's emission");

    let mut peer = peer_of(3, &blocks);
    assert_eq!(peer.mempool.entry_count(), 0);
    let t = peer
        .rank_instant(1)
        .expect("the peer's schedule is armed too");
    let (outcome, _) = peer.receive_block(replay.view(), t);
    let ReceiveBlockOutcome::AcceptedAndSendSupport(support) = outcome else {
        panic!("a support: {outcome:?}");
    };
    assert_eq!(
        (support.supporter_node_id, support.proposer_node_id),
        (3, 0)
    );
    assert_eq!(head_of(&peer), (24, replay.view().hash()));
}

/// AC3 (FR29, DEC-459, M3) — a direct run paced from the production stamp:
/// on [`replay_world`] rank 1 (node #0) makes the silent top's replay of #8
/// at #24 through `on_tick` at its rank instant, in deviation form; its
/// admission at the head opens the accumulator and stamps the emission
/// (`admit_own_head`). The run's #25 drops the chain-config #9, so its first
/// replay is `WaitUntil(emission + ID 27)`: one ms before, the tick makes
/// nothing and returns that instant; at it, the override-form replay of #9
/// is made on `d`, the active head. No step of the test sets `last_emit_ms`.
#[test]
fn a_direct_runs_first_replay_is_paced_from_the_deviations_emission() {
    roomy(direct_run_from_emission);
}

fn direct_run_from_emission() {
    let (_, mut l, blocks) = replay_world(0);
    let at = l.rank_instant(1).expect("rank 1's instant");
    let (outcome, _) = l.on_tick(at);
    let d = created(&l, outcome);
    assert_eq!((d.view().sequence(), d.view().creator()), (24, 0));
    assert_ne!(d.view().first_voted_node(), 0, "precondition: a deviation");
    assert_eq!(l.active_open_run, 24, "the direct run at p = 24");
    let d_idx = l.active_chain_head_idx;
    let due = at + insertion_delay(&l);
    assert!(due > at, "precondition: a pacing delay");
    assert_eq!(
        l.run_step(due - 1),
        Some((d_idx, ApprovalStep::WaitUntil(due))),
        "paced from d's emission"
    );
    let (outcome, next) = l.on_tick(due - 1);
    assert!(
        !matches!(outcome, TickOutcome::SendCreatedBlock(_)),
        "{outcome:?}"
    );
    assert_eq!(instant(next), Some(due), "the run term");
    let (outcome, _) = l.on_tick(due);
    let replay = created(&l, outcome);
    let view = replay.view();
    assert_eq!(view.sequence(), 25);
    assert_eq!(view.previous_hash(), &d.view().hash()[..]);
    assert_eq!(view.payload(), blocks[9].view().payload(), "byte-equal");
    assert_eq!(
        (
            view.creator(),
            view.first_voted_node(),
            view.consumed_votes(),
            view.consumed_votes_from_first_voted_node()
        ),
        (0, 0, 0, 0),
        "the override form"
    );
    assert_eq!(head_of(&l), (25, view.hash()));
}

/// AC6 contrast (`silentTopStallsTest`) — at #22 nothing is owed at #23 and
/// the mempool is empty: the schedule stays unarmed, rank 1 gets no
/// instant, and the node has no call to make (its replenishment request is
/// parked).
#[test]
fn nothing_owed_and_an_empty_mempool_arm_no_fallback() {
    let (_, mut l, _) = config_run_chain(0);
    l.replenishment_at = PARKED;
    assert_eq!(l.next_obligation, Some(TailObligation::None));
    assert_eq!(l.grace_state, GraceState::Unarmed);
    assert_eq!(l.rank_instant(1), None);
    let (outcome, next) = l.on_tick(l.t_accept + 1_000_000);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert!(
        matches!(instant(next), None | Some(PARKED)),
        "no call but the parked request"
    );
}

/// AC5 (DEC-534, `siblingPastTheOpenerConvergesTest`), AC6 (DEC-535 run
/// case, `armedSiblingMakesTheReplayTest`) — node #0's replay run at #24 is
/// past its opener (its replay of #9 at #25 is the head) and node #0 is
/// silent. Node #1's schedule, unarmed, is armed by the run case alone
/// (block `p − W` = #8 is a chain-config block; empty mempool). At its rank
/// instant node #1 makes the sibling of `d1` (its payload, node #1's
/// snapshot at #23), opens its own accumulator and carries its run: the
/// replays of #9 and #10, paced by FR29, then the evidence at #27, which
/// switches node #1 to its branch. A peer admits every block and follows.
#[test]
fn a_silent_proposer_past_its_opener_gets_a_sibling_that_converges() {
    roomy(sibling_converges);
}

fn sibling_converges() {
    let (mut g, mut l, blocks) = quiet_replay_run(1);
    let d1 = &blocks[24];
    l.grace_state = GraceState::Unarmed;
    let (outcome, _) = l.on_tick(l.t_accept);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(l.grace_state, GraceState::Armed, "the run case arms it");
    assert_eq!(l.mempool.entry_count(), 0);
    // Node #1 is rank 2 by the order at `p − 1` (#23, [`replay_world`]).
    let at = l.rank_instant(2).expect("an instant");
    let (outcome, _) = l.on_tick(at);
    let sibling = created(&l, outcome);
    let view = sibling.view();
    assert_eq!(
        (view.sequence(), view.creator(), view.first_voted_node()),
        (24, 1, d1.view().first_voted_node())
    );
    assert_eq!(view.previous_hash(), &blocks[23].view().hash()[..]);
    assert_eq!(view.payload(), d1.view().payload(), "d1's content");
    assert_eq!(l.approval.deviation(), Some((24, &view.hash())));
    assert!(matches!(
        receive(&mut g, &sibling),
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    let (_, r_eff, _) = l.approval.counts();
    let members: std::vec::Vec<u32> = l.approval.members().to_vec();
    for &member in &members[..usize::from(r_eff)] {
        assert_eq!(
            intake(&mut l, &support_by(member, 1, 24, view.hash())),
            ReceiveSupportOutcome::Accepted
        );
    }
    let delay = insertion_delay(&l);
    assert_eq!(
        l.run_step(at + delay - 1),
        Some((slot(&l, &sibling), ApprovalStep::WaitUntil(at + delay))),
        "FR29: the sibling's emission is the replay term's origin"
    );
    let mut emitted = at;
    let mut own = Block::from_bytes(view.serialized_bytes())
        .ok()
        .expect("sibling");
    for k in 0..2usize {
        let due = emitted + delay;
        let (outcome, _) = l.on_tick(due);
        let replay = created(&l, outcome);
        assert_eq!(replay.view().sequence(), 25 + k as u32);
        assert_eq!(replay.view().previous_hash(), &own.view().hash()[..]);
        assert_eq!(replay.view().payload(), blocks[9 + k].view().payload());
        assert!(matches!(
            receive(&mut g, &replay),
            ReceiveBlockOutcome::AcceptedSilently
        ));
        emitted = due;
        own = replay;
    }
    let (outcome, _) = l.on_tick(emitted);
    let evidence = created(&l, outcome);
    assert_eq!(evidence.view().payload_type(), PAYLOAD_TYPE_APPROVAL);
    assert_eq!(head_of(&l), (27, evidence.view().hash()), "switched");
    assert_eq!(
        receive(&mut g, &evidence),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&g), head_of(&l), "a peer follows: converged");
}

/// AC5 (DEC-496; the as-built freeze on a variant with no sibling) — past
/// the opener the top is still excluded: the top at #23 (node #4) makes no
/// sibling of node #0's quiet replay run, however late, and the run stays
/// frozen at its head.
#[test]
fn the_top_makes_no_sibling_past_the_opener() {
    roomy(top_makes_no_sibling);
}

fn top_makes_no_sibling() {
    let (_, mut l, _) = quiet_replay_run(4);
    let late = l.t_accept + 10_000_000;
    let (outcome, _) = l.on_tick(late);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(l.approval.deviation(), None);
    assert_eq!(head_of(&l).0, 25, "with no sibling the run stays frozen");
}

// --- AC7: the evidence watermark at `p − 1` (DEC-514) -------------------------

/// AC7 (DEC-514) — node #1 (a zero-vote proposer) deviates at #28 with `d`,
/// which registers node #6; node #3's heavier deviation `y` at #28 registers
/// nobody, so on the active branch the watermark stays 5 while on `d`'s it
/// is 6. The builder (at the active head) and the validator (at `d`, the
/// evidence's parent) both read the range at `p − 1` (5): the evidence on
/// `d` at #29 is accepted by a peer's switch walk and in a fresh node's FR3
/// pass over `d`'s branch.
#[test]
fn a_registration_inside_the_siblings_d_keeps_the_evidence_valid() {
    roomy(watermark_evidence);
}

fn watermark_evidence() {
    let (mut g, mut l, blocks) = watermark_world();
    let prev = blocks[27].view().hash();
    assert_eq!(l.node_info.max_known_node_id(), 5);
    assert_eq!(
        l.vote_engine.accumulated_vote_of(1),
        0,
        "a zero-vote proposer"
    );
    assert!(
        l.vote_engine.accumulated_vote_of(3) > 0,
        "y outweighs d by value"
    );
    let reg = registration_tx(27, 0, 6, 0x36);
    let d = deviation_on(
        &g,
        &tx_block(28, prev, 0, |b| {
            b.add_registration(&reg).ok().expect("add registration");
        }),
        1,
    );
    let y = deviation_on(&g, &tx_block(28, prev, 0, votes_to(28, 2, 1, 2028)), 3);
    for chain in [&mut g, &mut l] {
        for block in [&d, &y] {
            assert!(matches!(
                receive(chain, block),
                ReceiveBlockOutcome::AcceptedSilently
                    | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
            ));
        }
    }
    assert_eq!(head_of(&l), (28, y.view().hash()), "y the heavier");
    assert_eq!(l.node_info.max_known_node_id(), 5, "the active branch's");
    let d_idx = slot(&l, &d);
    accumulate(&mut l, &d, d_idx, 1);
    let (_, r_eff, _) = l.approval.counts();
    let members: std::vec::Vec<u32> = l.approval.members().to_vec();
    for &member in &members[1..usize::from(r_eff)] {
        assert_eq!(
            intake(&mut l, &support_by(member, 1, 28, d.view().hash())),
            ReceiveSupportOutcome::Accepted
        );
    }
    let now = l.t_accept;
    assert_eq!(l.run_step(now), Some((d_idx, ApprovalStep::Evidence)));
    let (outcome, _) = l.on_tick(now);
    let evidence = created(&l, outcome);
    assert_eq!(evidence.view().sequence(), 29);
    assert_eq!(head_of(&l), (29, evidence.view().hash()), "switched to d");
    assert_eq!(l.node_info.max_known_node_id(), 6, "d's registration");
    assert_eq!(
        receive(&mut g, &evidence),
        ReceiveBlockOutcome::AcceptedSilently,
        "a peer's switch walk accepts the evidence"
    );
    assert_eq!(head_of(&g), head_of(&l));

    let mut fresh = local_node(3, long_storage(3));
    let mut tip = NONE_REF;
    for block in [&blocks[1], &blocks[0]]
        .into_iter()
        .chain(&blocks[2..])
        .chain([&d, &evidence])
    {
        tip = match fresh.tier1_admit(&block.view(), &block.view().hash()) {
            Ok(idx) => idx,
            Err(_) => panic!("admitted"),
        };
    }
    assert!(
        fresh.run_processing_pass(tip).is_ok(),
        "the FR3 pass accepts the evidence"
    );
    assert_eq!(fresh.node_info.max_known_node_id(), 6);
}

// --- AC8: the Tier 2 ChainConfig kind check (DEC-515) -------------------------

/// AC8 (DEC-515) — at side intake a block of `y`'s run at #24, where the
/// drop is the chain-config #8, is refused unless it is a chain-config
/// block: a transaction block is evidence (`TailDropUnpreserved`) and
/// nothing is stored; the chain-config replay is admitted, Connected.
#[test]
fn a_side_block_at_a_config_drop_must_be_a_config_block_at_intake() {
    roomy(|| {
        let (mut l, blocks, y) = side_run_world();
        let prev = y.view().hash();
        let bad = run_block_of_zero(&tx_block(24, prev, 0, votes_to(24, 2, 1, 4024)));
        let free = l.blocks.next_free_index().expect("a free slot");
        assert_eq!(
            receive(&mut l, &bad),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
        );
        assert_eq!(l.blocks.next_free_index(), Some(free), "nothing stored");
        let good = run_block_of_zero(&chain_config_anchor_block(24, prev));
        assert_eq!(
            receive(&mut l, &good),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(status_of(&l, &good), Some(BlockStatus::Connected));
        assert_eq!(
            head_of(&l).1,
            blocks[23].view().hash(),
            "still a side branch"
        );
    });
}

/// AC8 (DEC-515) — the same transaction block arriving before `y` is held,
/// and the connect walk that `y`'s arrival runs refuses and deletes it.
#[test]
fn a_side_block_at_a_config_drop_is_refused_in_the_connect_walk() {
    roomy(|| {
        let (mut g, mut l, mut blocks) = config_run_chain(2);
        let prev = blocks[22].view().hash();
        let y = deviation_on(&g, &tx_block(23, prev, 0, votes_to(23, 1, 1, 3023)), 0);
        top_through(&mut g, &mut l, &mut blocks, 23);
        let bad = run_block_of_zero(&tx_block(24, y.view().hash(), 0, votes_to(24, 2, 1, 4024)));
        assert_eq!(
            receive(&mut l, &bad),
            ReceiveBlockOutcome::AcceptedSilently,
            "held"
        );
        assert!(status_of(&l, &bad).is_some());
        assert_eq!(receive(&mut l, &y), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(status_of(&l, &bad), None, "refused and deleted in the walk");
        assert_eq!(status_of(&l, &y), Some(BlockStatus::Connected));
    });
}

/// AC8 (DEC-515's scope) — a Balance drop is still not judged at Tier 2:
/// on the chain carried to #30, node #0's deviation `y` at #31 opens a side
/// run whose #32 drops #16 (node #0's balance, its seed source); a
/// transaction block there is admitted as a side block, left to Tier 3 (9.3).
#[test]
fn a_side_block_at_a_seed_source_drop_is_not_judged_at_tier_2() {
    roomy(|| {
        let (mut g, mut l, mut blocks) = config_run_chain(2);
        top_through(&mut g, &mut l, &mut blocks, 30);
        let prev = blocks[30].view().hash();
        let y = deviation_on(&g, &tx_block(31, prev, 0, votes_to(31, 1, 1, 3031)), 0);
        top_through(&mut g, &mut l, &mut blocks, 31);
        assert_eq!(receive(&mut l, &y), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(blocks[16].view().payload_type(), PAYLOAD_TYPE_BALANCE);
        let x = run_block_of_zero(&tx_block(32, y.view().hash(), 0, votes_to(32, 2, 1, 4032)));
        assert_eq!(receive(&mut l, &x), ReceiveBlockOutcome::AcceptedSilently);
        assert!(status_of(&l, &x).is_some(), "stored: Tier 3 judges it");
    });
}

/// AC8 (DEC-515's scope) — a Utxo drop is still not judged at Tier 2: the
/// top mints two UTXO outputs above the custodian fee at #28 and carries the
/// chain to #43 (node #0 its top there); node #1's deviation `y` at #43 opens
/// a side run whose #44 drops the unspent mint, owing its carry-forward
/// (FR51). Node #1's transaction block there carries none, yet Tier 2 passes
/// it: a Connected side block, the binding left to Tier 3 (Story 9.5's
/// carry-forward check, DEC-515's scope kept).
#[test]
fn a_side_block_at_a_utxo_drop_is_not_judged_at_tier_2() {
    roomy(|| {
        let (mut g, mut l, mut blocks) = config_run_chain(2);
        top_through(&mut g, &mut l, &mut blocks, 27);
        let mint_tx = utxo_tx_vote(
            1,
            28,
            &[],
            Some((0, 100 + 3 * CX_FEE)),
            &[Ok(60 + CX_FEE), Ok(40 + CX_FEE)],
        );
        let prev = blocks[27].view().hash();
        let mint = by_top(&g, &complex_tx_block(28, prev, 0, 0, &[&mint_tx]));
        for chain in [&mut g, &mut l] {
            assert_eq!(
                receive(chain, &mint),
                ReceiveBlockOutcome::AcceptedSilently,
                "the mint"
            );
        }
        blocks.push(mint);
        top_through(&mut g, &mut l, &mut blocks, 42);
        let prev = blocks[42].view().hash();
        let y = deviation_on(&g, &tx_block(43, prev, 0, votes_to(43, 3, 1, 3043)), 1);
        top_through(&mut g, &mut l, &mut blocks, 43);
        assert_eq!(receive(&mut l, &y), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(
            l.tail_obligation(slot(&l, &blocks[28])),
            Ok(TailObligation::Utxo),
            "precondition: #44 owes the mint's carry-forward"
        );
        let x = reheader(
            &tx_block(44, y.view().hash(), 0, votes_to(44, 2, 1, 4044)),
            1,
            0,
            1,
            0,
            key_of(1),
        );
        assert_eq!(
            tail_drop_binding(TailObligation::Utxo, &x.view()),
            TailBinding::Invalid,
            "precondition: x does not preserve the drop"
        );
        assert_eq!(receive(&mut l, &x), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(
            status_of(&l, &x),
            Some(BlockStatus::Connected),
            "stored and passed: Tier 3 judges the binding"
        );
        assert_eq!(head_of(&l).1, blocks[43].view().hash(), "a side block");
    });
}

// --- AC10: one twin scan per root (DEC-532) -----------------------------------

/// The twin scans `body` runs on this thread.
fn twin_scans(body: impl FnOnce()) -> u32 {
    use crate::approval::test_seams::{TWIN_SCANS, counted};
    let before = counted(&TWIN_SCANS);
    body();
    counted(&TWIN_SCANS) - before
}

/// AC10 (DEC-532) — the local node is the top (node #3 at #22), so both the
/// grace origin and the creation term ask whether a fact block is due: a
/// non-tick root (a duplicate block's intake) with the schedule unarmed and
/// an empty fill scans once; a tick that created nothing hands its scan to
/// the settle, once in all; a root with a due chain-config replay scans
/// nothing (the replay goes first, DEC-535 arms without the scan).
#[test]
fn one_twin_scan_per_root() {
    roomy(|| {
        let (_, mut l, blocks) = config_run_chain(3);
        l.replenishment_at = PARKED;
        assert_eq!(l.vote_engine.top_creator(), Some(3));
        assert_eq!(l.grace_state, GraceState::Unarmed);
        assert_eq!(l.mempool.entry_count(), 0);
        let now = l.t_accept;
        let scans = twin_scans(|| {
            let (outcome, _) = l.receive_block(blocks[22].view(), now);
            assert!(!matches!(outcome, ReceiveBlockOutcome::Rejected(_)));
        });
        assert_eq!(scans, 1, "a non-tick root");
        let scans = twin_scans(|| {
            let (outcome, _) = l.on_tick(now);
            assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
        });
        assert_eq!(scans, 1, "a tick that created nothing");

        let (_, mut l, blocks) = replay_world(4);
        let now = l.t_accept;
        // Unarmed, as after a restart (`replay_world` leaves it Armed).
        assert_eq!(l.next_obligation, Some(TailObligation::ChainConfig));
        l.grace_state = GraceState::Unarmed;
        let scans = twin_scans(|| {
            let (outcome, _) = l.receive_block(blocks[23].view(), now);
            assert!(!matches!(outcome, ReceiveBlockOutcome::Rejected(_)));
        });
        assert_eq!(scans, 0, "a due replay needs no scan");
        assert_eq!(l.grace_state, GraceState::Armed, "armed by the due replay");
    });
}

// --- AC11: verification-only items, pinned ------------------------------------

/// AC11 (AC5) — on [`replay_world`] (#24 owes #8's chain-config replay) a
/// Ready node refuses an inbound extension that is no chain-config block
/// (the extension gate's `TailDropUnpreserved`, evidence, nothing stored)
/// and a chain-config block of other content (the step's
/// `ChainConfigMismatch`); the byte-equal replay is admitted.
#[test]
fn a_ready_node_refuses_an_extension_that_does_not_replay_the_config() {
    roomy(|| {
        let (g, mut l, blocks) = replay_world(2);
        let prev = blocks[23].view().hash();
        let not_config = by_top(&g, &tx_block(24, prev, 0, votes_to(24, 1, 1, 5024)));
        let free = l.blocks.next_free_index().expect("a free slot");
        assert_eq!(
            receive(&mut l, &not_config),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
            "the extension's FR48 gate: TailDropUnpreserved"
        );
        assert_eq!(l.blocks.next_free_index(), Some(free), "nothing stored");
        let other = by_top(
            &g,
            &chain_config_block_from(24, prev, &mut window_config_builder(2 * TEST_W)),
        );
        assert_ne!(other.view().payload(), blocks[8].view().payload());
        assert_eq!(
            step_reason(&mut l, &other),
            Some(ValidationReason::ChainConfigMismatch)
        );
        let replay = by_top(&g, &chain_config_anchor_block(24, prev));
        assert_eq!(
            receive(&mut l, &replay),
            ReceiveBlockOutcome::AcceptedSilently
        );
    });
}

/// AC11 (deferred-work 635; FR29's order) — inside the FR3 pass an evidence
/// at a run position that owes a chain-config replay is refused: node #2's
/// run at #23 owes #8's replay at #24, and an evidence built straight on
/// `d` there (bypassing the run step) is condemned by a fresh node's pass.
/// FR48's kind binding is what keeps the order: an evidence is not the
/// chain-config block the drop of #8 requires (`TailDropUnpreserved`).
#[test]
fn the_fr3_pass_refuses_an_evidence_over_an_owed_replay() {
    roomy(|| {
        let (g, mut l, blocks) = config_run_chain(2);
        let d = deviation_after(&g, &blocks[22], 2, 1);
        assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
        let d_idx = l.active_chain_head_idx;
        accumulate(&mut l, &d, d_idx, 1);
        let (_, r_eff, _) = l.approval.counts();
        let members: std::vec::Vec<u32> = l.approval.members().to_vec();
        for &member in &members[1..usize::from(r_eff)] {
            assert_eq!(
                intake(
                    &mut l,
                    &support_by(member, 2, CONFIG_RUN_P, d.view().hash())
                ),
                ReceiveSupportOutcome::Accepted
            );
        }
        assert_eq!(l.next_obligation, Some(TailObligation::ChainConfig));
        let evidence = l.build_evidence_block(d_idx).expect("built on d");
        assert_eq!(evidence.view().sequence(), CONFIG_RUN_P + 1);
        let mut fresh = local_node(3, long_storage(3));
        let mut tip = NONE_REF;
        for block in [&blocks[1], &blocks[0]]
            .into_iter()
            .chain(&blocks[2..])
            .chain([&d, &evidence])
        {
            tip = match fresh.tier1_admit(&block.view(), &block.view().hash()) {
                Ok(idx) => idx,
                Err(_) => panic!("admitted at Tier 1"),
            };
        }
        assert!(
            matches!(
                fresh.run_processing_pass(tip),
                Err(ProcessingError::Invalid {
                    reason: ValidationReason::TailDropUnpreserved,
                    ..
                })
            ),
            "the pass condemns it by the kind binding"
        );
    });
}

/// AC6 (FR36, DEC-537; closes deferred-work 1131, Story 9.2 code review
/// RD1) — an off-chain run's replay checks the credit on its own branch's
/// exact state: node #2's run on its deviation `d` at #23, which carries
/// node #0's payment to node #2, is held beside the heavier `y`, so the
/// active head's balance of node #2 lacks both the payment and `d`'s
/// credit. The branch's balance is read off a peer that holds `d` alone.
/// With it plus the replay's credit overflowing by one the replay at #24 is
/// refused (nothing stored) — where RD1's approximation (the active balance
/// plus `d`'s credit, without the payment) would have made it; one unit
/// less, it is made.
#[test]
fn an_off_chain_runs_replay_checks_the_credit_on_its_own_branch() {
    roomy(|| {
        let (g, mut l, blocks) = config_run_chain(2);
        l.replenishment_at = PARKED;
        let pays_two = transfer_vote(CONFIG_RUN_P, blocks[22].view().hash(), 2, 1000, 1);
        let d = deviation_on(&g, &pays_two, 2);
        let y = deviation_after(&g, &blocks[22], 0, 4);
        for block in [&d, &y] {
            assert_eq!(
                receive(&mut l, block),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        assert_eq!(
            head_of(&l),
            (CONFIG_RUN_P, y.view().hash()),
            "y the heavier"
        );
        let mut branch = peer_on(3, long_storage(3), &blocks);
        assert_eq!(
            receive(&mut branch, &d),
            ReceiveBlockOutcome::AcceptedSilently
        );
        let on_branch = branch.node_info.balance_of(2);
        let active = l.node_info.balance_of(2);
        assert!(
            on_branch > active + 1000,
            "precondition: d's payment and credit"
        );
        let d_idx = slot(&l, &d);
        accumulate(&mut l, &d, d_idx, 1);
        let (_, _, mined) = l.creation_parameters().expect("parameters");
        let reward = l
            .chain_config
            .active_configuration()
            .expect("configured")
            .replay_block_reward();
        let credit = u64::from(mined) + reward;
        // The branch's balance plus the replay's credit is `u64::MAX + 1`.
        let raise = u64::MAX - on_branch - credit + 1;
        l.node_info.credit(2, raise);
        let due = l.t_accept + insertion_delay(&l);
        l.last_emit_ms = l.t_accept;
        let stored = l.blocks.len();
        super::logging::listen();
        let (outcome, _) = l.on_tick(due);
        assert!(
            !matches!(outcome, TickOutcome::SendCreatedBlock(_)),
            "{outcome:?}"
        );
        super::logging::said(
            &["not-created"],
            &["WARN not-created kind=chain-config seq=24 step=build cause=credit-overflow"],
        );
        assert_eq!(l.blocks.len(), stored, "nothing signed or stored");
        assert_eq!(l.node_info.balance_of(2), active + raise, "restored");
        l.node_info.debit(2, 1);
        let (outcome, _) = l.on_tick(due);
        let replay = created(&l, outcome);
        assert_eq!(replay.view().payload(), blocks[8].view().payload(), "fits");
    });
}

/// AC11 (DEC-484, FR27) — inside the FR3 pass a non-evidence block at a run
/// position that owes nothing is refused: node #4's run at #23 carries its
/// replays of #8..=#10 at #24..=#26, and #27 drops the clean slot #11. A
/// fresh node's pass over the run accepts it (the control) and condemns it
/// with a transfer block of `d`'s creator at #27.
#[test]
fn the_fr3_pass_refuses_padding_at_a_non_obligated_run_position() {
    roomy(|| {
        let (g, _, blocks) = config_run_chain(4);
        let d = deviation_after(&g, &blocks[22], 4, 1);
        let replays = run_replays_by(4, &d);
        let padding = normal_after(&g, &replays[2], 4, 2);
        let pass = |extra: &[&Block]| {
            let mut fresh = local_node(3, long_storage(3));
            let mut tip = NONE_REF;
            for block in [&blocks[1], &blocks[0]]
                .into_iter()
                .chain(&blocks[2..])
                .chain([&d])
                .chain(&replays)
                .chain(extra.iter().copied())
            {
                tip = match fresh.tier1_admit(&block.view(), &block.view().hash()) {
                    Ok(idx) => idx,
                    Err(_) => panic!("admitted at Tier 1"),
                };
            }
            fresh.run_processing_pass(tip)
        };
        assert!(pass(&[]).is_ok(), "the control: the run's replays pass");
        assert!(
            matches!(
                pass(&[&padding]),
                Err(ProcessingError::Invalid {
                    reason: ValidationReason::RunContent,
                    ..
                })
            ),
            "the pass condemns the padding (DEC-484)"
        );
    });
}

/// AC11 (deferred-work 666) — a slot block's drop classifies `None` end to
/// end: carried by the top from #23 to #38 (`W` blocks), every head whose
/// next position drops a clean slot (`≡ 3 (mod 4)`) owes nothing, and every
/// head whose next position drops a chain-config block owes its replay.
#[test]
fn a_slot_blocks_drop_owes_nothing_over_w_blocks() {
    roomy(|| {
        let (mut g, mut l, mut blocks) = config_run_chain(2);
        let mut checked = [0u32; 2];
        for last in 23..23 + TEST_W {
            top_through(&mut g, &mut l, &mut blocks, last);
            let dropped = (last + 1 - TEST_W) as usize;
            let view = blocks[dropped].view();
            let expected = if crate::api::evidence::is_clean_slot(dropped as u32, Some(TEST_H)) {
                TailObligation::None
            } else if view.payload_type() == PAYLOAD_TYPE_CHAIN_CONFIG {
                TailObligation::ChainConfig
            } else {
                continue;
            };
            checked[usize::from(expected == TailObligation::ChainConfig)] += 1;
            assert_eq!(
                l.next_obligation,
                Some(expected),
                "head #{last} drops #{dropped}"
            );
        }
        assert!(checked[0] > 0 && checked[1] > 0, "both kinds: {checked:?}");
    });
}

// --- AC13: FR63 determinism ---------------------------------------------------

/// One event of [`direct_run_events`]: the created block's bytes, the
/// `NextCall` instant, the head and the recorded obligation of its next
/// position.
type RunEvent = (
    Option<std::vec::Vec<u8>>,
    Option<u64>,
    (u32, [u8; 32]),
    Option<TailObligation>,
);

/// The direct run of `the_direct_runs_replays_are_paced_by_fr29_and_the_
/// evidence_is_not` as a fixed event sequence: `d` and one support, then
/// ticks every ID 27 / 2 from `d`'s emission, the remaining supports after
/// the replays, and the evidence tick.
fn direct_run_events() -> std::vec::Vec<RunEvent> {
    let (g, mut l, blocks) = config_run_chain(2);
    l.replenishment_at = PARKED;
    let mut events = std::vec::Vec::new();
    let d = deviation_after(&g, &blocks[22], 2, 1);
    let at = unpaced_now(&mut l);
    let (_, next) = l.receive_block(d.view(), at);
    let record = |l: &Chain16<LongStorage>, block: Option<std::vec::Vec<u8>>, next: NextCall| {
        (block, instant(next), head_of(l), l.next_obligation)
    };
    events.push(record(&l, None, next));
    let d_idx = l.active_chain_head_idx;
    accumulate(&mut l, &d, d_idx, 1);
    let start = l.t_accept;
    l.last_emit_ms = start;
    let step = insertion_delay(&l) / 2;
    for k in 1..=7u64 {
        let (outcome, next) = l.on_tick(start + k * step);
        let bytes = match outcome {
            TickOutcome::SendCreatedBlock(_) => {
                Some(created(&l, outcome).view().serialized_bytes().to_vec())
            }
            _ => None,
        };
        events.push(record(&l, bytes, next));
    }
    let (_, r_eff, _) = l.approval.counts();
    let members: std::vec::Vec<u32> = l.approval.members().to_vec();
    for &member in &members[1..usize::from(r_eff)] {
        assert_eq!(
            intake(
                &mut l,
                &support_by(member, 2, CONFIG_RUN_P, d.view().hash())
            ),
            ReceiveSupportOutcome::Accepted
        );
    }
    let (outcome, next) = l.on_tick(start + 8 * step);
    let bytes = match outcome {
        TickOutcome::SendCreatedBlock(_) => {
            Some(created(&l, outcome).view().serialized_bytes().to_vec())
        }
        _ => None,
    };
    events.push(record(&l, bytes, next));
    events
}

/// AC13 (FR63) — the fixed event sequence of a run whose positions drop
/// chain-config blocks, run twice from identical construction inputs, gives
/// the same detection points (the recorded obligations), replay sequence,
/// payload bytes, `NextCall` sequence and heads. The sequence holds the
/// three replays and the evidence.
#[test]
fn a_replay_run_is_deterministic() {
    roomy(|| {
        let first = direct_run_events();
        let second = direct_run_events();
        assert!(first == second, "FR63: identical inputs, identical outputs");
        let created: std::vec::Vec<u32> = first
            .iter()
            .filter_map(|(bytes, ..)| bytes.as_ref())
            .map(|bytes| {
                Block::from_bytes(bytes)
                    .ok()
                    .expect("a block")
                    .view()
                    .sequence()
            })
            .collect();
        assert_eq!(
            created,
            [24, 25, 26, 27],
            "three replays, then the evidence"
        );
        assert!(
            first
                .iter()
                .any(|(.., obligation)| *obligation == Some(TailObligation::ChainConfig)),
            "the detection point"
        );
    });
}

/// Code review RD2 (DEC-451's guard in the direct run) and P2 — node #2's
/// own replay at #24 is stored under the head unemitted when its head step
/// fails locally (the new tail #9's read): nothing is sent, FR29's origin
/// stays, and the run waits — `run_step` answers nothing while the head
/// holds the own child, so no tick rebuilds the byte-equal replay, which
/// `admit_created` (no FR11 lookup) would enter twice. The next admission's
/// continuation promotes the Stored replay and the run goes on from it.
#[test]
fn a_stored_own_run_replay_is_not_rebuilt() {
    roomy(|| {
        let (g, mut l, blocks) = config_run_chain_on(2, failing_long_storage(2));
        l.replenishment_at = PARKED;
        let d = deviation_after(&g, &blocks[22], 2, 1);
        assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
        let d_idx = l.active_chain_head_idx;
        accumulate(&mut l, &d, d_idx, 1);
        let delay = insertion_delay(&l);
        let due = l.t_accept + delay;
        l.last_emit_ms = l.t_accept;
        l.storage.failing_slot = slot(&l, &blocks[9]);
        l.storage.reads_left.set(0);
        let stored = l.blocks.len();
        super::logging::listen();
        let (outcome, _) = l.on_tick(due);
        assert!(
            !matches!(outcome, TickOutcome::SendCreatedBlock(_)),
            "{outcome:?}"
        );
        super::logging::said(
            &["not-created"],
            &["WARN not-created kind=chain-config seq=24 step=not-head cause=storage-read"],
        );
        super::logging::said::<&str>(&["created"], &[]);
        assert_eq!(l.blocks.len(), stored + 1, "the replay is stored");
        assert_eq!(head_of(&l), (CONFIG_RUN_P, d.view().hash()), "not the head");
        assert!(l.holds_own_child(d_idx));
        assert_eq!(l.last_emit_ms, l.t_accept, "P2: not emitted, no origin");
        l.storage.failing_slot = NONE_REF;
        assert_eq!(l.run_step(due + delay), None, "the run waits");
        let (outcome, next) = l.on_tick(due + delay);
        assert!(
            !matches!(outcome, TickOutcome::SendCreatedBlock(_)),
            "{outcome:?}"
        );
        assert_eq!(l.blocks.len(), stored + 1, "no second entry");
        assert_ne!(instant(next), Some(due + delay), "no run term");
        l.drive_forward_extension();
        let head = l.active_chain_head_idx;
        assert_eq!(
            head_of(&l).0,
            CONFIG_RUN_P + 1,
            "the continuation promotes it"
        );
        assert_eq!(l.header_at(head).map(|(creator, _)| creator), Some(2));
        assert_eq!(
            l.blocks.get(head).map(|e| e.payload_type()),
            Some(PAYLOAD_TYPE_CHAIN_CONFIG)
        );
        assert!(matches!(
            l.run_step(due + delay),
            Some((_, ApprovalStep::Replay | ApprovalStep::WaitUntil(_)))
        ));
    });
}

/// Code review P18 (decided by the Project Lead) — in the direct case an
/// incomplete package with no chain-config replay due answers `None` from
/// RAM, before the run's scans: node #2's direct run at #23 on
/// [`config_run_chain`] has replayed #8..=#10 at #24..=#26, its next position
/// drops the filler #11 (nothing owed) and the package lacks supports. Node
/// #3's block at #27 waits under the head, Stored (a failed read of #12, the
/// block that would become the tail, left its extension a local failure). The step reads nothing, not that
/// block's header (`holds_own_child`), and holds; once the package completes
/// it answers the evidence.
#[test]
fn an_incomplete_direct_run_owing_nothing_reads_nothing() {
    roomy(|| {
        let (mut g, mut l, blocks) = config_run_chain_on(2, failing_long_storage(2));
        l.replenishment_at = PARKED;
        let d = deviation_after(&g, &blocks[22], 2, 1);
        assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
        let d_idx = l.active_chain_head_idx;
        accumulate(&mut l, &d, d_idx, 1);
        let delay = insertion_delay(&l);
        let mut emitted = l.t_accept;
        l.last_emit_ms = emitted;
        let mut replays: std::vec::Vec<Block> = std::vec::Vec::new();
        for _ in 0..3 {
            let due = emitted + delay;
            let (outcome, _) = l.on_tick(due);
            let replay = created(&l, outcome);
            assert_eq!(
                receive(&mut g, &replay),
                ReceiveBlockOutcome::AcceptedSilently
            );
            replays.push(replay);
            emitted = due;
        }
        let tip = replays.last().expect("#26");
        assert_eq!(head_of(&l), (CONFIG_RUN_P + 3, tip.view().hash()));
        assert_eq!(l.next_obligation, Some(TailObligation::None));
        assert!(!l.approval.is_complete(), "precondition: incomplete");
        let foreign = normal_after(&g, tip, 3, 77);
        l.storage.failing_slot = slot(&l, &blocks[12]);
        l.storage.reads_left.set(0);
        let stored = l.blocks.len();
        receive(&mut l, &foreign);
        assert_eq!(l.blocks.len(), stored + 1, "precondition: stored");
        assert_eq!(
            head_of(&l).1,
            tip.view().hash(),
            "precondition: not the head"
        );
        l.storage.failing_slot = NONE_REF;
        let head = l.active_chain_head_idx;
        let before = l.storage.reads.get();
        assert_eq!(l.run_step(emitted), None, "incomplete: hold");
        assert_eq!(l.storage.reads.get(), before, "no read: answered from RAM");
        assert!(!l.holds_own_child(head), "the stored child is node #3's");
        let (_, r_eff, _) = l.approval.counts();
        let members: std::vec::Vec<u32> = l.approval.members().to_vec();
        for &member in &members[1..usize::from(r_eff)] {
            assert_eq!(
                intake(
                    &mut l,
                    &support_by(member, 2, CONFIG_RUN_P, d.view().hash())
                ),
                ReceiveSupportOutcome::Accepted
            );
        }
        assert_eq!(l.run_step(emitted), Some((head, ApprovalStep::Evidence)));
    });
}

/// Code review P18 — the direct-case exit reads the active head's recorded
/// obligation, so it never applies off the active chain: node #2's run on
/// `d` at #23 is held beside node #0's heavier `y`, whose run replays carry
/// the active head to #26. The active head owes nothing (#27 drops the
/// filler #11), while `d`'s next position still drops the chain-config #8:
/// with the package incomplete the off-chain run's replay is due.
#[test]
fn an_off_chain_runs_replay_is_due_while_the_active_head_owes_nothing() {
    let (g, mut l, blocks) = config_run_chain(2);
    l.replenishment_at = PARKED;
    let d = deviation_after(&g, &blocks[22], 2, 1);
    let y = deviation_after(&g, &blocks[22], 0, 4);
    for block in [&d, &y] {
        assert_eq!(
            receive(&mut l, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let d_idx = slot(&l, &d);
    accumulate(&mut l, &d, d_idx, 1);
    for replay in run_replays_by(0, &y) {
        assert_eq!(
            receive(&mut l, &replay),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(
        head_of(&l).0,
        CONFIG_RUN_P + 3,
        "precondition: y's run at #26"
    );
    assert!(!l.blocks.get(d_idx).expect("d").is_on_active_chain());
    assert_eq!(l.next_obligation, Some(TailObligation::None));
    assert!(!l.approval.is_complete(), "precondition: incomplete");
    let emitted = l.t_accept;
    l.last_emit_ms = emitted;
    let due = emitted + insertion_delay(&l);
    assert_eq!(l.run_step(due), Some((d_idx, ApprovalStep::Replay)));
    assert_eq!(
        l.run_step(due - 1),
        Some((d_idx, ApprovalStep::WaitUntil(due)))
    );
}
