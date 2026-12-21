//! Story 7.2 — the FR6 `mined_amount` check, the FR36 (c) replay reward, the
//! DEC-178 liveness credit through the shared per-block step, and the
//! pre-state chain-info source with its rule-5 skip (DEC-305, DEC-340).

use super::fixtures::*;
use super::*;

/// `mining_reward = 10 · GETCHAININFO 1` (the registered-node count).
pub(super) const REWARD_PER_NODE_PROGRAM: [u8; 8] = [
    0x71,
    chain_info::REGISTERED_NODE_COUNT,
    0,
    0x10,
    10,
    0x42,
    0x01,
    0x00,
];

fn node_count_reward_builder() -> ChainConfigPayloadBuilder {
    let mut builder = window_config_builder(TEST_W);
    builder
        .add_bytecode(parameter::MINING_REWARD, &REWARD_PER_NODE_PROGRAM[..7])
        .ok()
        .expect("the program frames");
    builder
}

pub(super) fn genesis_with(builder: &ChainConfigPayloadBuilder) -> (TestChain, Block, Block) {
    let (crypto, storage, chain_config) = test_backends();
    let mut bc = new_chain(crypto, storage, chain_config, 0, 0);
    let genesis = bc
        .process_genesis(CURRENCY, builder.content())
        .ok()
        .expect("genesis succeeds");
    (bc, genesis.block_zero, genesis.block_one)
}

fn registration_with_reward(seq: u32, prev: [u8; 32], node: u32, mined: u32) -> Block {
    tx_block(seq, prev, mined, |b| {
        b.add_registration(&registration_tx(seq - 1, 0, node, key_of(node)))
            .ok()
            .expect("add registration");
    })
}

// --- AC6: `mined_amount = mining_reward` -------------------------------------

#[test]
fn a_wrong_mined_amount_is_refused_in_ready_and_at_tier_two() {
    let (mut bc, _, b1) = ready_genesis(TEST_W);
    // Direct intake: the reward is the default 0.
    let bad = transfer_with_mined(2, b1.view().hash(), 7);
    assert_eq!(
        step_reason(&mut bc, &bad),
        Some(ValidationReason::MinedAmountMismatch)
    );
    let free = bc.blocks.next_free_index();
    assert_eq!(
        receive(&mut bc, &bad),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(bc.blocks.next_free_index(), free, "nothing stored");

    // A side block beside an active #2: the literal reward is judged at
    // Tier 2, before the block is written.
    let good = transfer(2, b1.view().hash(), 0, 1);
    assert_eq!(
        receive(&mut bc, &good),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let side = transfer_with_mined(2, b1.view().hash(), 9);
    assert_eq!(
        receive(&mut bc, &side),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(status_of(&bc, &side), None);

    // A stored child: held as an orphan, judged when its parent arrives — by
    // the FR9 release, as it is small (Story 8.4 D3) — and deleted as exact
    // evidence.
    let (mut bc, _, b1) = ready_genesis(TEST_W);
    let b2 = transfer(2, b1.view().hash(), 0, 1);
    let bad3 = transfer_with_mined(3, b2.view().hash(), 7);
    assert_eq!(
        receive(&mut bc, &bad3),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(receive(&mut bc, &b2), ReceiveBlockOutcome::AcceptedSilently);
    release_held(&mut bc);
    assert_eq!(head_of(&bc), (2, b2.view().hash()), "the child is refused");
    assert_eq!(status_of(&bc, &bad3), None, "deleted");
}

#[test]
fn a_wrong_mined_amount_is_deleted_by_the_fr3_pass() {
    let (_, b0, b1) = ready_genesis(TEST_W);
    let bad = transfer_with_mined(2, b1.view().hash(), 7);
    let mut mesh = new_unconfigured_test_chain();
    for block in [&bad, &b1, &b0] {
        assert_eq!(
            receive(&mut mesh, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert!(mesh.is_ready());
    assert_eq!(head_of(&mesh), (1, b1.view().hash()), "Ready on the prefix");
    assert!(mesh.blocks.find(2, &bad.view().hash()).is_none(), "deleted");
}

/// A node-transfer block by node #0 with `mined`.
fn transfer_with_mined(seq: u32, prev: [u8; 32], mined: u32) -> Block {
    // Node #1 exists from #2: node #0 votes for it (DEC-190).
    let nt = transfer_tx_vote(seq, 0, 1, 1);
    tx_block(seq, prev, mined, |b| {
        b.add_node_transfer(&nt).ok().expect("add transfer");
    })
}

// --- AC4: the pre-state chain-info source ------------------------------------

/// Story 7.6 (P14): a reward that reads the circulating currency —
/// `GETCHAININFO 2, 0; PUSH_U16 1000; MOD; RET` — is judged at each block's
/// pre-state. #2's pre-state total is the genesis amount (reward 0); #2
/// burns the registration price, so #3's is `CURRENCY − 100` (reward 900),
/// and #3's own 900 makes #4's `CURRENCY + 800` (reward 800). A block carrying
/// the previous position's value is refused.
#[test]
fn a_currency_dependent_reward_is_judged_at_the_pre_state() {
    let program = [
        0x71,
        chain_info::CIRCULATING_CURRENCY,
        0,
        0x11,
        0xE8,
        0x03,
        0x44,
        0x01,
    ];
    let mut builder = window_config_builder(TEST_W);
    builder
        .add_bytecode(parameter::MINING_REWARD, &program)
        .ok()
        .expect("the program frames");
    let (mut g, _, b1) = genesis_with(&builder);
    assert_eq!(CURRENCY % 1000, 0, "precondition: #2's reward is 0");
    let b2 = registration_with_reward(2, b1.view().hash(), 1, 0);
    assert_eq!(receive(&mut g, &b2), ReceiveBlockOutcome::AcceptedSilently);
    let stale = transfer_with_mined(3, b2.view().hash(), 0);
    assert_eq!(
        step_reason(&mut g, &stale),
        Some(ValidationReason::MinedAmountMismatch)
    );
    let b3 = transfer_with_mined(3, b2.view().hash(), 900);
    assert_eq!(receive(&mut g, &b3), ReceiveBlockOutcome::AcceptedSilently);
    // #3 credited node #1, the top: it creates #4 (I-10, Story 8.2).
    let b4 = by_top(&g, &transfer_with_mined(4, b3.view().hash(), 800));
    assert_eq!(receive(&mut g, &b4), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&g), (4, b4.view().hash()));
    assert_eq!(
        g.circulating_currency,
        u128::from(CURRENCY) - 100 + 900 + 800
    );
}

/// A size-dependent reward: the genesis node and a genesis-anchored joiner
/// serve the count at each block's pre-state and agree; a block carrying the
/// value of the wrong position is refused.
#[test]
fn a_size_dependent_reward_is_judged_at_the_pre_state() {
    let builder = node_count_reward_builder();
    let (mut g, b0, b1) = genesis_with(&builder);
    // #2 registers node 1: its pre-state count is 1, so the reward is 10.
    let b2 = registration_with_reward(2, b1.view().hash(), 1, 10);
    assert_eq!(receive(&mut g, &b2), ReceiveBlockOutcome::AcceptedSilently);
    // #3's pre-state has two nodes: 20, not #2's 10.
    let stale = transfer_with_mined(3, b2.view().hash(), 10);
    assert_eq!(
        step_reason(&mut g, &stale),
        Some(ValidationReason::MinedAmountMismatch)
    );
    let b3 = transfer_with_mined(3, b2.view().hash(), 20);
    assert_eq!(receive(&mut g, &b3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&g), (3, b3.view().hash()));

    // A genesis-anchored joiner serves the same values in its FR3 pass.
    let mut joiner = new_unconfigured_test_chain();
    for block in [&b3, &b2, &b1, &b0] {
        assert_eq!(
            receive(&mut joiner, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert!(joiner.is_ready());
    assert_eq!(head_of(&joiner), head_of(&g));
    assert_eq!(
        joiner.node_info.max_known_node_id(),
        g.node_info.max_known_node_id()
    );
    for node in 0..TEST_MAX_NODES {
        assert_eq!(
            joiner.node_info.balance_of(node),
            g.node_info.balance_of(node),
            "balance of {node}"
        );
        assert_eq!(
            joiner.node_info.public_key_of(node),
            g.node_info.public_key_of(node),
            "key of {node}"
        );
    }
    assert!(joiner.vote_engine == g.vote_engine, "the same votes");

    // A joiner given the stale value at #3 refuses it in its pass and goes
    // Ready on the prefix.
    let mut refusing = new_unconfigured_test_chain();
    for block in [&stale, &b2, &b1, &b0] {
        assert_eq!(
            receive(&mut refusing, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert!(refusing.is_ready());
    assert_eq!(head_of(&refusing), (2, b2.view().hash()));
    assert!(
        refusing.blocks.find(3, &stale.view().hash()).is_none(),
        "deleted"
    );
}

/// Rule 5: where the source declines, a check whose resolution read
/// chain-info is skipped, never evaluated against the fall-through value;
/// a literal reward never declines, so it is always checked.
#[test]
fn a_declined_chain_info_read_skips_the_check() {
    let builder = node_count_reward_builder();
    let (mut g, _, b1) = genesis_with(&builder);
    let wrong = transfer_with_mined(2, b1.view().hash(), 999);
    assert!(
        g.mined_amount_mismatch(&wrong.view(), true),
        "served: judged"
    );
    assert!(
        !g.mined_amount_mismatch(&wrong.view(), false),
        "declined: skipped"
    );
    // The fall-through value (the default 0) is not what a declined read
    // checks against either.
    let zero = transfer_with_mined(2, b1.view().hash(), 0);
    assert!(!g.mined_amount_mismatch(&zero.view(), false));
    assert!(g.mined_amount_mismatch(&zero.view(), true));
    let _ = receive(&mut g, &zero);

    let (literal, _, b1) = ready_genesis(TEST_W);
    let wrong = transfer_with_mined(2, b1.view().hash(), 1);
    assert!(
        literal.mined_amount_mismatch(&wrong.view(), false),
        "a literal is checked even where chain-info declines"
    );
}

/// A nested `GETCONFIG` reads chain-info through the same source, so its
/// decline is recorded too: `mining_reward = GETCONFIG(registration_price)`
/// with `registration_price = 10 · GETCHAININFO 1`.
#[test]
fn a_nested_decline_is_recorded() {
    let mut builder = window_config_builder(TEST_W);
    builder
        .add_bytecode(
            parameter::MINING_REWARD,
            &[0x70, parameter::REGISTRATION_PRICE, 0, 0x01],
        )
        .ok()
        .expect("the program frames");
    builder
        .add_bytecode(parameter::REGISTRATION_PRICE, &REWARD_PER_NODE_PROGRAM[..7])
        .ok()
        .expect("the program frames");
    let (g, _, b1) = genesis_with(&builder);
    let source = g.projection_chain_info(false);
    let reward = g
        .chain_config
        .active_configuration()
        .expect("held")
        .with_chain_info(&source)
        .mining_reward();
    assert_eq!(reward, 100, "the nested price fell through to its default");
    assert!(source.declined(), "and the decline is visible");
    let served = g.projection_chain_info(true);
    let reward = g
        .chain_config
        .active_configuration()
        .expect("held")
        .with_chain_info(&served)
        .mining_reward();
    assert_eq!(reward, 10, "one node: 10");
    assert!(!served.declined());
    let at_ten = transfer_with_mined(2, b1.view().hash(), 10);
    assert!(!g.mined_amount_mismatch(&at_ten.view(), true));
}

/// The proposer's post-deviation header carries the reward resolved at the
/// head's post-state, the value the validator resolves at its pre-state.
#[test]
fn the_post_deviation_header_carries_the_mining_reward() {
    let builder = node_count_reward_builder();
    let (g, _, b1) = genesis_with(&builder);
    let header = g
        .post_deviation_header(1, b1.view().hash())
        .expect("a header");
    assert_eq!(header.mined_amount, 10, "one registered node");
}

// --- AC5: the FR36 (c) replay reward ----------------------------------------

fn same_projection<S: StorageTrait, T: StorageTrait>(a: &Chain16<S>, b: &Chain16<T>, what: &str) {
    assert!(a.node_info == b.node_info, "{what}: node_info");
    assert!(a.vote_engine == b.vote_engine, "{what}: votes");
}

#[test]
fn a_replay_bearing_block_pays_the_reward_once_and_undoes_it() {
    // A balance block (FR50): node #0's replay at #6, owed by #0's drop.
    let (mut bc, b5) = genesis_owing_balance(CURRENCY);
    let (replica, _) = genesis_owing_balance(CURRENCY);
    let before = bc.node_info.balance_of(0);
    let balance = snapshot_block(&bc, 6, b5.view().hash());
    assert_eq!(
        receive(&mut bc, &balance),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(bc.node_info.balance_of(0), before + 100, "balance block");
    assert_eq!(bc.undo_active_head(), Ok(()));
    same_projection(&bc, &replica, "balance block undone");

    // A transaction block with two zero-input carry-forwards (FR51): one
    // reward, however many carry-forwards it holds.
    let (mut bc, _, b1) = ready_genesis(TEST_W);
    let (replica, _, _) = ready_genesis(TEST_W);
    let before = bc.node_info.balance_of(0);
    let carry_a = utxo_tx(2, &[], None, &[Ok(5)]);
    let carry_b = utxo_tx(2, &[], None, &[Ok(6)]);
    let carrying = complex_tx_block(2, b1.view().hash(), 0, 0, &[&carry_a, &carry_b]);
    assert_eq!(
        receive(&mut bc, &carrying),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(
        bc.node_info.balance_of(0),
        before + 100,
        "two carry-forwards"
    );
    assert_eq!(bc.undo_active_head(), Ok(()));
    same_projection(&bc, &replica, "carry-forward block undone");

    // An ordinary transfer block earns only its fee.
    let (mut bc, _, b1) = ready_genesis(TEST_W);
    let before = bc.node_info.balance_of(0);
    let plain = transfer(2, b1.view().hash(), 0, 10);
    assert_eq!(
        receive(&mut bc, &plain),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(
        bc.node_info.balance_of(0),
        before,
        "a self-transfer and its self-paid fee net out; no reward"
    );

    // The genesis blocks earn nothing (FR54): node #0 holds the mint alone.
    let (bc, _, _) = ready_genesis(TEST_W);
    assert_eq!(bc.node_info.balance_of(0), CURRENCY);
}

#[test]
fn a_replay_reward_that_overflows_the_creator_is_invalid() {
    // Node #0's owed replay at #6 (Story 9.3: a balance block below `W` is
    // invalid, DEC-519).
    let (mut bc, b5) = genesis_owing_balance(u64::MAX - 50);
    let balance = snapshot_block(&bc, 6, b5.view().hash());
    assert_eq!(
        step_reason(&mut bc, &balance),
        Some(ValidationReason::BalanceOverflow)
    );
}

// --- AC3: the liveness credit through the step -------------------------------

/// On the W6 harness (`H = 3`, #2 a clean slot): node #0 registers node #1
/// at #3 and votes for it, so node #1 tops the order and creates #4 (I-10,
/// Story 8.2), and node #0 — the creator of #1 — gains
/// `⌈1000 / 100⌉ = 10` (DEC-178, at the default `vote_interest`). At #3 the candidate (node #0, creator of
/// #0) is the block's own creator, so nothing is credited there. The undo
/// takes the credit back.
#[test]
fn the_liveness_credit_reaches_the_creator_of_s_minus_h() {
    let (mut bc, _, b1) = ready_genesis_w6();
    let b2 = transfer(2, b1.view().hash(), 0, 1);
    assert_eq!(receive(&mut bc, &b2), ReceiveBlockOutcome::AcceptedSilently);
    let reg = registration_tx(2, 0, 1, NODE_ONE_KEY);
    let vote = transfer_tx(3, 1, 1);
    let b3 = tx_block(3, b2.view().hash(), 0, |b| {
        b.add_registration(&reg).ok().expect("add registration");
        b.add_node_transfer(&vote).ok().expect("add vote");
    });
    assert_eq!(receive(&mut bc, &b3), ReceiveBlockOutcome::AcceptedSilently);
    // The exact boundary `s = H`: the candidate is read (the creator of #0)
    // and skipped only because it is #3's own creator.
    let b3_idx = bc.active_chain_head_idx;
    assert_eq!(bc.liveness_candidate(b3_idx, 3, 0), Ok(Some(0)), "s = H");
    assert_eq!(bc.liveness_candidate(NONE_REF, 2, 0), Ok(None), "s < H");
    assert_eq!(
        bc.vote_engine.accumulated_vote_of(0),
        0,
        "reset at #3, and no credit to the block's own creator"
    );
    // A replica that stops at #3: the undo of #4 must reach its projection.
    let (mut replica, _, _) = ready_genesis_w6();
    for block in [&b2, &b3] {
        assert_eq!(
            receive(&mut replica, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let b4 = real_on(
        &bc,
        &tx_block(4, b3.view().hash(), 0, votes_for(4, 1, 1, 70)),
        1,
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &b4), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (4, b4.view().hash()));
    assert_eq!(bc.vote_engine.accumulated_vote_of(0), 10);
    let b4_idx = bc.active_chain_head_idx;
    assert_eq!(bc.liveness_candidate(b4_idx, 4, 0), Ok(Some(0)));
    // A window-anchored pass below `a + H` asks for no candidate (DEC-210).
    assert_eq!(bc.liveness_candidate(b4_idx, 4, 5), Ok(None));

    assert_eq!(bc.undo_active_head(), Ok(()));
    assert_eq!(bc.vote_engine.accumulated_vote_of(0), 0, "undone");
    same_projection(&bc, &replica, "the liveness credit undone");
}

/// An unreadable `s − H` is the node's own failure, never evidence: the
/// candidate read fails, and nothing is refused as invalid.
#[test]
fn an_unreadable_liveness_ancestor_is_local() {
    let (mut bc, b1) = faulty_genesis(W6);
    let b2 = transfer(2, b1.view().hash(), 0, 1);
    assert_eq!(receive(&mut bc, &b2), ReceiveBlockOutcome::AcceptedSilently);
    let b3 = transfer(3, b2.view().hash(), 0, 1);
    bc.storage.failing_read_slot = 0;
    assert_eq!(receive(&mut bc, &b3), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        status_of(&bc, &b3),
        Some(BlockStatus::Stored),
        "a local fault"
    );
    bc.storage.failing_read_slot = NONE_REF;
}

// --- AC4: the custodian fee in the FR51 tail classification (DEC-330) -------

/// `custodian_fee = 10 · GETCHAININFO 1`: served, the program's 10 decides
/// (two outputs of 5 owe nothing, though the default fee 1 would owe them);
/// declined, the binding is not judged at all, never against the fall-through
/// fee (DEC-340).
#[test]
fn a_chain_info_custodian_fee_binds_the_tail_classification() {
    let mut builder = window_config_builder(TEST_W);
    builder
        .add_bytecode(parameter::CUSTODIAN_FEE, &REWARD_PER_NODE_PROGRAM[..7])
        .ok()
        .expect("the program frames");
    for (outputs, served) in [
        (&[Ok(5), Ok(5)][..], TailObligation::None),
        (&[Ok(60), Ok(40)][..], TailObligation::Utxo),
    ] {
        let (mut bc, _, b1) = genesis_with(&builder);
        let tx = utxo_tx(2, &[], Some((0, 100 + CX_FEE)), outputs);
        let mint = complex_tx_block(2, b1.view().hash(), 0, 0, &[&tx]);
        assert_eq!(
            receive(&mut bc, &mint),
            ReceiveBlockOutcome::AcceptedSilently
        );
        let mi = bc.active_chain_head_idx;
        assert_eq!(bc.tail_obligation(mi, true), Ok(served), "{outputs:?}");
        assert_eq!(
            bc.tail_obligation(mi, false),
            Ok(TailObligation::None),
            "declined: not judged ({outputs:?})"
        );
    }
}

// --- Story 8.4 AC11: reward attribution inside a run (deferred-work 872, 888) ---

/// Story 8.4 AC11 (deferred-work 872) — a replay-bearing block inside an open
/// approval run credits `replay_block_reward` to its creator, the proposer
/// (FR36 (c)): proposer 4's run on [`config_run_chain`], its deviation
/// `d@23`, its first run replay `b@24` (of the chain-config #8) and its
/// replay `r@25` of the chain-config #9, each position owing it (FR49).
/// Undone, the projection is the one at `b`. (Story 9.2: re-homed on real
/// chain-config drops; the DEC-484 seam is retired.)
#[test]
fn a_replay_block_inside_a_run_credits_the_proposer() {
    roomy(|| {
        let (mut g, _, blocks) = config_run_chain(4);
        let (mut at_b, _, _) = config_run_chain(4);
        let d = deviation_after(&g, &blocks[22], 4, 1);
        let b = run_replay_by(4, CONFIG_RUN_P + 1, d.view().hash());
        for node in [&mut g, &mut at_b] {
            assert_eq!(receive(node, &d), ReceiveBlockOutcome::AcceptedSilently);
            assert_eq!(receive(node, &b), ReceiveBlockOutcome::AcceptedSilently);
        }
        assert_eq!(g.active_open_run, CONFIG_RUN_P, "the run is open");
        let before = g.node_info.balance_of(4);
        let r = run_replay_by(4, CONFIG_RUN_P + 2, b.view().hash());
        assert_eq!(r.view().mined_amount(), 0);
        assert_eq!(step_reason(&mut g, &r), None, "a valid run block");
        assert_eq!(receive(&mut g, &r), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(head_of(&g), (CONFIG_RUN_P + 2, r.view().hash()));
        assert_eq!(g.active_open_run, CONFIG_RUN_P, "still inside the run");
        assert_eq!(
            g.node_info.balance_of(4),
            before + 100,
            "the proposer earns the replay reward"
        );
        assert_eq!(g.undo_active_head(), Ok(()));
        same_projection(&g, &at_b, "the replay block undone");
    });
}

/// Story 8.4 AC11 (deferred-work 888; Story 7.2 D7, DEC-342) — the
/// blockchain-level D7 case, on the W6 harness (`H = 3`): node #0 creates
/// #2 and #3 (registering node #1 and voting for it), node #1 creates #4,
/// where node #0 gains its liveness credit and tops the order (`u = 0`).
/// Node #1's deviation `d@5` resets `u`, which created `s − H = #2`: the
/// liveness credit skips it, so `u` ends at 0, where the credit would
/// otherwise give it `F = 10` (the vote crate's pin). The rewind's inverse
/// (`undo_block`, which the evidence check's scoped rewind and the switch
/// share) restores #4's engine exactly, and a fresh node fed the same blocks
/// derives the same engine.
#[test]
fn a_deviation_whose_u_created_s_minus_h_leaves_u_at_zero() {
    let build = || {
        let (mut bc, _, b1) = ready_genesis_w6();
        let b2 = transfer(2, b1.view().hash(), 0, 1);
        assert_eq!(receive(&mut bc, &b2), ReceiveBlockOutcome::AcceptedSilently);
        let reg = registration_tx(2, 0, 1, NODE_ONE_KEY);
        let vote = transfer_tx(3, 1, 1);
        let b3 = tx_block(3, b2.view().hash(), 0, |b| {
            b.add_registration(&reg).ok().expect("add registration");
            b.add_node_transfer(&vote).ok().expect("add vote");
        });
        assert_eq!(receive(&mut bc, &b3), ReceiveBlockOutcome::AcceptedSilently);
        let b4 = real_on(
            &bc,
            &tx_block(4, b3.view().hash(), 0, votes_for(4, 1, 1, 70)),
            1,
            NODE_ONE_KEY,
        );
        assert_eq!(receive(&mut bc, &b4), ReceiveBlockOutcome::AcceptedSilently);
        (bc, [b2, b3, b4])
    };
    let (mut bc, [_, _, b4]) = build();
    assert_eq!(bc.vote_engine.top_creator(), Some(0), "u = 0");
    assert_eq!(bc.vote_engine.accumulated_vote_of(0), 10);
    let (at_four, _) = build();
    let template = tx_block(5, b4.view().hash(), 0, votes_for(5, 1, 1, 80));
    let d = reheader(
        &template,
        1,
        vote_snapshot(bc.vote_engine.accumulated_vote_of(1)),
        0,
        vote_snapshot(10),
        NODE_ONE_KEY,
    );
    assert_eq!(d.view().first_voted_node(), 0);
    assert_ne!(d.view().creator(), 0, "a deviation");
    assert_eq!(receive(&mut bc, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (5, d.view().hash()));
    assert_eq!(
        bc.liveness_candidate(bc.active_chain_head_idx, 5, 0),
        Ok(Some(0)),
        "u is the creator of s − H"
    );
    assert_eq!(bc.vote_engine.accumulated_vote_of(0), 0, "no F for u (D7)");

    let (mut fresh, blocks) = build();
    assert_eq!(
        receive(&mut fresh, &d),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(
        engine_votes(&fresh),
        engine_votes(&bc),
        "a fresh node agrees"
    );
    let _ = blocks;
    assert_eq!(bc.undo_active_head(), Ok(()));
    assert_eq!(
        engine_votes(&bc),
        engine_votes(&at_four),
        "the exact inverse"
    );
    assert!(bc.node_info == at_four.node_info);
    assert!(bc.vote_engine == at_four.vote_engine);
}

// --- Story 9.3 AC11 (deferred-work 870): the chain-info reward past `W + H` --

/// The last block of [`paid_world`]: a `W + H` segment's top above #8.
const PAID_TOP: u32 = 8 + TEST_W + TEST_H - 1;

/// The next block on `g`'s head by its top, paying the reward resolved at
/// the head (`mining_reward = 10 · node count`, [`node_count_reward_builder`]):
/// the owed replay by the production builder where one is due, else
/// `body` with that `mined_amount`.
fn paid_extension(
    g: &Chain16<super::fact::LongStorage>,
    body: impl FnOnce(u32, [u8; 32], u32) -> Block,
) -> Block {
    let head = g.active_chain_head_idx;
    let entry = g.blocks.get(head).expect("the head");
    let (seq, prev) = (entry.sequence() + 1, *entry.hash());
    let header = g.creation_header(head, seq, false).expect("a header");
    let template = match g.next_obligation {
        Some(obligation @ (TailObligation::ChainConfig | TailObligation::SeedSource)) => {
            let w = g.active_chain_length().expect("a window");
            let dropped = g
                .dropped_by_extension(head, g.snake_chain_tail_idx, w)
                .ok()
                .flatten()
                .expect("a dropped block");
            let mut out = crate::api::creation::unbuilt_block();
            g.build_replay_into(obligation, dropped, header, &mut out)
                .expect("the replay builds");
            out
        }
        _ => body(seq, prev, header.mined_amount),
    };
    by_top(g, &template)
}

/// A transfer block at `seq` on `prev` paying `mined`, voting for node #1.
fn paid_transfer(seq: u32, prev: [u8; 32], mined: u32) -> Block {
    tx_block(seq, prev, mined, |b| {
        b.add_node_transfer(&transfer_tx_vote(seq, 0, u64::from(seq), 1))
            .ok()
            .expect("add transfer");
    })
}

/// Story 9.3 AC11 for deferred-work 870 — a `TEST_W` chain whose
/// `mining_reward` is a chain-info program (`10 · GETCHAININFO 1`), driven
/// by its tops past `W + H` to [`PAID_TOP`]: registrations of nodes #1 and
/// #2 at #2 and #4 move the reward from 10 to 30, #16 is the canonical
/// balance replay and #17 the chain-config replay of block #1's drop, every
/// other block a transfer. Returns the founder at the top and the blocks.
fn paid_world() -> (Chain16<super::fact::LongStorage>, std::vec::Vec<Block>) {
    let mut g = local_node(0, long_storage(0));
    let genesis = g
        .process_genesis(CURRENCY, node_count_reward_builder().content())
        .ok()
        .expect("genesis");
    let mut blocks = std::vec::Vec::from([genesis.block_zero, genesis.block_one]);
    while (blocks.len() as u32) <= PAID_TOP {
        let block = paid_extension(&g, |seq, prev, mined| match seq {
            2 | 4 => registration_with_reward(seq, prev, seq / 2, mined),
            _ => paid_transfer(seq, prev, mined),
        });
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently,
            "#{}",
            blocks.len()
        );
        blocks.push(block);
    }
    (g, blocks)
}

/// Deferred-work 870 (Story 7.2 AC4 / AC6) end to end — a window-anchored
/// joiner over the `W + H` segment #8..=[`PAID_TOP`] of [`paid_world`],
/// whose every `mined_amount` a chain-info program resolves, reaches Ready
/// with the founder's head and balances (its pass declines the chain-info
/// reads, so the reward check is skipped there, DEC-340; the rewards are
/// right anyway). Ready, it serves the reads: a heavier two-block side
/// branch on #(top − 1) — a transfer at the top's position, then the
/// canonical balance replay #(top + 1) owes (it drops #16) — whose replay
/// claims one unit more than the resolved reward is admitted as a side
/// block (side-block Tier 2 declines too) and refused on the switch replay
/// (`MinedAmountMismatch`, FR9: the replay deleted, the head kept); with the
/// resolved reward it switches the joiner (the control).
#[test]
fn a_window_anchored_joiner_serves_the_chain_info_reward_from_ready() {
    roomy(|| {
        let (founder, blocks) = paid_world();
        let rewards = |s: usize| blocks[s].view().mined_amount();
        assert_eq!(
            (rewards(3), rewards(PAID_TOP as usize)),
            (20, 30),
            "chain-info"
        );
        let segment = &blocks[8..=PAID_TOP as usize];
        let joiner = join_over(5, segment);
        assert!(joiner.is_ready());
        assert_eq!(head_of(&joiner), head_of(&founder));
        for node in 0..3 {
            assert_eq!(
                joiner.node_info.balance_of(node),
                founder.node_info.balance_of(node)
            );
        }
        // The side branch on the block below the top, built by its tops.
        let below = &blocks[..PAID_TOP as usize];
        let mut side = peer_on(3, long_storage(3), below);
        // The founder's #(top) and the side transfer are both the top's,
        // equal in value: the hash breaks the tie (FR23), which differs by
        // scheme. The amount is the first whose block loses it, so the side
        // block stays Connected and the replay is judged on the switch.
        let first = (7..64u64)
            .map(|amount| {
                paid_extension(&side, |seq, prev, mined| {
                    tx_block(seq, prev, mined, |b| {
                        b.add_node_transfer(&transfer_tx_vote(seq, 1, amount, 2))
                            .ok()
                            .expect("add transfer");
                    })
                })
            })
            .find(|first| {
                let mut probe = join_over(5, segment);
                receive(&mut probe, first);
                status_of(&probe, first) == Some(BlockStatus::Connected)
            })
            .expect("a block that loses the tie");
        assert_eq!(
            receive(&mut side, &first),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(side.next_obligation, Some(TailObligation::SeedSource));
        let replay = |extra: u32| {
            let head = side.active_chain_head_idx;
            let mut header = side
                .creation_header(head, PAID_TOP + 1, false)
                .expect("a header");
            header.mined_amount += extra;
            let w = side.active_chain_length().expect("a window");
            let dropped = side
                .dropped_by_extension(head, side.snake_chain_tail_idx, w)
                .ok()
                .flatten()
                .expect("#16");
            let mut out = crate::api::creation::unbuilt_block();
            side.build_replay_into(TailObligation::SeedSource, dropped, header, &mut out)
                .expect("the replay builds");
            by_top(&side, &out)
        };
        for (second, refused) in [(replay(1), true), (replay(0), false)] {
            let mut j = join_over(5, segment);
            assert_eq!(
                receive(&mut j, &first),
                ReceiveBlockOutcome::AcceptedSilently,
                "a side block"
            );
            assert_eq!(status_of(&j, &first), Some(BlockStatus::Connected));
            assert_eq!(
                receive(&mut j, &second),
                ReceiveBlockOutcome::AcceptedSilently
            );
            if refused {
                assert_eq!(head_of(&j), head_of(&founder), "the head kept");
                assert_eq!(status_of(&j, &second), None, "deleted (FR9)");
                assert_eq!(status_of(&j, &first), Some(BlockStatus::Connected));
            } else {
                assert_eq!(
                    head_of(&j),
                    (PAID_TOP + 1, second.view().hash()),
                    "switched"
                );
            }
        }
    });
}
