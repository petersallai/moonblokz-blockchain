//! Story 9.4: FR50 trigger 2 — the spacing predicate (AC1), the balance
//! obligation it derives from the position (AC2, DEC-544), its presence rule
//! with a due fact block waiting (AC3, DEC-543), the creator (AC4), the grace
//! arming (AC5), support (AC6), the FR3 pass (AC7) and FR63 (AC8).

use super::balance::{cut_config, cut_limit, locked_pass};
use super::creation::{PARKED, tick};
use super::fact::{LongStorage, fact_at};
use super::*;
use crate::api::balance::balance_k_max;
use crate::api::creation::Creation;

// --- The spacing world --------------------------------------------------------

/// The expected spacing `⌈W / ⌈N_active / K_max⌉⌉` on `g`'s state, from the
/// test's own arithmetic (the oracle of AC1).
fn expected_spacing(g: &Chain16<LongStorage>) -> u32 {
    let k = balance_k_max(cut_limit()) as u32;
    let n = g.node_info.max_known_node_id() + 1;
    TEST_W.div_ceil(n.div_ceil(k))
}

/// The FR48 clean slots under `TEST_H = 8`, from the test's own arithmetic:
/// every fourth position, `s ≡ 3 (mod 4)` (#3, #7, …; DEC-502).
fn clean(s: u32) -> bool {
    assert_eq!(TEST_H, 8, "the slot arithmetic assumes H = 8");
    s % 4 == 3
}

/// FR50 trigger 2 at the extension of `g`'s head, recomputed from the active
/// blocks (`blocks`, #0 first): `s ≥ W`, no run open, `s` not a clean slot,
/// and more than the expected spacing since the latest balance block.
fn oracle(g: &Chain16<LongStorage>, blocks: &[Block]) -> bool {
    let head = head_of(g).0;
    let s = head + 1;
    let expected = expected_spacing(g);
    let latest = blocks
        .iter()
        .rev()
        .find(|b| b.view().payload_type() == PAYLOAD_TYPE_BALANCE)
        .map(|b| b.view().sequence());
    let since = latest.map_or(u32::MAX, |l| head - l);
    s >= TEST_W
        && g.active_open_run == NO_OPEN_RUN
        && !clean(s)
        && expected < TEST_W
        && since > expected
}

/// The top's next block on `g` voting away from the top
/// ([`top_extension`]): the owed replay or trigger-2 balance block, else a
/// transfer of `amount`.
fn next_by_top(g: &Chain16<LongStorage>, amount: u64) -> Block {
    let top = g.vote_engine.top_creator().expect("a top");
    top_extension(g, if top == 1 { 2 } else { 1 }, amount)
}

/// The spacing world: node #0 `g` founds a `TEST_W` chain under 9.3's cut
/// limit (`K_max` 2 or 6 by scheme) and registers `2 · K_max` nodes, one per
/// free position — not a clean slot, its drop owing nothing, trigger 2 not
/// due — past `W` too, since `W` holds only ten such positions; so
/// `N_active = 2 · K_max + 1` and the expected spacing is `⌈16 / 3⌉ = 6`
/// under every scheme. Every other block is its parent's top's, by
/// [`next_by_top`]: the replays and trigger-2 balance blocks are the
/// production builder's. Driven until the next position `s` owes trigger 2
/// alone (its drop owes nothing). Returns `g` at `s − 1`, the active blocks
/// #0..=#s−1, and a lighter twin of the latest transfer below `s` by its
/// creator, not admitted — the FR71 proof of the fact-block tests, within
/// `H` of `s + 1`.
fn spacing_world() -> (Chain16<LongStorage>, std::vec::Vec<Block>, Block) {
    spacing_world_on(cut_config(), None)
}

/// [`spacing_world`] under `config`; with `mint_at`, the block at that
/// position is the top's mint of one UTXO output ([`mint_by_top`]) and the
/// drive stops where trigger 2 holds and the drop owes `Utxo` instead.
fn spacing_world_on(
    config: ChainConfigPayloadBuilder,
    mint_at: Option<u32>,
) -> (Chain16<LongStorage>, std::vec::Vec<Block>, Block) {
    let k = balance_k_max(cut_limit());
    assert!(2 * k < 16, "2 · K_max + 1 nodes fit `Chain16`");
    let mut g = local_node(0, long_storage(0));
    let genesis = g
        .process_genesis(CURRENCY, config.content())
        .ok()
        .expect("genesis");
    let mut blocks = std::vec::Vec::from([genesis.block_zero, genesis.block_one]);
    let mut twin: Option<Block> = None;
    let mut registered = 1;
    loop {
        assert!(head_of(&g).0 < 64, "trigger 2 fires within #64");
        let head = g.active_chain_head_idx;
        let (parent, s) = (head_of(&g).1, head_of(&g).0 + 1);
        let owes_nothing = g.obligation_after(head) == Some(TailObligation::None);
        let t2 = g.spacing_due(head) == Some(true);
        let stops = match mint_at {
            None => owes_nothing,
            Some(_) => g.obligation_after(head) == Some(TailObligation::Utxo),
        };
        if registered == 2 * k + 1 && stops && t2 {
            assert!(s < 40, "the twin amounts 40..104 differ from every `s`");
            let twin = twin.expect("a twin of a transfer below s");
            assert!(
                twin.view().sequence() + TEST_H > s,
                "the twin's fact block is due at s + 1"
            );
            return (g, blocks, twin);
        }
        let block = if mint_at == Some(s) {
            mint_by_top(&g, s)
        } else if registered < 2 * k + 1 && owes_nothing && !t2 && !clean(s) {
            let id = registered as u32;
            registered += 1;
            by_top(&g, &register(s, parent, id, key_of(id)))
        } else {
            let block = next_by_top(&g, u64::from(s));
            if block.view().payload_type() == PAYLOAD_TYPE_TRANSACTION
                && g.next_obligation == Some(TailObligation::None)
            {
                // Amounts 40..=103 against `s` below 40: another payload of
                // the same size, so FR21's hash decides (a longer twin would
                // outrank the block). A block whose hash no twin undercuts
                // keeps the previous twin.
                let rank = tip_rank(&block);
                if let Some(lighter) = (40..104)
                    .map(|amount| next_by_top(&g, amount))
                    .find(|t| !tip_rank(t).outranks(&rank))
                {
                    twin = Some(lighter);
                }
            }
            block
        };
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently,
            "#{s}"
        );
        blocks.push(block);
    }
}

/// The top's block at `s` on `g`'s head carrying one zero-input complex
/// transaction funded by node #0's balance: one UTXO output of 500.
fn mint_by_top(g: &Chain16<LongStorage>, s: u32) -> Block {
    let top = g.vote_engine.top_creator().expect("a top");
    let head = g.active_chain_head_idx;
    let mined = g
        .creation_header(head, s, false)
        .expect("a header")
        .mined_amount;
    let tx = utxo_tx_vote(
        if top == 1 { 2 } else { 1 },
        s,
        &[],
        Some((0, 500 + CX_FEE)),
        &[Ok(500)],
    );
    by_top(g, &complex_tx_block(s, head_of(g).1, 0, mined, &[&tx]))
}

/// The top's block at `s` on `g`'s head carrying the FR51 carry-forward of
/// [`mint_by_top`]'s output: a zero-input complex transaction re-carrying
/// the 500 less the custodian fee at the carrying block's pre-state (DEC-330),
/// vote 0 (DEC-547).
fn carry_by_top(g: &Chain16<LongStorage>, s: u32) -> Block {
    let head = g.active_chain_head_idx;
    let mined = g
        .creation_header(head, s, false)
        .expect("a header")
        .mined_amount;
    let tx = utxo_tx(s, &[], None, &[Ok(500 - fee_at(g))]);
    by_top(g, &complex_tx_block(s, head_of(g).1, 0, mined, &[&tx]))
}

/// The parent `s − 1` of the spacing world's trigger-2 position.
fn parent_of_s(blocks: &[Block]) -> &Block {
    blocks.last().expect("a block")
}

// --- AC1 / AC2: the predicate and the obligation -------------------------------

/// AC1 / AC2 (DEC-519, DEC-544) — on the spacing world, driven by its tops
/// to #64, at every head the predicate equals the test's own computation
/// (strict `>`, the clean slots, `s ≥ W`), the recorded obligation of
/// `S_head + 1` is the drop's classification or, where that owes nothing,
/// `Balance` exactly where trigger 2 holds, and the top's block is a balance
/// block exactly where a balance block is owed. Trigger 2 first holds at
/// `blocks_since = expected + 1`; it never holds at `blocks_since =
/// expected`; it holds again past the world's `s` (there with trigger 1),
/// each time more than `expected` after the last; and the drop's
/// classification never derives it.
#[test]
fn trigger_2_follows_the_spacing_rule() {
    roomy(trigger_2_follows_the_rule);
}

fn trigger_2_follows_the_rule() {
    let (mut g, mut blocks, _) = spacing_world();
    let head = head_of(&g).0;
    let latest = blocks
        .iter()
        .rev()
        .find(|b| b.view().payload_type() == PAYLOAD_TYPE_BALANCE)
        .map(|b| b.view().sequence())
        .expect("a balance block");
    assert_eq!(expected_spacing(&g), 6, "N_active = 2 · K_max + 1");
    assert_eq!(head - latest, 7, "first at blocks_since = expected + 1");
    let mut due_at = std::vec::Vec::new();
    let mut at_expected = 0;
    while head_of(&g).0 < 64 {
        let idx = g.active_chain_head_idx;
        let s = head_of(&g).0 + 1;
        let t2 = oracle(&g, &blocks);
        assert_eq!(g.spacing_due(idx), Some(t2), "#{s}");
        let drop = g.obligation_after(idx).expect("classified");
        let since = blocks
            .iter()
            .rev()
            .position(|b| b.view().payload_type() == PAYLOAD_TYPE_BALANCE)
            .expect("a balance block") as u32;
        if since == expected_spacing(&g) {
            // `blocks_since = expected` owes nothing yet (here these fall on
            // clean slots too; `trigger_2_boundaries` judges the strict `>`
            // alone).
            assert!(!t2, "#{s}: at the expected spacing");
            at_expected += 1;
        }
        let owed = match drop {
            TailObligation::None if t2 => TailObligation::Balance,
            other => other,
        };
        assert_eq!(g.next_obligation, Some(owed), "#{}", head_of(&g).0 + 1);
        if t2 {
            // DEC-538: the drop's classification never carries trigger 2; a
            // `Balance` drop here is trigger 1's (a seed source).
            assert!(
                matches!(drop, TailObligation::None | TailObligation::Balance),
                "#{s}: {drop:?}"
            );
            due_at.push(s);
        }
        let block = next_by_top(&g, u64::from(head_of(&g).0));
        assert_eq!(
            block.view().payload_type() == PAYLOAD_TYPE_BALANCE,
            owed == TailObligation::Balance
        );
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        blocks.push(block);
    }
    assert!(
        due_at.len() >= 3,
        "trigger 2 holds again past s: {due_at:?}"
    );
    assert!(
        due_at
            .windows(2)
            .all(|w| w[1] - w[0] > expected_spacing(&g)),
        "more than `expected` apart: {due_at:?}"
    );
    assert!(at_expected >= 2, "blocks_since = expected reached");
}

/// AC1 — the predicate against the test's own computation at every stored
/// position of the spacing world, the watermark moved by force through
/// every `N_active` from 1 to `16 · K_max + 1` — past `MAX_NODES`, which no
/// chain holds but the predicate reads as given — so every expected spacing
/// the formula yields at `W = 16` (16, 8, 6, 4, 3, 2, 1) is judged: FR50 trigger 2
/// holds exactly at `s ≥ W`, `s` not a clean slot, `expected < W` and more
/// than `expected` blocks since the latest balance block (positions whose
/// walk stays on the held blocks) — the strict `>`,
/// both ceilings, the slot and the length each decide somewhere. Inside a
/// run it owes nothing.
#[test]
fn trigger_2_boundaries() {
    roomy(trigger_2_boundaries_body);
}

fn trigger_2_boundaries_body() {
    let (mut g, blocks, _) = spacing_world();
    let head = g.active_chain_head_idx;
    assert_eq!(g.spacing_due(head), Some(true), "precondition");
    let k = balance_k_max(cut_limit()) as u32;
    let registered = g.node_info.max_known_node_id();
    // The lowest position the node still holds.
    let low = (1..blocks.len() as u32)
        .find(|&t| g.ancestor_at(head, t).ok().flatten().is_some())
        .expect("held");
    let (mut held, mut due) = (0, 0);
    let mut seen = std::vec::Vec::new();
    for watermark in 0..=16 * k {
        g.node_info.set_max_known_node_id(watermark);
        let expected = expected_spacing(&g);
        if !seen.contains(&expected) {
            seen.push(expected);
            seen.sort_unstable();
        }
        for t in low as usize..blocks.len() {
            let tip = g
                .ancestor_at(head, t as u32)
                .ok()
                .flatten()
                .expect("active");
            let s = t as u32 + 1;
            let since = blocks[..=t]
                .iter()
                .rev()
                .position(|b| b.view().payload_type() == PAYLOAD_TYPE_BALANCE)
                .map_or(u32::MAX, |back| back as u32);
            let walks = s >= TEST_W && !clean(s) && expected < TEST_W;
            let want = walks && since > expected;
            if walks && t as u32 - since.min(expected) < low {
                continue; // the walk would leave the held blocks
            }
            held += 1;
            due += usize::from(want);
            assert_eq!(
                g.spacing_due(tip),
                Some(want),
                "#{s}: N_active {}, expected {expected}, since {since}",
                watermark + 1
            );
        }
    }
    assert!(due > 0 && due < held, "both answers judged");
    assert_eq!(
        seen,
        [1, 2, 3, 4, 6, 8, 16],
        "every expected spacing the formula yields"
    );

    g.node_info.set_max_known_node_id(registered);
    g.active_open_run = head_of(&g).0;
    assert_eq!(g.spacing_due(head), Some(false), "inside a run");
}

/// AC1 — the dormant case reads no block: node #0 alone (`N_active = 1 ≤
/// K_max`, `expected = W`) on a genesis-anchored chain at #15, whose #0..#15
/// hold no balance block (node #0's seed source drops at #16), owes nothing
/// at #16 — a walk of `expected + 1` blocks would step past #0.
#[test]
fn a_dormant_spacing_walks_no_block() {
    roomy(|| {
        let mut young = local_node(0, long_storage(0));
        young
            .process_genesis(CURRENCY, cut_config().content())
            .ok()
            .expect("genesis");
        while head_of(&young).0 < TEST_W - 1 {
            let (seq, prev) = (head_of(&young).0 + 1, head_of(&young).1);
            let block = by_top(&young, &transfer(seq, prev, 0, 7));
            assert_eq!(
                receive(&mut young, &block),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        assert_eq!(expected_spacing(&young), TEST_W);
        assert!(!crate::api::evidence::is_clean_slot(TEST_W, Some(TEST_H)));
        assert_eq!(young.spacing_due(young.active_chain_head_idx), Some(false));
    });
}

// --- AC3: the presence rule ------------------------------------------------------

/// AC3 (DEC-519, DEC-543) — at the spacing world's trigger-2 position `s` a
/// transfer and a valid twin fact block are each refused: in Ready (deleted,
/// the head stays) and in a locked FR3 pass (`TailDropUnpreserved`). The
/// canonical balance block is admitted there and credits `mined_amount +
/// replay_block_reward`, and the same proof's fact block is admitted at
/// `s + 1`.
#[test]
fn only_the_balance_block_stands_at_a_trigger_2_position() {
    roomy(only_the_balance_block_stands);
}

fn only_the_balance_block_stands() {
    let (mut g, blocks, y) = spacing_world();
    let parent = parent_of_s(&blocks);
    let s = parent.view().sequence() + 1;
    let transfer = by_top(&g, &transfer_vote(s, parent.view().hash(), 0, 7, 1));
    let fact = fact_at(&g, s - 1, parent.view().hash(), &y);
    assert_eq!(fact.view().payload_type(), PAYLOAD_TYPE_TWIN_FACT);
    for (what, wrong) in [("transfer", &transfer), ("fact block", &fact)] {
        let mut ready = peer_on(0, long_storage(0), &blocks);
        receive(&mut ready, &y);
        assert!(
            ready
                .blocks
                .find(y.view().sequence(), &y.view().hash())
                .is_some(),
            "{what}: the twin is held"
        );
        // The step passes; the FR48 binding of the owed balance block
        // refuses (`TailDropUnpreserved`, evidence).
        assert_eq!(step_reason(&mut ready, wrong), None, "{what}: the step");
        assert_eq!(ready.next_obligation, Some(TailObligation::Balance));
        assert_eq!(
            tail_drop_binding(TailObligation::Balance, &wrong.view()),
            TailBinding::Invalid,
            "{what}: the binding"
        );
        assert_eq!(
            receive(&mut ready, wrong),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
            "{what}: evidence"
        );
        assert_eq!(
            head_of(&ready),
            (s - 1, parent.view().hash()),
            "{what}: the head stays"
        );
        assert!(
            ready.blocks.find(s, &wrong.view().hash()).is_none(),
            "{what}: deleted"
        );
        let chain: std::vec::Vec<&Block> = blocks.iter().chain([wrong]).collect();
        assert_eq!(
            locked_pass(cut_config(), &chain),
            Some((s, ValidationReason::TailDropUnpreserved)),
            "{what}: the locked pass"
        );
    }

    let top = g.vote_engine.top_creator().expect("a top");
    let reward = g
        .chain_config
        .active_configuration()
        .expect("configured")
        .replay_block_reward();
    let before = g.node_info.balance_of(top);
    let balance = next_by_top(&g, 0);
    assert_eq!(balance.view().payload_type(), PAYLOAD_TYPE_BALANCE);
    assert_eq!(
        receive(&mut g, &balance),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&g), (s, balance.view().hash()), "admitted");
    assert_eq!(
        g.node_info.balance_of(top),
        before + u64::from(balance.view().mined_amount()) + reward,
        "FR36: mined amount plus the replay reward"
    );
    assert_eq!(g.next_obligation, Some(TailObligation::None));
    let fact = fact_at(&g, s, balance.view().hash(), &y);
    assert_eq!(
        receive(&mut g, &fact),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(
        head_of(&g),
        (s + 1, fact.view().hash()),
        "the fact block follows"
    );
}

/// AC3 — the switch replay: at the trigger-2 position a lower rank's
/// balance deviation is the active head; the top's transfer in normal form
/// and its valid fact block (the twin held), each heavier, are refused on
/// the switch replay (the head stays), while the top's canonical balance
/// block, as heavy, wins the switch (the control).
#[test]
fn a_transfer_at_a_trigger_2_position_is_refused_on_the_switch_replay() {
    roomy(transfer_refused_on_the_switch_replay);
}

fn transfer_refused_on_the_switch_replay() {
    let (g, blocks, y) = spacing_world();
    let parent = parent_of_s(&blocks);
    let s = parent.view().sequence() + 1;
    let top = g.vote_engine.top_creator().expect("a top");
    let wrong = by_top(&g, &transfer_vote(s, parent.view().hash(), 0, 7, 1));
    let fact = fact_at(&g, s - 1, parent.view().hash(), &y);
    let control = next_by_top(&g, 0);
    let active = (0..16)
        .filter(|&c| c != top && g.node_info.public_key_of(c).is_some())
        .map(|c| balance_deviation(&g, parent, c))
        .find(|d| v(d) < v(&wrong) && v(d) < v(&fact) && v(d) < v(&control))
        .expect("a lower rank whose balance deviation is lighter");
    for (what, sibling, switched) in [
        ("transfer", &wrong, false),
        ("fact block", &fact, false),
        ("control", &control, true),
    ] {
        let mut node = peer_on(0, long_storage(0), &blocks);
        receive(&mut node, &y);
        assert_eq!(
            receive(&mut node, &active),
            ReceiveBlockOutcome::AcceptedSilently,
            "{what}: the deviation is valid there"
        );
        assert_eq!(head_of(&node), (s, active.view().hash()), "{what}: active");
        receive(&mut node, sibling);
        let head = if switched { sibling } else { &active };
        assert_eq!(head_of(&node), (s, head.view().hash()), "{what}");
        assert_eq!(
            node.blocks.find(s, &sibling.view().hash()).is_some(),
            switched,
            "{what}: held"
        );
    }
}

/// AC3 — 9.3's canonical-set check runs unchanged at a trigger-2 position:
/// the canonical block's listing short by its last entry is refused with
/// `BalanceNotCanonical` in Ready and in a locked FR3 pass; the canonical
/// block passes both.
#[test]
fn a_non_canonical_trigger_2_block_is_refused() {
    roomy(non_canonical_trigger_2_block);
}

fn non_canonical_trigger_2_block() {
    let (g, blocks, _) = spacing_world();
    let parent = parent_of_s(&blocks);
    let s = parent.view().sequence() + 1;
    let canonical = next_by_top(&g, 0);
    let payload = canonical.balances().expect("a balance payload");
    let mut owners: std::vec::Vec<u32> = payload.iter().map(|info| info.owner()).collect();
    let max_node_id = payload.max_node_id();
    owners.pop();
    let short = by_top(
        &g,
        &listed_balance_block(&g, s, parent.view().hash(), &owners, max_node_id),
    );
    for (what, block, reason) in [
        ("canonical", &canonical, None),
        ("short", &short, Some(ValidationReason::BalanceNotCanonical)),
    ] {
        let mut ready = peer_on(0, long_storage(0), &blocks);
        assert_eq!(step_reason(&mut ready, block), reason, "{what}: Ready");
        let chain: std::vec::Vec<&Block> = blocks.iter().chain([block]).collect();
        assert_eq!(
            locked_pass(cut_config(), &chain),
            reason.map(|reason| (s, reason)),
            "{what}: the locked pass"
        );
    }
}

// --- AC4: the creator -------------------------------------------------------------

/// AC4 (DEC-519, DEC-543) — the top's node at the trigger-2 position's
/// parent, its mempool empty, makes the canonical balance block at once
/// (the head's accept instant: no traffic, no pacing hold); holding a twin
/// whose fact block is due, it still makes the balance block first and the
/// fact block at `s + 1`.
#[test]
fn the_top_makes_the_trigger_2_block_at_once_before_a_due_fact_block() {
    roomy(top_makes_it_at_once);
}

fn top_makes_it_at_once() {
    let (g, blocks, y) = spacing_world();
    let s = parent_of_s(&blocks).view().sequence() + 1;
    let top = g.vote_engine.top_creator().expect("a top");
    let canonical = next_by_top(&g, 0);
    for holds_twin in [false, true] {
        let mut l = peer_on(top, long_storage(top), &blocks);
        l.replenishment_at = PARKED;
        if holds_twin {
            receive(&mut l, &y);
            let head = l.active_chain_head_idx;
            assert!(
                l.due_twin_fact(head, s).is_some(),
                "precondition: a fact block due"
            );
        }
        assert_eq!(l.mempool.entry_count(), 0);
        assert_eq!(l.next_obligation, Some(TailObligation::Balance));
        let now = l
            .creation_instant(l.t_accept, Creation::Open, &mut None)
            .expect("due with an empty mempool");
        assert_eq!(now, l.t_accept, "holds twin {holds_twin}: at once");
        let (made, _) = tick(&mut l, now);
        let made = made.expect("made at once");
        assert_eq!(
            made.view().serialized_bytes(),
            canonical.view().serialized_bytes(),
            "holds twin {holds_twin}: the canonical balance block"
        );
        if holds_twin {
            let now = l
                .creation_instant(l.t_accept, Creation::Open, &mut None)
                .expect("the fact block is due at once");
            let (fact, _) = tick(&mut l, now);
            let fact = fact.expect("the fact block follows");
            assert_eq!(fact.view().payload_type(), PAYLOAD_TYPE_TWIN_FACT);
            assert_eq!(fact.view().sequence(), s + 1);
        }
    }
}

// --- AC5: the grace arming -------------------------------------------------------

/// AC5 (DEC-535, DEC-544) — the top is silent at the trigger-2 position and
/// every mempool is empty: the owed balance block arms rank 1's schedule,
/// so rank 1 makes it at its first rank instant in deviation form, the
/// canonical set; a peer admits it.
#[test]
fn a_silent_tops_trigger_2_block_is_made_by_rank_one() {
    roomy(silent_tops_trigger_2_block);
}

fn silent_tops_trigger_2_block() {
    let (g, blocks, _) = spacing_world();
    let s = parent_of_s(&blocks).view().sequence() + 1;
    let top = g.vote_engine.top_creator().expect("a top");
    let r1 = (0..16)
        .find(|&n| crate::creator::rank_of(&g.vote_engine, n) == 1)
        .expect("rank 1");
    let mut l = peer_on(r1, long_storage(r1), &blocks);
    l.replenishment_at = PARKED;
    assert_eq!(l.grace_state, GraceState::Armed, "armed by the owed block");
    let at = l.rank_instant(1).expect("rank 1's instant");
    let (outcome, _) = l.on_tick(at - 1);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    let (outcome, _) = l.on_tick(at);
    let made = created(&l, outcome);
    let view = made.view();
    assert_eq!(
        (view.sequence(), view.creator(), view.first_voted_node()),
        (s, r1, top),
        "rank 1's deviation form"
    );
    let canonical = next_by_top(&g, 0);
    assert_eq!(
        view.payload(),
        canonical.view().payload(),
        "the canonical set"
    );
    let mut peer = peer_on(0, long_storage(0), &blocks);
    let t = peer.rank_instant(1).expect("the peer's schedule is armed");
    let (outcome, _) = peer.receive_block(made.view(), t);
    assert!(matches!(
        outcome,
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert_eq!(head_of(&peer), (s, view.hash()), "admitted");
}

/// AC5 (DEC-540) — the run case: a lower rank's balance deviation `d1` at
/// the trigger-2 position opens a run and its proposer falls silent. A node
/// whose schedule is unarmed is armed by the balance opener and makes the
/// sibling of `d1` — `d1`'s payload on `s − 1` — at its rank instant.
#[test]
fn an_unarmed_node_in_a_quiet_trigger_2_run_makes_the_sibling() {
    roomy(unarmed_node_in_a_quiet_trigger_2_run);
}

fn unarmed_node_in_a_quiet_trigger_2_run() {
    let (g, blocks, _) = spacing_world();
    let parent = parent_of_s(&blocks);
    let s = parent.view().sequence() + 1;
    let rank = |r| {
        (0..16)
            .find(|&n| crate::creator::rank_of(&g.vote_engine, n) == r)
            .expect("a node of that rank")
    };
    let (r1, r2) = (rank(1), rank(2));
    let d1 = balance_deviation(&g, parent, r1);
    let mut l = peer_on(r2, long_storage(r2), &blocks);
    assert!(matches!(
        receive(&mut l, &d1),
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert_eq!(l.active_open_run, s, "d1 opens the run");
    l.replenishment_at = PARKED;
    l.grace_state = GraceState::Unarmed;
    let (outcome, _) = l.on_tick(l.t_accept);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(
        l.grace_state,
        GraceState::Armed,
        "the balance opener arms it"
    );
    let at = l.rank_instant(2).expect("an instant");
    let (outcome, _) = l.on_tick(at);
    let sibling = created(&l, outcome);
    let view = sibling.view();
    assert_eq!((view.sequence(), view.creator()), (s, r2));
    assert_eq!(view.previous_hash(), &parent.view().hash()[..]);
    assert_eq!(view.payload(), d1.view().payload(), "d1's content");
}

// --- AC6: support -----------------------------------------------------------------

/// AC6 (DEC-539) — at the trigger-2 position a lower rank's balance
/// deviation is supported by a subgroup member, and the same rank's
/// transfer deviation and a valid fact block there are refused (deleted,
/// never supported).
#[test]
fn a_trigger_2_deviation_is_supported_only_as_a_balance_block() {
    roomy(trigger_2_deviation_support);
}

fn trigger_2_deviation_support() {
    set_grace_admits(true);
    let (g, blocks, y) = spacing_world();
    let parent = parent_of_s(&blocks);
    let s = parent.view().sequence() + 1;
    let top = g.vote_engine.top_creator().expect("a top");
    for c in (1..16).filter(|&c| c != top && g.node_info.public_key_of(c).is_some()) {
        let balance = balance_deviation(&g, parent, c);
        let transfer = deviation_after(&g, parent, c, 3);
        for local in (1..16).filter(|&n| n != c && g.node_info.public_key_of(n).is_some()) {
            let mut node = peer_on(local, long_storage(local), &blocks);
            if support_for(&mut node, &balance).is_some() {
                let mut other = peer_on(local, long_storage(local), &blocks);
                let (outcome, _) = other.receive_block(transfer.view(), other.t_accept);
                assert!(
                    !matches!(outcome, ReceiveBlockOutcome::AcceptedAndSendSupport(_)),
                    "node {local}: the transfer deviation of {c} is not supported"
                );
                assert!(
                    other.blocks.find(s, &transfer.view().hash()).is_none(),
                    "node {local}: and it is refused"
                );
                let fact = fact_at(&g, s - 1, parent.view().hash(), &y);
                let mut other = peer_on(local, long_storage(local), &blocks);
                receive(&mut other, &y);
                let (outcome, _) = other.receive_block(fact.view(), other.t_accept);
                assert!(
                    !matches!(outcome, ReceiveBlockOutcome::AcceptedAndSendSupport(_)),
                    "node {local}: a fact block there is not supported"
                );
                assert!(
                    other.blocks.find(s, &fact.view().hash()).is_none(),
                    "node {local}: and it is refused"
                );
                set_grace_admits(false);
                return;
            }
        }
    }
    panic!("no subgroup member supports a balance deviation");
}

/// AC6 (DEC-539, `x ≠ y`) — at the trigger-2 position a lower rank's balance
/// deviation `d` is the active `y`. A lighter node's transfer sibling `x`
/// (verified, held beside `d`) is refused support — the position owes the
/// balance block — while its balance sibling is supported (the control).
#[test]
fn a_trigger_2_sibling_gets_support_only_as_a_balance_block() {
    roomy(trigger_2_sibling_support);
}

fn trigger_2_sibling_support() {
    set_grace_admits(true);
    let (g, blocks, _) = spacing_world();
    let parent = parent_of_s(&blocks);
    let s = parent.view().sequence() + 1;
    let top = g.vote_engine.top_creator().expect("a top");
    let known: std::vec::Vec<u32> = (0..16)
        .filter(|&c| c != top && g.node_info.public_key_of(c).is_some())
        .collect();
    let mut supporters = 0;
    for &deviator in &known {
        let d = balance_deviation(&g, parent, deviator);
        for &lighter in known.iter().filter(|&&c| c != deviator) {
            let x = deviation_after(&g, parent, lighter, 9);
            let control = balance_deviation(&g, parent, lighter);
            if v(&x) >= v(&d) || v(&control) >= v(&d) {
                continue; // not held beside d
            }
            for &local in known.iter().filter(|&&n| n != deviator && n != lighter) {
                // A member of both subgroups: it endorses `d` and, alone,
                // the balance sibling.
                let mut alone = peer_on(local, long_storage(local), &blocks);
                if support_for(&mut alone, &control).is_none() {
                    continue;
                }
                let mut l = peer_on(local, long_storage(local), &blocks);
                if support_for(&mut l, &d).is_none() {
                    continue;
                }
                supporters += 1;
                assert_eq!(head_of(&l), (s, d.view().hash()), "node {local}: y = d");
                assert_eq!(support_for(&mut l, &x), None, "node {local}: no support");
                assert_eq!(verified(&l, &x), Some(true), "node {local}: verified");
                assert!(
                    support_for(&mut l, &control).is_some(),
                    "node {local}: the balance sibling"
                );
            }
        }
    }
    assert!(supporters > 0, "precondition: a supporter in the subgroup");
    set_grace_admits(false);
}

// --- AC7: the FR3 pass ------------------------------------------------------------

/// AC7 — a locked genesis-anchored pass over the spacing world driven to
/// #31 derives (it agrees with Ready on every trigger-2 position, the world's
/// `s` among them), and a joiner's window-anchored pass over the segment
/// whose `a + W` is exactly the trigger-2 position adopts the same head,
/// while a segment topped by the top's transfer at that position refuses it
/// and never adopts it.
#[test]
fn the_pass_agrees_on_every_trigger_2_position() {
    roomy(pass_agrees);
}

fn pass_agrees() {
    let (g, blocks, _) = spacing_world();
    let s = parent_of_s(&blocks).view().sequence() + 1;
    let transfer = by_top(
        &g,
        &transfer_vote(s, parent_of_s(&blocks).view().hash(), 0, 7, 1),
    );
    let mut g = g;
    let mut chain = blocks;
    while head_of(&g).0 < (s + TEST_H - 1).max(31) {
        let block = next_by_top(&g, u64::from(head_of(&g).0));
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        chain.push(block);
    }
    // #0..=#31: the probe's 32 storage slots, `s` among them.
    assert!(
        s <= 31,
        "the trigger-2 position #{s} lies in the locked pass"
    );
    let all: std::vec::Vec<&Block> = chain[..32].iter().collect();
    assert_eq!(locked_pass(cut_config(), &all), None, "genesis-anchored");

    // `a = s − W`: the segment `a ..= a + W + H − 1`, judged from `a + W = s`.
    let a = (s - TEST_W) as usize;
    let segment = &chain[a..a + (TEST_W + TEST_H) as usize];
    let mut joiner = local_node(7, long_storage(7));
    for block in segment.iter().rev() {
        receive(&mut joiner, block);
    }
    assert!(joiner.is_ready(), "the joiner's pass derives");
    let top_seq = segment.last().expect("a block").view().sequence();
    assert_eq!(
        head_of(&joiner),
        (top_seq, segment.last().expect("a block").view().hash()),
        "the same head"
    );

    // The segment `s − W − H + 1 ..= s`, the transfer at its top `s` (its
    // `a + W = s − H + 1`, so the pass judges `s`'s drop).
    let a = (s - TEST_W - TEST_H + 1) as usize;
    let mut wrong: std::vec::Vec<&Block> = chain[a..s as usize].iter().collect();
    wrong.push(&transfer);
    let mut joiner = local_node(7, long_storage(7));
    for block in wrong.iter().rev() {
        receive(&mut joiner, block);
    }
    assert!(
        joiner.blocks.find(s, &transfer.view().hash()).is_none(),
        "the transfer at the segment's top is refused"
    );
    assert!(
        !joiner.is_ready() || head_of(&joiner).1 != transfer.view().hash(),
        "never adopted"
    );
}

// --- AC8: FR63 --------------------------------------------------------------------

/// AC8 (FR63) — the top's node at the trigger-2 position's parent, holding
/// the twin whose fact block is due, built twice from identical
/// construction inputs, makes the same sequence — the balance block, then
/// the fact block — with the same `NextCall` after each, and records the
/// same head.
#[test]
fn the_trigger_2_creation_is_deterministic() {
    roomy(trigger_2_deterministic);
}

fn trigger_2_deterministic() {
    let run = || {
        let (g, blocks, y) = spacing_world();
        let top = g.vote_engine.top_creator().expect("a top");
        let mut l = peer_on(top, long_storage(top), &blocks);
        receive(&mut l, &y);
        l.replenishment_at = PARKED;
        let mut made = std::vec::Vec::new();
        for _ in 0..2 {
            let now = l
                .creation_instant(l.t_accept, Creation::Open, &mut None)
                .expect("due");
            let (block, next) = tick(&mut l, now);
            let block = block.expect("made");
            let next = match next {
                NextCall::At(t) => Some(t),
                NextCall::Idle => None,
            };
            made.push((
                block.view().payload_type(),
                block.view().serialized_bytes().to_vec(),
                next,
            ));
        }
        (made, head_of(&l))
    };
    let (made, head) = run();
    let kinds: std::vec::Vec<u8> = made.iter().map(|(kind, _, _)| *kind).collect();
    assert_eq!(kinds, [PAYLOAD_TYPE_BALANCE, PAYLOAD_TYPE_TWIN_FACT]);
    assert_eq!((made, head), run());
}

// --- Code review RD1 (DEC-545): an unjudged drop is trusted -------------------

/// RD1 (DEC-545; DEC-330 / DEC-340) — `custodian_fee = 10 · GETCHAININFO 1`
/// and the top's mint of a 500 output at `s − W`, where `s` is the spacing
/// world's trigger-2 position: a Ready node (served, fee `10 · N_active`)
/// owes the carry-forward at `s` and admits it there. A window-anchored
/// joiner fed `s − W ..= s + H − 1` (`a + W = s`) cannot read the fee (its
/// chain-info declines), so the drop is not judged: it trusts the
/// carry-forward both ways and adopts the segment's top — trigger 2 is not
/// applied to an unjudged drop (it would demand a balance block there). The
/// canonical trigger-2 balance block, refused at `s` in Ready, is trusted
/// there too by a pass that reaches `s` with the fee declined.
#[test]
fn an_unjudged_drop_at_a_trigger_2_position_is_trusted() {
    roomy(unjudged_drop_is_trusted);
}

fn fee_config() -> ChainConfigPayloadBuilder {
    let mut builder = cut_config();
    builder
        .add_bytecode(
            parameter::CUSTODIAN_FEE,
            &super::crediting::REWARD_PER_NODE_PROGRAM[..7],
        )
        .ok()
        .expect("the program frames");
    builder
}

fn unjudged_drop_is_trusted() {
    let (_, plain, _) = spacing_world_on(fee_config(), None);
    let s = parent_of_s(&plain).view().sequence() + 1;
    let (mut g, mut chain, _) = spacing_world_on(fee_config(), Some(s - TEST_W));
    assert_eq!(
        parent_of_s(&chain).view().sequence() + 1,
        s,
        "the mint keeps the trigger-2 position"
    );
    assert_eq!(
        g.next_obligation,
        Some(TailObligation::Utxo),
        "served: owed"
    );
    assert_eq!(g.spacing_due(g.active_chain_head_idx), Some(true));
    let carry = carry_by_top(&g, s);
    let parent = parent_of_s(&chain).view().hash();
    let balance = by_top(&g, &balance_snapshot(&g, s, parent));
    let mut ready = peer_on(0, long_storage(0), &chain);
    assert_eq!(
        receive(&mut ready, &balance),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
        "Ready judges the drop: the balance block is refused there"
    );
    // The segment `s − W − H + 1 ..= s` topped by the balance block: its
    // pass reaches `s` with the fee declined, so it trusts it.
    let mut short: std::vec::Vec<&Block> =
        chain[(s - TEST_W - TEST_H + 1) as usize..].iter().collect();
    short.push(&balance);
    let mut joiner = local_node(7, long_storage(7));
    for block in short.iter().rev() {
        receive(&mut joiner, block);
    }
    assert!(joiner.is_ready(), "the balance block's pass derives");
    assert_eq!(
        head_of(&joiner),
        (s, balance.view().hash()),
        "the trigger-2 balance block at s is trusted"
    );
    assert_eq!(
        receive(&mut g, &carry),
        ReceiveBlockOutcome::AcceptedSilently,
        "Ready admits the carry-forward"
    );
    chain.push(carry);
    while head_of(&g).0 < s + TEST_H - 1 {
        let block = next_by_top(&g, u64::from(head_of(&g).0));
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        chain.push(block);
    }
    let segment = &chain[(s - TEST_W) as usize..];
    assert_eq!(segment.len() as u32, TEST_W + TEST_H);
    let top = segment.last().expect("a block");
    let mut joiner = local_node(7, long_storage(7));
    for block in segment.iter().rev() {
        receive(&mut joiner, block);
    }
    assert!(joiner.is_ready(), "the joiner's pass derives");
    assert_eq!(
        head_of(&joiner),
        (top.view().sequence(), top.view().hash()),
        "the carry-forward at a + W is trusted"
    );
}

// --- Story 9.5 review P4: the carry-forward's fee at its pre-state ------------

/// The chain-info custodian fee at `g`'s head's post-state, the pre-state of
/// the next block (DEC-330).
fn fee_at(g: &Chain16<LongStorage>) -> u64 {
    g.chain_config
        .active_configuration()
        .expect("locked")
        .with_chain_info(&g.projection_chain_info(true))
        .custodian_fee()
}

/// Story 9.5 AC2 / AC9 (DEC-330, review P4) — the carry-forward's custodian
/// fee is the carrying block's pre-state's, not the dropping block's: under
/// `custodian_fee = 10 · N_active`, nodes register between the mint at
/// `s − W` and `s` (under Schnorr and `bls-min-pk`; under `bls-min-sig` the
/// world's registrations all precede the mint), so the two fees differ. At `s` a Ready node admits the
/// carry-forward of `500 − fee(s − 1)` and refuses the one of
/// `500 − fee(s − W − 1)`. (A joiner on this world is window-anchored, its
/// chain-info declines, and it trusts the drop both ways, DEC-545:
/// [`an_unjudged_drop_at_a_trigger_2_position_is_trusted`].)
#[test]
fn the_carry_forwards_fee_is_its_pre_states() {
    roomy(carry_forwards_fee_is_its_pre_states);
}

fn carry_forwards_fee_is_its_pre_states() {
    let (_, plain, _) = spacing_world_on(fee_config(), None);
    let s = parent_of_s(&plain).view().sequence() + 1;
    let (g, chain, _) = spacing_world_on(fee_config(), Some(s - TEST_W));
    let at_mint = peer_on(0, long_storage(0), &chain[..(s - TEST_W) as usize]);
    let (then, now) = (fee_at(&at_mint), fee_at(&g));
    // Under `bls-min-sig` (`K_max = 2`) the world's four registrations all
    // precede the mint, so the two fees agree there and the stale block is
    // the valid one: the scheme only checks that both readings agree.
    if then == now {
        assert_eq!(balance_k_max(cut_limit()), 2, "only the small-K_max world");
        return;
    }
    let good = carry_by_top(&g, s);
    let stale = {
        let mined = g
            .creation_header(g.active_chain_head_idx, s, false)
            .expect("a header")
            .mined_amount;
        let tx = utxo_tx(s, &[], None, &[Ok(500 - then)]);
        by_top(&g, &complex_tx_block(s, head_of(&g).1, 0, mined, &[&tx]))
    };
    let mut ready = peer_on(0, long_storage(0), &chain);
    assert_eq!(
        receive(&mut ready, &stale),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
        "the dropping block's fee"
    );
    assert_eq!(
        receive(&mut ready, &good),
        ReceiveBlockOutcome::AcceptedSilently,
        "the pre-state's fee"
    );
}

// --- Code review P6: a real run -----------------------------------------------

/// AC1 (DEC-519) — a real approval run: node #0's direct run on
/// [`config_run_chain`] (deviation #23, replays #24..=#26, evidence #27).
/// With the watermark forced so that `expected = 1` (the latest balance
/// block, #16, is then long past it), trigger 2 owes nothing at the run
/// positions #24..=#26 — only the open run decides there — nor at #27 (also
/// a clean slot), and holds at #28, once the evidence closes the run.
#[test]
fn trigger_2_waits_for_the_approval_evidence() {
    roomy(trigger_2_waits_for_the_evidence);
}

fn trigger_2_waits_for_the_evidence() {
    let (_, blocks, d, replays, e) = config_run_evidence(0);
    let mut l = peer_on(3, long_storage(3), &blocks);
    let limit = l
        .chain_config
        .active_configuration()
        .expect("configured")
        .block_size_limit();
    let k = balance_k_max(limit) as u32;
    assert!(k > 0);
    let registered = l.node_info.max_known_node_id();
    // `N_active = 16 · K_max`: `⌈W / 16⌉ = 1` block between balance blocks.
    let due = |l: &mut Chain16<LongStorage>| {
        l.node_info.set_max_known_node_id(16 * k - 1);
        let due = l.spacing_due(l.active_chain_head_idx);
        l.node_info.set_max_known_node_id(registered);
        due
    };
    for block in core::iter::once(&d).chain(&replays) {
        assert_eq!(
            receive(&mut l, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        let s = head_of(&l).0 + 1;
        assert_eq!(l.active_open_run, CONFIG_RUN_P, "#{s}: inside the run");
        // #27, the evidence's position, is a clean slot (`CONFIG_RUN_P + 4`).
        let clean = crate::api::evidence::is_clean_slot(s, Some(TEST_H));
        assert_eq!(clean, s == CONFIG_RUN_P + 4, "#{s}");
        assert_eq!(due(&mut l), Some(false), "#{s}: the open run");
    }
    assert_eq!(receive(&mut l, &e), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&l), (CONFIG_RUN_P + 4, e.view().hash()));
    assert_eq!(
        l.active_open_run, NO_OPEN_RUN,
        "the evidence closes the run"
    );
    assert!(!crate::api::evidence::is_clean_slot(
        CONFIG_RUN_P + 5,
        Some(TEST_H)
    ));
    assert_eq!(due(&mut l), Some(true), "#28: due once the run closes");
}
