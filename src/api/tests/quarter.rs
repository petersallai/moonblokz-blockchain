//! Story 9.5 review RD4 (DEC-551) — the quarter clean-slot spacing in a
//! `W = 24`, `H = 12` world (`K = ⌊H/4⌋ = 3`, slots `s ≡ 2 (mod 3)`):
//! a twin fact block held back by back-to-back runs under dense
//! carry-forwards lands at the next free slot, by `s + 1 + (r + 1)·K ≤ s + H`
//! — the code counterpart of `moonblokz-model`'s
//! `lifecycleCarryDenseQuarter` (`quarterOneRunLandsTest`,
//! `quarterTwoRunsLandTest`).

use super::creation::{PARKED, tick};
use super::*;
use crate::api::creation::Creation;

/// The window of this world.
const W: u32 = 24;
/// Its horizon: `H < W` (§6 check 15), `K = 3` divides `W` (check 21).
const H: u32 = 12;
/// The clean-slot spacing at `H` (DEC-551).
const K: u32 = 3;
/// The block table: `W + 2H` (§6 check 16).
const BLOCKS: usize = (W + 2 * H) as usize;
/// The twin's position: `s + 1` is a slot, the worst alignment.
const S: u32 = 28;

type Storage24 = MemoryBackend<{ BLOCKS * MAX_BLOCK_SIZE + 8000 }>;
type Chain24 = ChainCap<Storage24, W, BLOCKS>;

/// The run proposer: registered, never voted for, so never the top.
const PROPOSER: u32 = 5;

fn storage24(local: u32) -> Storage24 {
    let mut storage = Storage24::new();
    storage
        .init(
            [key_of(local); PRIVATE_KEY_SIZE],
            0,
            [0u8; INIT_PARAMS_SIZE],
        )
        .ok()
        .expect("the test backend initializes");
    storage
}

/// The slot test, independent of `is_clean_slot`.
fn slot(seq: u32) -> bool {
    seq % K == K - 1
}

/// The positions whose drop is a mint: `S + 2`, `S + 3`, `S + 5`, `S + 6`,
/// `S + 8`, `S + 9` — every position above `S + 1` up to `S + 10` but the
/// slots.
fn minted(seq: u32) -> bool {
    (S + 2 - W..=S + 9 - W).contains(&seq) && !slot(seq)
}

/// Node #0's mint at `seq` on `prev`: one complex transaction from its
/// balance paying two UTXO outputs above the custodian fee.
fn mint(seq: u32, prev: [u8; 32]) -> Block {
    let amounts = [1_000 + u64::from(seq), 2_000 + u64::from(seq)];
    let outputs: std::vec::Vec<Result<u64, (u32, u64)>> = amounts.iter().map(|&a| Ok(a)).collect();
    let total: u64 = amounts.iter().sum();
    let tx = utxo_tx_vote(1 + seq % 2, seq, &[], Some((0, total + CX_FEE)), &outputs);
    complex_tx_block(seq, prev, 0, 0, &[&tx])
}

/// The carry-forward the next block on `g`'s head owes, by the production
/// generator, as a transaction block template.
fn carry(g: &Chain24) -> Option<Block> {
    let (seq, prev) = (head_of(g).0 + 1, head_of(g).1);
    let mut buf = [0u8; MAX_TRANSACTION_SIZE];
    let len = g
        .build_carry_forward_into(g.dropped_at_head()?, &mut buf)
        .ok()?;
    let bytes = buf[..len].to_vec();
    Some(tx_block(seq, prev, 0, move |b| {
        b.add_transaction_bytes(&bytes).ok().expect("fits");
    }))
}

/// The top's next block on `g`: the owed carry-forward, the owed replay, else
/// node #0's transfer voting for node #1 or #2 ([`top_extension`]).
fn next_by_top(g: &Chain24, amount: u64) -> Block {
    if g.next_obligation == Some(TailObligation::Utxo) {
        return by_top(g, &carry(g).expect("owed"));
    }
    let top = g.vote_engine.top_creator().expect("a top");
    top_extension(g, if top == 1 { 2 } else { 1 }, amount)
}

/// `block` admitted by every node of `nodes`.
fn admit(nodes: &mut [&mut Chain24], block: &Block) {
    for node in nodes.iter_mut() {
        assert_eq!(
            receive(node, block),
            ReceiveBlockOutcome::AcceptedSilently,
            "#{}",
            block.view().sequence()
        );
    }
}

/// The world: node #0 `g` founds a `W = 24`, `H = 12` chain; the slot #2
/// holds a clean transfer, #3 registers nodes #1..=#5; node #0 mints at the
/// positions [`minted`] drops; every block is its parent's top's. Driven
/// to `S − 1`, then `x` at `S` by the top. Returns `g`, the proposer `l`
/// (node #5, Ready on the same blocks), the active blocks #0..=#S and `y`,
/// `x`'s lighter twin by the same creator, not admitted.
fn world() -> (Chain24, Chain24, std::vec::Vec<Block>, Block) {
    let mut g: Chain24 = local_node_cap(0, storage24(0));
    let genesis = g
        .process_genesis(CURRENCY, window_horizon_config_builder(W, H).content())
        .ok()
        .expect("genesis");
    let mut l: Chain24 = local_node_cap(PROPOSER, storage24(PROPOSER));
    let blocks = std::vec::Vec::from([genesis.block_zero, genesis.block_one]);
    for block in [&blocks[1], &blocks[0]] {
        assert_eq!(
            receive(&mut l, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let mut blocks = blocks;
    for seq in 2..S {
        let prev = head_of(&g).1;
        let block = match seq {
            2 => {
                let nt = transfer_tx_vote(seq, 0, 1, 0);
                by_top(
                    &g,
                    &tx_block(seq, prev, 0, |b| {
                        b.add_node_transfer(&nt).ok().expect("add transfer");
                    }),
                )
            }
            3 => {
                let template = tx_block(seq, prev, 0, |b| {
                    for n in 1..=PROPOSER {
                        b.add_registration(&registration_tx(seq - 1, 0, n, key_of(n)))
                            .ok()
                            .expect("add registration");
                    }
                });
                by_top(&g, &template)
            }
            _ if minted(seq) => by_top(&g, &mint(seq, prev)),
            _ if slot(seq) && minted(seq - 1) => {
                // The production slot rule is `K = 3`'s: a mint at a slot
                // between the minted positions is refused (DEC-551).
                let refused = by_top(&g, &mint(seq, prev));
                assert_eq!(
                    crate::api::evidence::slot_rule(&refused.view(), Some(H)),
                    Err(ValidationReason::SlotNotClean),
                    "#{seq}: a slot"
                );
                next_by_top(&g, u64::from(seq))
            }
            _ => next_by_top(&g, u64::from(seq)),
        };
        admit(&mut [&mut g, &mut l], &block);
        blocks.push(block);
    }
    assert_eq!(
        g.next_obligation,
        Some(TailObligation::None),
        "#{S} owes nothing"
    );
    let x = next_by_top(&g, u64::from(S));
    let rank = tip_rank(&x);
    let y = (40..104)
        .map(|amount| next_by_top(&g, amount))
        .find(|t| !tip_rank(t).outranks(&rank))
        .expect("a lighter twin");
    admit(&mut [&mut g, &mut l], &x);
    blocks.push(x);
    l.replenishment_at = PARKED;
    (g, l, blocks, y)
}

#[test]
fn the_quarter_world_owes_carry_forwards_at_every_free_position() {
    roomy(quarter_world_owes_carry_forwards_at_every_free_position);
}

fn quarter_world_owes_carry_forwards_at_every_free_position() {
    let (mut g, mut l, mut blocks, _) = world();
    for seq in S + 1..=S + 10 {
        let owed = g.next_obligation;
        if slot(seq) {
            assert_eq!(owed, Some(TailObligation::None), "#{seq}: a slot");
        } else {
            assert_eq!(owed, Some(TailObligation::Utxo), "#{seq}");
        }
        let block = next_by_top(&g, u64::from(seq));
        admit(&mut [&mut g, &mut l], &block);
        blocks.push(block);
    }
}

/// Node #5's run opened by `d`, the next block on the head: `g` and `l`
/// admit it, `l` opens its accumulator; `y`, if given, arrives inside the run
/// (the model's order). `l` emits each owed carry-forward ID 27 after the
/// previous emission — the production generator's, alone (DEC-548) — and,
/// once its package completes, the approval evidence at the first position
/// owing nothing. Returns the evidence's sequence.
fn run(
    g: &mut Chain24,
    l: &mut Chain24,
    blocks: &mut std::vec::Vec<Block>,
    d: Block,
    y: Option<&Block>,
) -> u32 {
    let (p, hash) = (d.view().sequence(), d.view().hash());
    admit(&mut [&mut *g, &mut *l], &d);
    assert_eq!(l.active_open_run, p, "#{p} opens a run");
    let d_idx = l.active_chain_head_idx;
    accumulate(l, &d, d_idx, 1);
    blocks.push(d);
    if let Some(y) = y {
        for node in [&mut *g, &mut *l] {
            assert_eq!(receive(node, y), ReceiveBlockOutcome::AcceptedSilently);
        }
        assert_eq!(head_of(l).1, hash, "y is a side block");
    }
    let delay = insertion_delay(l);
    let mut emitted = l.t_accept;
    l.last_emit_ms = emitted;
    while g.next_obligation == Some(TailObligation::Utxo) {
        let expected = carry(g).expect("owed");
        let due = emitted + delay;
        let (outcome, _) = l.on_tick(due);
        let replay = created(l, outcome);
        let view = replay.view();
        assert_eq!(
            view.payload(),
            expected.view().payload(),
            "#{}",
            view.sequence()
        );
        assert_eq!((view.creator(), view.consumed_votes()), (PROPOSER, 0));
        assert_eq!(receive(g, &replay), ReceiveBlockOutcome::AcceptedSilently);
        blocks.push(replay);
        emitted = due;
    }
    let (_, r_eff, _) = l.approval.counts();
    let members: std::vec::Vec<u32> = l.approval.members().to_vec();
    for &member in &members[1..usize::from(r_eff)] {
        assert_eq!(
            intake(l, &support_by(member, PROPOSER, p, hash)),
            ReceiveSupportOutcome::Accepted
        );
    }
    let tip = l.active_chain_head_idx;
    assert_eq!(l.run_step(emitted), Some((tip, ApprovalStep::Evidence)));
    let (outcome, _) = l.on_tick(emitted);
    let evidence = created(l, outcome);
    let e = evidence.view().sequence();
    assert_eq!(evidence.view().payload_type(), PAYLOAD_TYPE_APPROVAL);
    assert_eq!(receive(g, &evidence), ReceiveBlockOutcome::AcceptedSilently);
    blocks.push(evidence);
    e
}

/// The block the top of `g`'s creator order makes on the head: a fresh
/// node of that id fed `blocks` and `y`, ticked at its creation instant.
fn top_makes(g: &Chain24, blocks: &[Block], y: &Block) -> Block {
    let top = g.vote_engine.top_creator().expect("a top");
    let mut peer: Chain24 = local_node_cap(top, storage24(top));
    for block in [&blocks[1], &blocks[0]].into_iter().chain(&blocks[2..]) {
        assert_eq!(
            receive(&mut peer, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(receive(&mut peer, y), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&peer), head_of(g));
    peer.replenishment_at = PARKED;
    let now = peer
        .creation_instant(peer.t_accept, Creation::Open, &mut None)
        .expect("the top creates");
    tick(&mut peer, now).0.expect("a block")
}

/// After the runs, the top makes each block up to the fact block: the owed
/// carry-forward wherever one is owed (C6: a due carry-forward goes before
/// a due fact block), the fact block at the first slot. Returns its
/// sequence.
fn fact_lands(
    g: &mut Chain24,
    l: &mut Chain24,
    blocks: &mut std::vec::Vec<Block>,
    y: &Block,
) -> u32 {
    loop {
        let seq = head_of(g).0 + 1;
        assert!(
            g.due_twin_fact(g.active_chain_head_idx, seq).is_some(),
            "#{seq}: due"
        );
        let owed =
            (g.next_obligation == Some(TailObligation::Utxo)).then(|| carry(g).expect("owed"));
        let block = top_makes(g, blocks, y);
        let view = block.view();
        assert_eq!(view.sequence(), seq);
        match &owed {
            Some(expected) => assert_eq!(
                view.payload(),
                expected.view().payload(),
                "#{seq}: the carry-forward first"
            ),
            None => assert_eq!(view.payload_type(), PAYLOAD_TYPE_TWIN_FACT, "#{seq}"),
        }
        admit(&mut [&mut *g, &mut *l], &block);
        blocks.push(block);
        if owed.is_none() {
            assert!(slot(seq), "#{seq}: the fact block at a slot");
            return seq;
        }
    }
}

/// One run (`quarterOneRunLandsTest`): node #5's deviation at the slot
/// `S + 1` opens a run while `y` arrives; its carry-forwards take `S + 2`
/// and `S + 3`, its approval evidence the slot `S + 4`; the top carries
/// `S + 5` and `S + 6` and makes the fact block at the slot
/// `S + 1 + 2K = S + 7 ≤ S + H`.
#[test]
fn one_run_delays_the_fact_block_to_the_next_slot() {
    roomy(one_run_delays_the_fact_block_to_the_next_slot_body);
}

fn one_run_delays_the_fact_block_to_the_next_slot_body() {
    let (mut g, mut l, mut blocks, y) = world();
    let d = deviation_after(&g, blocks.last().expect("x"), PROPOSER, 1);
    assert!(slot(S + 1), "the worst alignment");
    let e = run(&mut g, &mut l, &mut blocks, d, Some(&y));
    assert_eq!(e, S + 1 + K, "the evidence at the next slot");
    let f = fact_lands(&mut g, &mut l, &mut blocks, &y);
    assert_eq!(f, S + 1 + 2 * K);
    assert!(f <= S + H);
}

/// Two runs back to back (`quarterTwoRunsLandTest`): after the first run's
/// evidence at `S + 4`, node #5's deviation carrying the owed carry-forward
/// opens a second run at `S + 5`; its carry-forward takes `S + 6`, its
/// evidence the slot `S + 7`; the top carries `S + 8` and `S + 9` and makes
/// the fact block at the slot `S + 1 + 3K = S + 10 ≤ S + H` — two runs fit
/// from `H = 12` (DEC-551).
#[test]
fn two_back_to_back_runs_land_the_fact_block_by_s_plus_h() {
    roomy(two_back_to_back_runs_land_the_fact_block_by_s_plus_h_body);
}

fn two_back_to_back_runs_land_the_fact_block_by_s_plus_h_body() {
    let (mut g, mut l, mut blocks, y) = world();
    let d = deviation_after(&g, blocks.last().expect("x"), PROPOSER, 1);
    assert_eq!(run(&mut g, &mut l, &mut blocks, d, Some(&y)), S + 1 + K);
    let d2 = deviation_on(&g, &carry(&g).expect("owed at S + 5"), PROPOSER);
    let e = run(&mut g, &mut l, &mut blocks, d2, None);
    assert_eq!(e, S + 1 + 2 * K, "the second evidence at the next slot");
    let f = fact_lands(&mut g, &mut l, &mut blocks, &y);
    assert_eq!(f, S + 1 + 3 * K);
    assert!(f <= S + H);
}
