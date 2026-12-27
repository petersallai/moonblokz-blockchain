//! Story 9.5 — the FR51 carry-forward: the binding's refusal of an unowed one
//! (AC1), the content check in the drop's single read (AC2) and the
//! byte-decidable shape at Tier 1 (AC3).

use super::creation::PARKED;
use super::fact::LongStorage;
use super::window::{admit_all, w6_founder_with_mint, w6_founder_with_mint_spending};
use super::*;
use crate::api::creation::reaches_threshold;
use moonblokz_chain_types::ComplexTransaction;

/// A carry-forward's outputs, in order.
type Outputs = std::vec::Vec<([u8; PUBLIC_KEY_SIZE], u64)>;

/// The universal test address every `utxo_tx` output pays.
pub(super) fn address() -> [u8; PUBLIC_KEY_SIZE] {
    *Crypto::new([1u8; PRIVATE_KEY_SIZE])
        .ok()
        .expect("test key")
        .public_key()
        .serialize()
}

/// A zero-input complex transaction with `vote` paying `(address, amount)`
/// UTXO outputs in order.
pub(super) fn carry_tx(vote: u32, outputs: &[([u8; PUBLIC_KEY_SIZE], u64)]) -> ComplexTransaction {
    let mut cx = ComplexTransaction::new(vote);
    for (address, amount) in outputs {
        cx.add_utxo_output(address, *amount)
            .ok()
            .expect("an output");
    }
    cx
}

/// The W6 founder's mint at #3 (`mint`), with `spend` at #4, and the block #9
/// that drops it carrying `carry`. Returns the founder Ready at #8, the chain
/// #0..=#8 and #9.
pub(super) fn world(
    mint: &[u64],
    spend: Option<&ComplexTransaction>,
    carry: &[&ComplexTransaction],
) -> (W6Chain, std::vec::Vec<Block>, Block) {
    let outputs: std::vec::Vec<Result<u64, (u32, u64)>> = mint.iter().map(|&a| Ok(a)).collect();
    let (founder, chain) = w6_founder_with_mint_spending(&outputs, spend);
    let nine = complex_tx_block(9, chain[8].view().hash(), 0, 0, carry);
    (founder, chain, nine)
}

/// Ready: `block` extends the head, or is refused with the head unchanged.
fn ready_admits(founder: &mut W6Chain, block: &Block) -> bool {
    let before = founder.active_chain_head_idx;
    match receive(founder, block) {
        ReceiveBlockOutcome::AcceptedSilently => {
            assert_eq!(
                founder
                    .blocks
                    .get(founder.active_chain_head_idx)
                    .map(|e| *e.hash()),
                Some(block.view().hash()),
                "the block becomes the head"
            );
            true
        }
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence) => {
            assert_eq!(founder.active_chain_head_idx, before, "the head stays");
            assert!(
                founder
                    .blocks
                    .find(block.view().sequence(), &block.view().hash())
                    .is_none(),
                "deleted"
            );
            false
        }
        other => panic!("unexpected outcome {other:?}"),
    }
}

/// The genesis-anchored FR3 pass over `chain` topped by `top`.
fn pass(chain: &[Block], top: &Block) -> Result<(), ProcessingError> {
    let mut bc = new_w6_chain();
    let refs: std::vec::Vec<&Block> = chain.iter().chain([top]).collect();
    admit_all(&mut bc, &refs);
    let ti = bc
        .blocks
        .find(top.view().sequence(), &top.view().hash())
        .expect("stored");
    bc.run_processing_pass(ti).map(|_| ())
}

fn invalid_at(verdict: Result<(), ProcessingError>, reason: ValidationReason) -> bool {
    matches!(verdict, Err(ProcessingError::Invalid { reason: r, .. }) if r == reason)
}

// --- AC1: the binding refuses an unowed carry-forward ------------------------

/// AC1 (DEC-392, FR51 "only when") — a carry-forward where the drop owes none
/// is refused: at `s ≥ W` where every unspent output is at most the fee
/// (DEC-330) or where none is left (no set bit), and below `W` where nothing
/// drops. Ready deletes it, the FR3
/// pass names `CarryForwardUnowed`.
#[test]
fn an_unowed_carry_forward_is_refused() {
    // #3's outputs are all at most the fee (1): #9 owes nothing.
    let carry = carry_tx(0, &[(address(), 1)]);
    let (mut founder, chain, nine) = world(&[1, 1], None, &[&carry]);
    assert!(!ready_admits(&mut founder, &nine), "s ≥ W, nothing owed");
    assert!(invalid_at(
        pass(&chain, &nine),
        ValidationReason::CarryForwardUnowed
    ));

    // No set bit (review P5): #4 spends #3's only output, so #9's drop owes
    // nothing from RAM, without the fee read.
    let spend = utxo_tx(4, &[(3, 0, 50_000)], None, &[Err((0, 50_000 - CX_FEE))]);
    let carry = carry_tx(0, &[(address(), 49_999)]);
    let (mut founder, chain, nine) = world(&[50_000], Some(&spend), &[&carry]);
    let three = founder.blocks.find(3, &chain[3].view().hash()).expect("#3");
    assert_eq!(founder.blocks.has_available_utxo(three), Some(false));
    assert!(!ready_admits(&mut founder, &nine), "no set bit");
    assert!(invalid_at(
        pass(&chain, &nine),
        ValidationReason::CarryForwardUnowed
    ));
    let carry = carry_tx(0, &[(address(), 1)]);

    // Below `W`: a block at #4 drops nothing (the pass's complete segment).
    let (_, chain) = w6_founder_with_mint(&[Ok(5)]);
    let four = complex_tx_block(4, chain[3].view().hash(), 0, 0, &[&carry]);
    assert!(invalid_at(
        pass(&chain[..4], &four),
        ValidationReason::CarryForwardUnowed
    ));

    // Ready below `W` (`TEST_W = 16`): the carry-forward at #2 is refused, the
    // head stays.
    let (mut bc, _, b1) = ready_genesis(TEST_W);
    let two = complex_tx_block(2, b1.view().hash(), 0, 0, &[&carry]);
    assert_eq!(
        receive(&mut bc, &two),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(head_of(&bc), (1, b1.view().hash()));
}

/// AC1 — the same block owed: the exact carry-forward at #9 is admitted in
/// Ready and passes the FR3 pass; one missing where owed stays
/// `TailDropUnpreserved`.
#[test]
fn an_owed_carry_forward_is_admitted_and_a_missing_one_refused() {
    let carry = carry_tx(0, &[(address(), 4)]);
    let (mut founder, chain, nine) = world(&[5], None, &[&carry]);
    assert!(pass(&chain, &nine).is_ok());
    assert!(ready_admits(&mut founder, &nine));

    let (mut founder, chain) = w6_founder_with_mint(&[Ok(5)]);
    let plain = w6_clean_block(9, chain[8].view().hash(), 0);
    assert!(!ready_admits(&mut founder, &plain));
    assert!(invalid_at(
        pass(&chain, &plain),
        ValidationReason::TailDropUnpreserved
    ));
}

// --- AC2: the content check in lockstep ----------------------------------------

/// AC2 (DEC-520, DEC-196 (d)) — #3 mints 1, 50 000, 2, 90 000 (fee 1): owed
/// `(a, 49 999), (a, 1), (a, 89 999)` in that order, the 1 discarded. Every
/// deviation from that sequence is refused in Ready and named
/// `CarryForwardMismatch` by the FR3 pass; the exact one is admitted by both.
#[test]
fn the_carry_forward_content_is_checked_in_the_drops_read() {
    const MINT: [u64; 4] = [1, 50_000, 2, 90_000];
    let a = address();
    let other = [7u8; PUBLIC_KEY_SIZE];
    let exact = [(a, 49_999), (a, 1), (a, 89_999)];
    let cases: [(&str, Outputs); 8] = [
        (
            "an amount one above",
            std::vec![(a, 50_000), (a, 1), (a, 89_999)],
        ),
        (
            "an amount one below",
            std::vec![(a, 49_998), (a, 1), (a, 89_999)],
        ),
        (
            "an address changed",
            std::vec![(a, 49_999), (other, 1), (a, 89_999)],
        ),
        ("reordered", std::vec![(a, 1), (a, 49_999), (a, 89_999)]),
        (
            "an owed output omitted",
            std::vec![(a, 49_999), (a, 89_999)],
        ),
        (
            "the at-fee output carried",
            std::vec![(a, 0), (a, 49_999), (a, 1), (a, 89_999)],
        ),
        (
            "an extra trailing output",
            std::vec![(a, 49_999), (a, 1), (a, 89_999), (a, 3)],
        ),
        ("nothing", std::vec![(a, 89_999)]),
    ];
    for (what, outputs) in cases {
        let carry = carry_tx(0, &outputs);
        let (mut founder, chain, nine) = world(&MINT, None, &[&carry]);
        assert!(!ready_admits(&mut founder, &nine), "Ready: {what}");
        assert!(
            invalid_at(pass(&chain, &nine), ValidationReason::CarryForwardMismatch),
            "pass: {what}"
        );
    }
    let carry = carry_tx(0, &exact);
    let (mut founder, chain, nine) = world(&MINT, None, &[&carry]);
    assert!(pass(&chain, &nine).is_ok(), "pass: exact");
    assert!(ready_admits(&mut founder, &nine), "Ready: exact");
}

/// AC2 — a spent output is not owed: #4 spends #3's 50 000, so #9 owes
/// `(a, 1), (a, 89 999)`; carrying the spent one is refused, the rest
/// admitted. Mixed content after the carry-forward is admitted (FR45).
#[test]
fn a_spent_output_is_not_carried() {
    const MINT: [u64; 4] = [1, 50_000, 2, 90_000];
    let a = address();
    let spend = utxo_tx(4, &[(3, 1, 50_000)], None, &[Err((0, 50_000 - CX_FEE))]);
    let carried = carry_tx(0, &[(a, 49_999), (a, 1), (a, 89_999)]);
    let (mut founder, chain, nine) = world(&MINT, Some(&spend), &[&carried]);
    assert!(
        !ready_admits(&mut founder, &nine),
        "the spent output carried"
    );
    assert!(invalid_at(
        pass(&chain, &nine),
        ValidationReason::CarryForwardMismatch
    ));

    let exact = carry_tx(0, &[(a, 1), (a, 89_999)]);
    let ordinary = utxo_tx(9, &[], Some((0, 10 + CX_FEE)), &[Err((0, 10))]);
    let (mut founder, chain, nine) = world(&MINT, Some(&spend), &[&exact, &ordinary]);
    assert!(pass(&chain, &nine).is_ok());
    assert!(ready_admits(&mut founder, &nine));
}

// --- AC3: the byte-decidable shape at Tier 1 -------------------------------------

/// AC3 (DEC-546, DEC-547) — two zero-input transactions in one block, a
/// zero-input transaction with a balance output, and a carry-forward voting
/// node #1 are refused at Tier 1 (`CarryForwardMalformed`), before any state
/// is read — at an owed position, where the content would otherwise match,
/// and at side intake.
#[test]
fn the_carry_forward_shape_is_refused_at_tier_1() {
    let a = address();
    let exact = carry_tx(0, &[(a, 4)]);
    let second = carry_tx(0, &[(a, 1)]);
    let voting = carry_tx(1, &[(a, 4)]);
    let mut balance_out = carry_tx(0, &[(a, 4)]);
    balance_out
        .add_balance_output(0, 1)
        .ok()
        .expect("a balance output");
    let cases: [(&str, std::vec::Vec<&ComplexTransaction>); 3] = [
        ("two carry-forwards", std::vec![&exact, &second]),
        ("a balance output", std::vec![&balance_out]),
        ("vote 1", std::vec![&voting]),
    ];
    for (what, txs) in cases {
        let (mut founder, chain, nine) = world(&[5], None, &txs);
        // Side intake (review P8): a sibling of the active #7 (not a clean
        // slot under `H = 3`), refused by the same gate.
        let side = complex_tx_block(7, chain[6].view().hash(), 0, 0, &txs);
        for (block, at) in [(&nine, "an extension"), (&side, "a side block")] {
            assert_eq!(
                founder.tier1_admit(&block.view(), &block.view().hash()),
                Err(AdmitError::Rejected(Tier1Failure::CarryForwardMalformed)),
                "{what}: {at}"
            );
            assert_eq!(
                receive(&mut founder, block),
                ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
                "{what}: {at}"
            );
        }
        assert_eq!(w6_head(&founder).0, 8, "{what}");
    }
}

// --- AC4: the generator and the creator ------------------------------------------

/// The transactions of `bc`'s head, as bytes.
fn head_txs(bc: &W6Chain) -> std::vec::Vec<std::vec::Vec<u8>> {
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = bc
        .view_retained(bc.active_chain_head_idx, &mut buf)
        .expect("the head");
    assert_eq!(view.payload_type(), PAYLOAD_TYPE_TRANSACTION);
    view.transactions()
        .expect("a transaction block")
        .iter()
        .map(|tx| tx.as_bytes().to_vec())
        .collect()
}

/// The sequence of the block `on_tick` at `now` created, if any.
fn tick(bc: &mut W6Chain, now: u64) -> Option<u32> {
    match bc.on_tick(now) {
        (TickOutcome::SendCreatedBlock(created), _) => {
            let mut buf = [0u8; MAX_BLOCK_SIZE];
            bc.stored_block(&created, &mut buf).map(|v| v.sequence())
        }
        _ => None,
    }
}

/// The founder's transfer anchored at #8, `comment` making it unique.
fn transfer_tx(comment: u64) -> NodeTransfer {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    NodeTransfer::new_signed(0, 8, 0, 0, 0, TEST_TRANSFER_FEE, comment, &signer)
}

/// AC4 (DEC-521, M11) — with an empty mempool a due carry-forward is a
/// candidate: the creation instant is trigger (b)'s `t_accept + ID 1`, the
/// fill bound its RAM bound (every available output, `vote` 0), and the tick
/// at that instant makes the carry-forward-only block — not before it. With
/// nothing owed and an empty mempool there is no instant.
#[test]
fn an_owed_carry_forward_alone_is_made_at_the_interval() {
    let (mut founder, _) = w6_founder_with_mint(&[Ok(5)]);
    founder.replenishment_at = PARKED;
    assert_eq!(founder.mempool.entry_count(), 0, "an empty mempool");
    assert!(founder.carry_due());
    let t = founder.t_accept;
    let (_, interval, _) = founder.creation_parameters().expect("parameters");
    let at = t + u64::from(interval);
    assert_eq!(
        founder.creation_instant(t, Creation::Open, &mut None),
        Some(at)
    );
    assert_eq!(
        founder.fill_bound(9),
        Some((1, 2 + COMPLEX_TRANSACTION_BASE_SIZE + UTXO_OUTPUT_SIZE))
    );
    assert_eq!(tick(&mut founder, at - 1), None, "before the interval");
    assert_eq!(tick(&mut founder, at), Some(9));
    let carry = carry_tx(0, &[(address(), 4)]);
    assert_eq!(head_txs(&founder), [carry.as_bytes().to_vec()]);

    let (founder, _) = w6_founder_with_mint(&[Ok(1)]);
    assert!(!founder.carry_due());
    let t = founder.t_accept;
    assert_eq!(founder.creation_instant(t, Creation::Open, &mut None), None);
}

/// AC4 (DEC-521, FR45 trigger (a)) — the carry-forward's bytes count toward
/// the fill threshold: transfers are submitted until the carry-forward and
/// they reach it (the transfers alone do not); the instant is then `now`,
/// and the block made at once carries the carry-forward first and every
/// transfer after it.
#[test]
fn the_carry_forward_counts_toward_the_fill_threshold() {
    // Six outputs: the carry-forward outweighs a transfer, and the mint stays
    // under `CX_FEE` bytes (the fee policy's per-byte floor) in every scheme.
    const OUTPUTS: usize = 6;
    let (mut founder, _) = w6_founder_with_mint(&[Ok(1_000); OUTPUTS]);
    founder.replenishment_at = PARKED;
    let now = founder.t_accept;
    let (percent, interval, _) = founder.creation_parameters().expect("parameters");
    let limit = founder.enforceable_block_size_limit() as usize;
    let carry = COMPLEX_TRANSACTION_BASE_SIZE + OUTPUTS * UTXO_OUTPUT_SIZE;
    let mut submitted = std::vec::Vec::new();
    loop {
        let tx = transfer_tx(submitted.len() as u64);
        let view = TransactionView::from_bytes(tx.as_bytes()).expect("a transaction");
        let (outcome, _) = founder.receive_transaction(view, now);
        assert_eq!(outcome, ReceiveTransactionOutcome::AcceptedToMempool);
        submitted.push(tx.as_bytes().to_vec());
        let transfers = submitted.len() * NODE_TRANSFER_SIZE;
        let instant = founder.creation_instant(now, Creation::Open, &mut None);
        if reaches_threshold(2 + carry + transfers, limit, percent) {
            assert!(
                !reaches_threshold(2 + transfers, limit, percent),
                "the carry-forward is needed"
            );
            assert_eq!(instant, Some(now), "at once");
            break;
        }
        assert_eq!(
            instant,
            Some(now + u64::from(interval)),
            "{} transfers",
            submitted.len()
        );
    }
    assert_eq!(tick(&mut founder, now), Some(9));
    let txs = head_txs(&founder);
    let first = TransactionView::from_bytes(&txs[0]).expect("a transaction");
    assert_eq!(first.as_complex().map(|cx| cx.input_count()), Some(0));
    assert_eq!(txs.len(), 1 + submitted.len(), "every transfer after it");
}

/// AC4 (FR45 (2), DEC-449) — a registration is never beside a carry-forward:
/// the fill skips the higher-priority registration and includes the transfer.
#[test]
fn the_fill_after_a_carry_forward_skips_a_registration() {
    let (mut founder, _) = w6_founder_with_mint(&[Ok(5)]);
    founder.replenishment_at = PARKED;
    let reg = super::creation::registration_by(0, 6, 6, 3 * REGISTRATION_SIZE as u64);
    let view = TransactionView::from_bytes(reg.as_bytes()).expect("a transaction");
    assert!(matches!(
        founder
            .mempool
            .try_add(view, 3 * REGISTRATION_SIZE as u64, false, false, false),
        moonblokz_mempool::AddResult::Admitted
    ));
    let transfer = transfer_tx(1);
    let view = TransactionView::from_bytes(transfer.as_bytes()).expect("a transaction");
    assert!(matches!(
        founder.mempool.try_add(view, 1, false, false, false),
        moonblokz_mempool::AddResult::Admitted
    ));
    let (_, interval, _) = founder.creation_parameters().expect("parameters");
    let at = founder.t_accept + u64::from(interval);
    assert_eq!(tick(&mut founder, at), Some(9));
    let carry = carry_tx(0, &[(address(), 4)]);
    assert_eq!(
        head_txs(&founder),
        [carry.as_bytes().to_vec(), transfer.as_bytes().to_vec()]
    );
    assert!(
        founder
            .mempool
            .contains(&moonblokz_chain_types::calculate_hash(reg.as_bytes())),
        "skipped, kept"
    );
}

/// AC4 (C6) — a due carry-forward goes before a due twin fact block: with
/// node #0's twin of #8 held beside the head a fact block is due at #9; the
/// tick makes the carry-forward block at #9 (no scan), the next the fact
/// block at #10 (`f ≤ s + H`).
#[test]
fn a_due_carry_forward_goes_before_a_due_fact_block() {
    let (mut founder, chain) = w6_founder_with_mint(&[Ok(5)]);
    founder.replenishment_at = PARKED;
    // A twin the FR21 order ranks below the head (the higher hash), so it
    // stays a side block.
    let y = (90..)
        .map(|amount| transfer(8, chain[7].view().hash(), 0, amount))
        .find(|y| y.view().hash() > chain[8].view().hash())
        .expect("a twin");
    assert_eq!(
        receive(&mut founder, &y),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let head = founder.active_chain_head_idx;
    assert_eq!(
        head,
        founder.blocks.find(8, &chain[8].view().hash()).expect("#8")
    );
    assert!(founder.carry_due());
    assert!(
        founder.due_twin_fact(head, 9).is_some(),
        "precondition: a fact due at #9"
    );
    let (_, interval, _) = founder.creation_parameters().expect("parameters");
    let at = founder.t_accept + u64::from(interval);
    assert_eq!(
        founder.creation_instant(founder.t_accept, Creation::Open, &mut None),
        Some(at),
        "the carry-forward block is paced, the fact block not scanned"
    );
    assert_eq!(tick(&mut founder, at), Some(9));
    assert_eq!(head_txs(&founder).len(), 1, "the carry-forward block");
    let t = founder.t_accept;
    assert_eq!(tick(&mut founder, t), Some(10));
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = founder
        .view_retained(founder.active_chain_head_idx, &mut buf)
        .expect("the head");
    assert_eq!(view.payload_type(), PAYLOAD_TYPE_TWIN_FACT);
}

/// AC4 (DEC-448; review P11) — where the obligation could not be computed
/// nothing is made: no instant, no block. On [`carry_run_chain`] the top of
/// #23's order holds #0..=#22; #23's step reads the mint #8 (its new tail),
/// then the read of #8 as #24's drop (set bits: the fee comparison reads it)
/// fails, so admitting #23 records no obligation for #24.
#[test]
fn an_uncomputable_obligation_makes_nothing() {
    roomy(uncomputable_obligation_makes_nothing);
}

fn uncomputable_obligation_makes_nothing() {
    let (mut g, _, mut blocks) = carry_run_chain(2);
    let mut scratch = super::fixtures::peer_on(2, long_storage(2), &blocks);
    carry_top_through(&mut g, &mut scratch, &mut blocks, CONFIG_RUN_P);
    let top = g.vote_engine.top_creator().expect("a top");
    let mut l = super::fixtures::peer_on(
        top,
        super::fixtures::failing_long_storage(top),
        &blocks[..CONFIG_RUN_P as usize],
    );
    l.storage.failing_slot = l.blocks.find(8, &blocks[8].view().hash()).expect("#8");
    // #23's own step reads #8 once (it becomes `S_tail`, FR21 (iii)); every
    // later read fails.
    l.storage.reads_left.set(1);
    // Past FR9's pacing hold, so #23 becomes the head at once.
    let late = l.t_accept + 10 * 900_000;
    let (outcome, _) = l.receive_block(blocks[CONFIG_RUN_P as usize].view(), late);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&l), head_of(&g), "#23 the head");
    assert_eq!(l.storage.attempts.get(), 2, "#8: read, then refused");
    assert_eq!(l.next_obligation, None, "uncomputable");
    l.replenishment_at = PARKED;
    let t = l.t_accept;
    assert_eq!(l.creation_instant(t, Creation::Open, &mut None), None);
    let stored = l.blocks.len();
    let (outcome, _) = l.on_tick(t + 10 * 900_000);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(l.blocks.len(), stored);
    assert_eq!(
        l.next_obligation, None,
        "each root retries, and fails again"
    );
}

// --- AC5: pacing ------------------------------------------------------------------

/// AC5 (DEC-521, D3 (a)) — outside a run, a peer's carry-forward-only block
/// arriving before `t_accept + ID 1` is held (Stored, the head stays), and
/// the tick at the instant releases it onto the head.
#[test]
fn a_carry_forward_only_block_is_held_until_the_interval() {
    let carry = carry_tx(0, &[(address(), 4)]);
    let (mut founder, _, nine) = world(&[5], None, &[&carry]);
    founder.replenishment_at = PARKED;
    let (_, interval, _) = founder.creation_parameters().expect("parameters");
    let at = founder.t_accept + u64::from(interval);
    let eight = founder.active_chain_head_idx;
    assert_eq!(founder.pace_wait(&nine.view(), at - 10), Some(10));
    let (outcome, _) = founder.receive_block(nine.view(), at - 10);
    assert_eq!(
        outcome,
        ReceiveBlockOutcome::Deferred {
            remaining_wait_time_ms: 10
        }
    );
    assert_eq!(founder.active_chain_head_idx, eight, "held");
    let idx = founder.blocks.find(9, &nine.view().hash()).expect("stored");
    assert_eq!(
        founder.blocks.get(idx).map(|e| e.status()),
        Some(BlockStatus::Stored)
    );
    let _ = founder.on_tick(at);
    assert_eq!(founder.active_chain_head_idx, idx, "released");
}

// --- The carry-forward run world -----------------------------------------------

/// Node #0's mint at `seq` on `prev`: a complex transaction from node #0's
/// balance paying UTXO outputs of `amounts` (above the custodian fee),
/// voting as [`config_run_chain`]'s filler there would.
fn mint_block(seq: u32, prev: [u8; 32], amounts: &[u64]) -> Block {
    let outputs: std::vec::Vec<Result<u64, (u32, u64)>> = amounts.iter().map(|&a| Ok(a)).collect();
    let total: u64 = amounts.iter().sum();
    let tx = utxo_tx_vote(1 + seq % 4, seq, &[], Some((0, total + CX_FEE)), &outputs);
    complex_tx_block(seq, prev, 0, 0, &[&tx])
}

/// The amounts of the mint at `seq` ([`carry_run_chain`]): two outputs.
fn mint_amounts(seq: u32) -> [u64; 2] {
    [1_000 + u64::from(seq), 2_000 + u64::from(seq)]
}

/// Two outputs at the custodian fee (1): set bits, nothing owed (DEC-330).
const AT_FEE: [u64; 2] = [1, 1];

/// The carry-forward the block at `seq` on `g`'s head owes, built by the
/// production generator on `g`, as a transaction block template.
fn carry_template(g: &Chain16<LongStorage>, seq: u32, prev: [u8; 32]) -> Option<Block> {
    let mut buf = [0u8; MAX_TRANSACTION_SIZE];
    assert_eq!(head_of(g), (seq - 1, prev), "on g's head");
    let len = g
        .build_carry_forward_into(g.dropped_at_head()?, &mut buf)
        .ok()?;
    let bytes = buf[..len].to_vec();
    Some(tx_block(seq, prev, 0, move |b| {
        b.add_transaction_bytes(&bytes).ok().expect("fits");
    }))
}

/// Story 9.5 — [`config_run_chain`] with the chain-config blocks #8..=#10
/// replaced by node #0's mints ([`mint_block`], two outputs above the fee
/// each): a deviation at [`CONFIG_RUN_P`] drops the filler #7 (nothing
/// owed), its run positions #24..=#26 drop the mints, so each owes a
/// carry-forward, and #27 (a slot) drops the filler #11 — the evidence's
/// position. #16 and #17 are the balance and chain-config replays the chain
/// owes. Every block is the top's. Returns `g`, the local node `l` (Ready on
/// the same blocks) and the blocks #0..=#22.
fn carry_run_chain(
    local: u32,
) -> (
    Chain16<LongStorage>,
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
) {
    carry_run_chain_with(local, false)
}

/// [`carry_run_chain`]; `at_fee`: the mint #10 pays [`AT_FEE`], so #26
/// owes nothing over its set bits.
fn carry_run_chain_with(
    local: u32,
    at_fee: bool,
) -> (
    Chain16<LongStorage>,
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
) {
    let top = 1 + (CONFIG_RUN_P - 1) % 4;
    let (mut g, mut l, prefix) = support_chain_paid(
        long_storage(0),
        local,
        long_storage(local),
        run_config(TEST_H, false),
        false,
    );
    let mut blocks: std::vec::Vec<Block> = prefix.into_iter().collect();
    for seq in 6..CONFIG_RUN_P {
        let prev = blocks.last().expect("a block").view().hash();
        let template = match seq {
            10 if at_fee => mint_block(seq, prev, &AT_FEE),
            8..=10 => mint_block(seq, prev, &mint_amounts(seq)),
            17 => chain_config_block_mined(seq, prev, &mut run_config(TEST_H, false), 0),
            16 => canonical_balance_mined(&g, seq, prev, 0),
            _ => {
                let target = if seq == CONFIG_RUN_P - 1 {
                    top
                } else {
                    1 + seq % 4
                };
                tx_block(
                    seq,
                    prev,
                    0,
                    votes_to(seq, target, 1, 1000 + u64::from(seq)),
                )
            }
        };
        let block = by_top(&g, &template);
        for chain in [&mut g, &mut l] {
            assert_eq!(
                receive(chain, &block),
                ReceiveBlockOutcome::AcceptedSilently,
                "#{seq}"
            );
        }
        blocks.push(block);
    }
    assert_eq!(head_of(&l).0, CONFIG_RUN_P - 1);
    (g, l, blocks)
}

/// [`top_through`] on [`carry_run_chain`]: each owed carry-forward by the
/// production generator, else the owed replay, else the filler.
fn carry_top_through(
    g: &mut Chain16<LongStorage>,
    l: &mut Chain16<LongStorage>,
    blocks: &mut std::vec::Vec<Block>,
    last: u32,
) {
    for seq in blocks.len() as u32..=last {
        let prev = blocks.last().expect("a block").view().hash();
        let template = carry_template(g, seq, prev)
            .or_else(|| owed_replay(g, blocks, seq, prev))
            .unwrap_or_else(|| tx_block(seq, prev, 0, votes_to(seq, 4, 1, 1000 + u64::from(seq))));
        let block = by_top(g, &template);
        for chain in [&mut *g, &mut *l] {
            assert_eq!(
                receive(chain, &block),
                ReceiveBlockOutcome::AcceptedSilently,
                "#{seq}"
            );
        }
        blocks.push(block);
    }
}

/// The world's geometry: #23 owes nothing, #24..=#26 owe the carry-forwards
/// of the mints #8..=#10 (each its two outputs less the fee), #27 nothing.
#[test]
fn the_carry_run_chain_owes_carry_forwards_above_p() {
    roomy(carry_run_chain_owes_carry_forwards_above_p);
}

fn carry_run_chain_owes_carry_forwards_above_p() {
    let (mut g, mut l, mut blocks) = carry_run_chain(2);
    assert_eq!(g.next_obligation, Some(TailObligation::None), "#23");
    carry_top_through(&mut g, &mut l, &mut blocks, CONFIG_RUN_P);
    for seq in CONFIG_RUN_P + 1..=CONFIG_RUN_P + 3 {
        assert_eq!(g.next_obligation, Some(TailObligation::Utxo), "#{seq}");
        carry_top_through(&mut g, &mut l, &mut blocks, seq);
    }
    assert_eq!(g.next_obligation, Some(TailObligation::None), "#27");
    assert_eq!(head_of(&l), head_of(&g));
}

// --- AC6: grace arming ---------------------------------------------------------------

/// The node of `rank` in `g`'s head's creator order.
fn node_of_rank(g: &Chain16<LongStorage>, rank: u32) -> u32 {
    (0..=5)
        .find(|&n| crate::creator::rank_of(&g.vote_engine, n) == rank)
        .expect("a node of that rank")
}

/// The created block a tick returned, owned.
fn created_block(bc: &Chain16<LongStorage>, outcome: TickOutcome) -> Block {
    super::fixtures::created(bc, outcome)
}

/// AC6 (DEC-535 direct case, `armedFallbackMakesTheReplayTest`) — at the head
/// #23 of [`carry_run_chain`], #24 owes the carry-forward of the mint #8; the
/// top is silent and the mempool empty. The owed carry-forward arms the
/// schedule (a fill candidate), so rank 1 makes it at its first rank instant
/// in deviation form — the carry-forward alone, the one the top would have
/// made — and opens its accumulator; a peer admits it.
#[test]
fn a_silent_tops_carry_forward_is_made_by_rank_one() {
    roomy(silent_tops_carry_forward_is_made_by_rank_one);
}

fn silent_tops_carry_forward_is_made_by_rank_one() {
    let (mut g, _, mut blocks) = carry_run_chain(2);
    let mut scratch = super::fixtures::peer_on(2, long_storage(2), &blocks);
    carry_top_through(&mut g, &mut scratch, &mut blocks, CONFIG_RUN_P);
    let r1 = node_of_rank(&g, 1);
    let mut l = super::fixtures::peer_on(r1, long_storage(r1), &blocks);
    l.replenishment_at = PARKED;
    assert_eq!(l.next_obligation, Some(TailObligation::Utxo));
    assert_eq!(l.mempool.entry_count(), 0);
    assert_eq!(
        l.grace_state,
        GraceState::Armed,
        "armed by the owed carry-forward"
    );
    let top = g.vote_engine.top_creator().expect("a top");
    let at = l.rank_instant(1).expect("rank 1's instant");
    let (outcome, _) = l.on_tick(at - 1);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    let (outcome, _) = l.on_tick(at);
    let made = created_block(&l, outcome);
    let view = made.view();
    assert_eq!(
        (view.sequence(), view.creator(), view.first_voted_node()),
        (CONFIG_RUN_P + 1, r1, top),
        "rank 1's deviation form"
    );
    let owed = carry_template(&g, CONFIG_RUN_P + 1, blocks[23].view().hash()).expect("owed");
    assert_eq!(
        view.payload(),
        owed.view().payload(),
        "the carry-forward alone"
    );
    assert_eq!(
        l.approval.deviation(),
        Some((CONFIG_RUN_P + 1, &view.hash()))
    );
    assert!(matches!(
        receive(&mut g, &made),
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert_eq!(head_of(&g), (CONFIG_RUN_P + 1, view.hash()));
}

/// AC6 (DEC-549, M15) — the run case's RAM pre-filter: node #0's deviation
/// at #23, a transaction block, opens a run whose `p − W` (#7, the filler)
/// has no set bit, so an unarmed node with an empty mempool reads nothing
/// and stays unarmed (nothing owed).
#[test]
fn a_run_opener_without_a_set_bit_below_reads_nothing() {
    roomy(run_opener_without_a_set_bit_below_reads_nothing);
}

fn run_opener_without_a_set_bit_below_reads_nothing() {
    let (g, mut l, blocks) = carry_run_chain(2);
    let prev = blocks[22].view().hash();
    let d = deviation_on(&g, &tx_block(23, prev, 0, votes_to(23, 1, 1, 3023)), 0);
    assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(l.active_open_run, CONFIG_RUN_P);
    l.replenishment_at = PARKED;
    l.grace_state = GraceState::Unarmed;
    let reads = counted(&crate::approval::test_seams::CARRY_FORWARD_READS);
    let t = l.t_accept;
    let (outcome, _) = l.on_tick(t);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(l.grace_state, GraceState::Unarmed, "nothing owed");
    assert_eq!(
        counted(&crate::approval::test_seams::CARRY_FORWARD_READS),
        reads,
        "no read"
    );
}

/// AC6 (DEC-549, review P3) — the run case's nothing-owed control: node
/// #0's deviation at #26 opens a run whose `p − W` (the mint #10, paying
/// [`AT_FEE`]) has set bits, so the pre-filter passes and the opener is
/// read once — it carries no carry-forward, nothing was owed, and an
/// unarmed node with an empty mempool stays unarmed. The pre-filter alone
/// (D4 (c), rejected) would arm here.
#[test]
fn a_run_opener_above_an_at_fee_drop_reads_once_and_arms_nothing() {
    roomy(run_opener_above_an_at_fee_drop_reads_once_and_arms_nothing);
}

fn run_opener_above_an_at_fee_drop_reads_once_and_arms_nothing() {
    let (mut g, mut l, mut blocks) = carry_run_chain_with(2, true);
    carry_top_through(&mut g, &mut l, &mut blocks, CONFIG_RUN_P + 2);
    assert_eq!(l.next_obligation, Some(TailObligation::None), "#26");
    let dropped = l.dropped_at_head().expect("#10");
    assert_eq!(l.blocks.has_available_utxo(dropped), Some(true), "set bits");
    let prev = blocks[CONFIG_RUN_P as usize + 2].view().hash();
    let p = CONFIG_RUN_P + 3;
    let d = deviation_on(&g, &tx_block(p, prev, 0, votes_to(p, 1, 1, 3026)), 0);
    assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(l.active_open_run, p);
    l.replenishment_at = PARKED;
    l.grace_state = GraceState::Unarmed;
    let reads = counted(&crate::approval::test_seams::CARRY_FORWARD_READS);
    let t = l.t_accept;
    let (outcome, _) = l.on_tick(t);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(l.grace_state, GraceState::Unarmed, "nothing owed");
    assert_eq!(
        counted(&crate::approval::test_seams::CARRY_FORWARD_READS),
        reads + 1,
        "the opener, read once"
    );
}

// --- AC7: runs ------------------------------------------------------------------------

/// The carry-forward `seq` owes on the branch ending in `tip`: built on a
/// fresh peer holding `blocks` and `above` (the branch's blocks above them)
/// as its head.
fn branch_carry(blocks: &[Block], above: &[&Block], seq: u32) -> Block {
    let mut c = super::fixtures::peer_on(5, long_storage(5), blocks);
    for block in above {
        assert!(matches!(
            receive(&mut c, block),
            ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
        ));
    }
    let prev = head_of(&c).1;
    carry_template(&c, seq, prev).expect("owed")
}

/// The UTXO amounts of `block`'s single carry-forward.
fn carried_amounts(block: &Block) -> std::vec::Vec<u64> {
    let view = block.view();
    let txs = view.transactions().expect("a transaction block");
    let mut iter = txs.iter();
    let carry = iter
        .next()
        .and_then(|tx| tx.as_complex())
        .expect("a carry-forward");
    assert!(iter.next().is_none(), "alone");
    carry
        .outputs()
        .filter_map(|o| o.as_utxo().map(|u| u.amount()))
        .collect()
}

/// AC7 (DEC-513's Utxo half, DEC-548, FR29) — node #2's direct run on
/// [`carry_run_chain`]: #24..=#26 owe the carry-forwards of the mints
/// #8..=#10. Each is emitted ID 27 after the previous emission, in the
/// override form, holding the carry-forward alone — what the top would have
/// carried there — and a peer admits it as a direct extension at once,
/// before `t_accept + ID 1` (no pacing hold inside a run, AC5). At #26 the
/// package completes and the evidence follows at #27, never paced; the peer
/// admits it (its DEC-514 walk reads only the opener).
#[test]
fn a_direct_runs_carry_forwards_are_paced_by_fr29() {
    roomy(direct_runs_carry_forwards_are_paced_by_fr29);
}

fn direct_runs_carry_forwards_are_paced_by_fr29() {
    let (mut g, mut l, blocks) = carry_run_chain(2);
    l.replenishment_at = PARKED;
    let d = deviation_after(&g, &blocks[22], 2, 1);
    for chain in [&mut g, &mut l] {
        assert_eq!(receive(chain, &d), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(l.active_open_run, CONFIG_RUN_P);
    let d_idx = l.active_chain_head_idx;
    accumulate(&mut l, &d, d_idx, 1);
    let delay = insertion_delay(&l);
    let mut emitted = l.t_accept;
    l.last_emit_ms = emitted;
    for k in 0..3u32 {
        let seq = CONFIG_RUN_P + 1 + k;
        let tip = l.active_chain_head_idx;
        let due = emitted + delay;
        assert_eq!(
            l.run_step(due - 1),
            Some((tip, ApprovalStep::WaitUntil(due))),
            "#{seq}: paced"
        );
        let expected = carry_template(&g, seq, head_of(&g).1).expect("owed");
        super::logging::listen();
        let (outcome, _) = l.on_tick(due);
        let replay = created_block(&l, outcome);
        super::logging::tells_created(&replay, "carry-forward", "none");
        let view = replay.view();
        assert_eq!(view.sequence(), seq);
        assert_eq!(
            view.payload(),
            expected.view().payload(),
            "#{seq}: the carry-forward"
        );
        assert_eq!(
            carried_amounts(&replay),
            mint_amounts(8 + k).map(|a| a - 1),
            "#{seq}: less the fee"
        );
        assert_eq!(
            (
                view.creator(),
                view.first_voted_node(),
                view.consumed_votes()
            ),
            (2, 2, 0),
            "the override form"
        );
        let early = g.t_accept + 1;
        assert_eq!(
            g.receive_block(replay.view(), early).0,
            ReceiveBlockOutcome::AcceptedSilently,
            "#{seq}: no hold inside the run"
        );
        assert_eq!(head_of(&g), (seq, view.hash()));
        emitted = due;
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
    let tip = l.active_chain_head_idx;
    assert_eq!(l.run_step(emitted), Some((tip, ApprovalStep::Evidence)));
    super::logging::listen();
    let (outcome, _) = l.on_tick(emitted);
    let evidence = created_block(&l, outcome);
    super::logging::tells_created(&evidence, "approval", "none");
    // Closed by its own evidence: not given up.
    super::logging::said::<&str>(&["approval"], &[]);
    assert_eq!(
        (evidence.view().sequence(), evidence.view().payload_type()),
        (CONFIG_RUN_P + 4, PAYLOAD_TYPE_APPROVAL)
    );
    assert_eq!(
        receive(&mut g, &evidence),
        ReceiveBlockOutcome::AcceptedSilently,
        "a peer admits the evidence"
    );
}

/// AC7 (DEC-548) — no hold inside a run, for a child that arrives early
/// too: a peer holding `d` receives node #2's #25 before #24 (stored, its
/// parent unknown); #24's admission makes the run's #25 a Stored child of
/// the head, a small transaction block, which the continuation promotes at
/// once instead of holding it to `t_accept + ID 1`.
#[test]
fn a_runs_early_child_is_not_held() {
    roomy(runs_early_child_is_not_held);
}

fn runs_early_child_is_not_held() {
    let (g, _, blocks) = carry_run_chain(2);
    let d = deviation_after(&g, &blocks[22], 2, 1);
    let r24 = reheader(
        &branch_carry(&blocks, &[&d], CONFIG_RUN_P + 1),
        2,
        0,
        2,
        0,
        key_of(2),
    );
    let r25 = reheader(
        &branch_carry(&blocks, &[&d, &r24], CONFIG_RUN_P + 2),
        2,
        0,
        2,
        0,
        key_of(2),
    );
    let mut peer = super::fixtures::peer_on(4, long_storage(4), &blocks);
    assert_eq!(
        receive(&mut peer, &d),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let early = peer.t_accept + 1;
    peer.receive_block(r25.view(), early);
    assert!(status_of(&peer, &r25).is_some(), "stored before its parent");
    assert_eq!(
        peer.receive_block(r24.view(), early).0,
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(peer.active_open_run, CONFIG_RUN_P, "inside the run");
    assert_eq!(
        head_of(&peer),
        (CONFIG_RUN_P + 2, r25.view().hash()),
        "promoted at once, not held"
    );
}

/// AC7 (DEC-548, M16) — inside a run, a transaction block at a position
/// owing a carry-forward holds it alone: the exact carry-forward with a
/// transfer beside it is refused (`RunContent`, deleted in Ready); the
/// carry-forward alone is admitted.
#[test]
fn a_run_carry_forward_beside_a_transfer_is_refused() {
    roomy(run_carry_forward_beside_a_transfer_is_refused);
}

fn run_carry_forward_beside_a_transfer_is_refused() {
    let (mut g, _, blocks) = carry_run_chain(2);
    let d = deviation_after(&g, &blocks[22], 2, 1);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    let seq = CONFIG_RUN_P + 1;
    let prev = d.view().hash();
    let mut buf = [0u8; MAX_TRANSACTION_SIZE];
    let len = g
        .build_carry_forward_into(g.dropped_at_head().expect("a drop"), &mut buf)
        .expect("owed");
    let carry = buf[..len].to_vec();
    let transfer = super::intake::transfer_by(2, 3, 0, 5, 1, TEST_TRANSFER_FEE, CONFIG_RUN_P, 0);
    let both = {
        let carry = carry.clone();
        let transfer = transfer.as_bytes().to_vec();
        tx_block(seq, prev, 0, move |b| {
            b.add_transaction_bytes(&carry).ok().expect("fits");
            b.add_transaction_bytes(&transfer).ok().expect("fits");
        })
    };
    let both = reheader(&both, 2, 0, 2, 0, key_of(2));
    assert_eq!(
        step_reason_obligated(&mut g, &both, Some(true)),
        Some(ValidationReason::RunContent)
    );
    assert_eq!(
        receive(&mut g, &both),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(
        head_of(&g),
        (CONFIG_RUN_P, d.view().hash()),
        "the head stays"
    );
    let alone = tx_block(seq, prev, 0, move |b| {
        b.add_transaction_bytes(&carry).ok().expect("fits");
    });
    let alone = reheader(&alone, 2, 0, 2, 0, key_of(2));
    assert_eq!(
        receive(&mut g, &alone),
        ReceiveBlockOutcome::AcceptedSilently
    );
}

/// AC6 (DEC-549 run case, `armedSiblingMakesTheReplayTest`), AC7 (deferred-
/// work 1066) — rank 1's deviation `d1` at #24 carries the carry-forward of
/// the mint #8 and opens its run; its override-form carry-forward of #9 at
/// #25 is the run's head; the proposer falls silent. A node with an
/// unarmed schedule is armed by the run case alone — the opener carries a
/// carry-forward (one read) — and at its rank instant makes the DEC-200
/// sibling of `d1`, `d1`'s payload on #23 (FR36's credit check holds),
/// which a peer admits; its own run then carries #9 on the sibling's branch,
/// off the active chain (review P9).
#[test]
fn an_unarmed_node_in_a_quiet_carry_run_makes_the_sibling() {
    roomy(unarmed_node_in_a_quiet_carry_run_makes_the_sibling);
}

fn unarmed_node_in_a_quiet_carry_run_makes_the_sibling() {
    let (mut g, _, mut blocks) = carry_run_chain(2);
    let mut scratch = super::fixtures::peer_on(2, long_storage(2), &blocks);
    carry_top_through(&mut g, &mut scratch, &mut blocks, CONFIG_RUN_P);
    let (r1, r2) = (node_of_rank(&g, 1), node_of_rank(&g, 2));
    let mut l = super::fixtures::peer_on(r2, long_storage(r2), &blocks);
    let prev = blocks[23].view().hash();
    let d1 = deviation_on(&g, &carry_template(&g, 24, prev).expect("owed"), r1);
    assert_eq!(receive(&mut g, &d1), ReceiveBlockOutcome::AcceptedSilently);
    let r25 = reheader(
        &carry_template(&g, 25, d1.view().hash()).expect("owed"),
        r1,
        0,
        r1,
        0,
        key_of(r1),
    );
    assert_eq!(receive(&mut g, &r25), ReceiveBlockOutcome::AcceptedSilently);
    for block in [&d1, &r25] {
        assert!(matches!(
            receive(&mut l, block),
            ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
        ));
    }
    assert_eq!(head_of(&l), (25, r25.view().hash()), "the run's head");
    assert_eq!(l.active_open_run, 24);
    l.replenishment_at = PARKED;
    l.grace_state = GraceState::Unarmed;
    let reads = counted(&crate::approval::test_seams::CARRY_FORWARD_READS);
    let t = l.t_accept;
    let (outcome, _) = l.on_tick(t);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(l.grace_state, GraceState::Armed, "the run case arms it");
    assert_eq!(
        counted(&crate::approval::test_seams::CARRY_FORWARD_READS),
        reads + 1,
        "one read of the opener"
    );
    assert_eq!(l.mempool.entry_count(), 0);
    let at = l.rank_instant(2).expect("an instant");
    let (outcome, _) = l.on_tick(at);
    let sibling = created_block(&l, outcome);
    let view = sibling.view();
    assert_eq!(
        (view.sequence(), view.creator(), view.first_voted_node()),
        (24, r2, d1.view().first_voted_node())
    );
    assert_eq!(view.previous_hash(), &prev[..]);
    assert_eq!(view.payload(), d1.view().payload(), "d1's content");
    assert!(matches!(
        receive(&mut g, &sibling),
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    // Review P9: the sibling's own run, off the active chain (`r25` stays the
    // head): its #25 is the carry-forward of #9 on the sibling's branch,
    // built inside the branch projection. The sibling copies `d1` byte-equal
    // (DEC-200), so the two branches' bits agree and so do the carry-forwards.
    let due = l.t_accept + insertion_delay(&l);
    l.last_emit_ms = l.t_accept;
    let (outcome, _) = l.on_tick(due);
    let next = created_block(&l, outcome);
    let view = next.view();
    assert_eq!(view.sequence(), 25);
    assert_eq!(
        view.previous_hash(),
        &sibling.view().hash()[..],
        "on the sibling"
    );
    assert_eq!((view.creator(), view.first_voted_node()), (r2, r2));
    assert_eq!(
        carried_amounts(&next),
        carried_amounts(&r25),
        "#9's outputs"
    );
    assert_eq!(head_of(&l), (25, r25.view().hash()), "a side block");
    assert_eq!(
        receive(&mut g, &next),
        ReceiveBlockOutcome::AcceptedSilently,
        "a peer admits it"
    );
}

/// AC7 (DEC-537, DEC-538 off the active chain) — the local node's deviation
/// `d` at #23 is held beside another node's heavier deviation `y` on the
/// same `u` (DEC-200's sibling case), which spends the mint #8's first
/// output; `d` spends nothing. The local run on `d` owes
/// at #24 the carry-forward of #8 on `d`'s branch — both outputs — not the
/// active branch's one: built inside the branch projection, handed out as a
/// side block, and admitted by a peer, whose switch replay later judges it.
#[test]
fn an_off_chain_runs_carry_forward_carries_its_own_branch() {
    roomy(off_chain_runs_carry_forward_carries_its_own_branch);
}

fn off_chain_runs_carry_forward_carries_its_own_branch() {
    let (mut g, _, blocks) = carry_run_chain(2);
    // Two non-top nodes, the lighter `d`'s creator (the local node), the
    // heavier `y`'s, by value (no hash tie).
    let top = g.vote_engine.top_creator().expect("a top");
    let mut others: std::vec::Vec<u32> = (0..=5u32).filter(|&n| n != top).collect();
    others.sort_by_key(|&n| g.vote_engine.accumulated_vote_of(n));
    let (light, heavy) = (others[0], others[others.len() - 1]);
    assert!(
        g.vote_engine.accumulated_vote_of(heavy) > g.vote_engine.accumulated_vote_of(light),
        "precondition: y outweighs d by value"
    );
    let mut l = super::fixtures::peer_on(light, long_storage(light), &blocks);
    l.replenishment_at = PARKED;
    let d = deviation_after(&g, &blocks[22], light, 1);
    let [first, _] = mint_amounts(8);
    let spend = utxo_tx_vote(
        top,
        CONFIG_RUN_P,
        &[(8, 0, first)],
        None,
        &[Err((0, first - CX_FEE))],
    );
    let y = deviation_on(
        &g,
        &complex_tx_block(CONFIG_RUN_P, blocks[22].view().hash(), 0, 0, &[&spend]),
        heavy,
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
    let active = branch_carry(&blocks, &[&y], CONFIG_RUN_P + 1);
    let own = branch_carry(&blocks, &[&d], CONFIG_RUN_P + 1);
    assert_eq!(
        carried_amounts(&active),
        [mint_amounts(8)[1] - 1],
        "y spent the first"
    );
    assert_eq!(
        carried_amounts(&own),
        mint_amounts(8).map(|a| a - 1),
        "d did not"
    );
    let d_idx = l.blocks.find(CONFIG_RUN_P, &d.view().hash()).expect("d");
    accumulate(&mut l, &d, d_idx, 1);
    assert_eq!(
        l.evidence_run_tip(d_idx, CONFIG_RUN_P),
        Some((d_idx, Ok(TailObligation::Utxo))),
        "DEC-538: exact off the active branch"
    );
    let due = l.t_accept + insertion_delay(&l);
    l.last_emit_ms = l.t_accept;
    let (outcome, _) = l.on_tick(due);
    let replay = created_block(&l, outcome);
    let view = replay.view();
    assert_eq!(view.previous_hash(), &d.view().hash()[..], "on the own tip");
    assert_eq!(
        view.payload(),
        own.view().payload(),
        "d's branch's carry-forward"
    );
    assert_eq!((view.creator(), view.first_voted_node()), (light, light));
    assert_eq!(head_of(&l), (CONFIG_RUN_P, y.view().hash()), "a side block");
    assert_eq!(
        receive(&mut g, &replay),
        ReceiveBlockOutcome::AcceptedSilently,
        "a peer admits it"
    );
}

/// C9 (DEC-514, DEC-548, deferred-work 1132; review P10) — inside an open
/// run, the watermark walk reads only the opener: rank 1's deviation `d1`
/// at #24 (a carry-forward block) opens the run and its replay `r25` at
/// #25 holds the carry-forward alone, so the walk from the head to `p = 24`
/// reads #24 and skips #25. No registration lies there, so the watermark is
/// the head's.
#[test]
fn the_watermark_walk_reads_only_the_runs_opener() {
    roomy(watermark_walk_reads_only_the_runs_opener);
}

fn watermark_walk_reads_only_the_runs_opener() {
    let (mut g, _, mut blocks) = carry_run_chain(2);
    let mut scratch = super::fixtures::peer_on(2, long_storage(2), &blocks);
    carry_top_through(&mut g, &mut scratch, &mut blocks, CONFIG_RUN_P);
    let (r1, r2) = (node_of_rank(&g, 1), node_of_rank(&g, 2));
    let prev = blocks[23].view().hash();
    let d1 = deviation_on(&g, &carry_template(&g, 24, prev).expect("owed"), r1);
    assert_eq!(receive(&mut g, &d1), ReceiveBlockOutcome::AcceptedSilently);
    let r25 = reheader(
        &carry_template(&g, 25, d1.view().hash()).expect("owed"),
        r1,
        0,
        r1,
        0,
        key_of(r1),
    );
    let mut l = super::fixtures::peer_on(r2, super::fixtures::failing_long_storage(r2), &blocks);
    for block in [&d1, &r25] {
        assert!(matches!(
            receive(&mut l, block),
            ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
        ));
    }
    assert_eq!(head_of(&l), (25, r25.view().hash()));
    assert_eq!(l.active_open_run, 24);
    l.storage.reads.set(0);
    assert_eq!(
        l.watermark_below_from(l.active_chain_head_idx, 24),
        Some(l.node_info.max_known_node_id())
    );
    assert_eq!(l.storage.reads.get(), 1, "the opener alone");
}

// --- AC8: support ---------------------------------------------------------------------

/// How many of the peers other than `skip` (each holding `blocks` and `y`,
/// its schedule settled — and with `arm`, armed at its `t_accept` where
/// nothing armed it, so FR47's admission is not what decides) support `x`
/// received at its creator's rank instant.
fn supporters_of(
    blocks: &[Block],
    y: &Block,
    x: &Block,
    rank: u32,
    skip: &[u32],
    arm: bool,
) -> usize {
    let mut supporters = 0;
    for peer_id in (0..=5u32).filter(|n| !skip.contains(n)) {
        let mut peer = super::fixtures::peer_on(peer_id, long_storage(peer_id), blocks);
        assert!(matches!(
            receive(&mut peer, y),
            ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
        ));
        peer.replenishment_at = PARKED;
        let t = peer.t_accept;
        let _ = peer.on_tick(t);
        if arm && peer.grace_state == GraceState::Unarmed {
            peer.grace_state = GraceState::Armed;
            peer.grace_base = t;
        }
        let at = peer.rank_instant(rank).unwrap_or(t);
        let (outcome, _) = peer.receive_block(x.view(), at);
        match outcome {
            ReceiveBlockOutcome::AcceptedAndSendSupport(_) => supporters += 1,
            ReceiveBlockOutcome::AcceptedSilently => {}
            other => panic!("node {peer_id}: {other:?}"),
        }
    }
    supporters
}

/// AC8 (D5, DEC-550, M17) — at #24, owing the carry-forward of the mint #8,
/// rank 1's deviation `y` carries it. Rank 2's DEC-200 sibling `x` carrying
/// it too is supported; `x` without it (a transfer) is not.
#[test]
fn support_requires_the_carry_forward_where_y_carries_one() {
    roomy(support_requires_the_carry_forward_where_y_carries_one_body);
}

fn support_requires_the_carry_forward_where_y_carries_one_body() {
    let (mut g, _, mut blocks) = carry_run_chain(2);
    let mut scratch = super::fixtures::peer_on(2, long_storage(2), &blocks);
    carry_top_through(&mut g, &mut scratch, &mut blocks, CONFIG_RUN_P);
    let (r1, r2) = (node_of_rank(&g, 1), node_of_rank(&g, 2));
    let prev = blocks[23].view().hash();
    let owed = carry_template(&g, 24, prev).expect("owed");
    let y = deviation_on(&g, &owed, r1);
    let with = deviation_on(&g, &owed, r2);
    let without = deviation_after(&g, &blocks[23], r2, 7);
    assert!(
        supporters_of(&blocks, &y, &with, 2, &[r1, r2], false) > 0,
        "x carries it as y does"
    );
    assert_eq!(
        supporters_of(&blocks, &y, &without, 2, &[r1, r2], false),
        0,
        "x without it"
    );
}

/// AC8 (DEC-550) — at #26 the mint #10's outputs are at the fee: set bits,
/// nothing owed, so rank 1's deviation `y` there carries no carry-forward.
/// Rank 2's sibling `x` carrying one (Tier 1 valid: vote 0) is not
/// supported; `x` without one is (the peers armed: nothing owed and an
/// empty mempool arm no schedule, DEC-535, which is not under test here).
#[test]
fn support_refuses_a_carry_forward_where_y_carries_none() {
    roomy(support_refuses_a_carry_forward_where_y_carries_none_body);
}

fn support_refuses_a_carry_forward_where_y_carries_none_body() {
    let (mut g, _, mut blocks) = carry_run_chain_with(2, true);
    let mut scratch = super::fixtures::peer_on(2, long_storage(2), &blocks);
    carry_top_through(&mut g, &mut scratch, &mut blocks, CONFIG_RUN_P + 2);
    assert_eq!(
        g.next_obligation,
        Some(TailObligation::None),
        "#26 owes nothing"
    );
    let dropped = g.dropped_at_head().expect("#10");
    assert_eq!(g.blocks.has_available_utxo(dropped), Some(true), "set bits");
    let (r1, r2) = (node_of_rank(&g, 1), node_of_rank(&g, 2));
    let last = blocks.last().expect("#25");
    let y = deviation_after(&g, last, r1, 5);
    let carry = carry_tx(0, &[(address(), 1)]);
    let with = deviation_on(
        &g,
        &complex_tx_block(26, last.view().hash(), 0, 0, &[&carry]),
        r2,
    );
    let without = deviation_after(&g, last, r2, 7);
    assert_eq!(
        supporters_of(&blocks, &y, &with, 2, &[r1, r2], true),
        0,
        "an unowed carry-forward"
    );
    assert!(
        supporters_of(&blocks, &y, &without, 2, &[r1, r2], true) > 0,
        "x as y"
    );
}

/// Story 9.5 review RD1 (DEC-550 as amended, P13) — where nothing is owed
/// and nothing says so in RAM, support still reads a transaction-block `x`:
/// at #22 the dropping filler #6 has no set bit, and at #10 the chain is
/// below `W` (neither a clean slot, which refuses any UTXO output first).
/// Rank 2's sibling carrying a carry-forward (Tier 1 valid: vote 0) is not
/// supported at either; without one it is (the peers armed, as in
/// [`support_refuses_a_carry_forward_where_y_carries_none`]).
#[test]
fn support_refuses_a_carry_forward_where_nothing_is_owed() {
    roomy(support_refuses_a_carry_forward_where_nothing_is_owed_body);
}

fn support_refuses_a_carry_forward_where_nothing_is_owed_body() {
    let (_, _, blocks) = carry_run_chain(2);
    for (head, why) in [(21, "no set bit"), (9, "below `W`")] {
        let held = &blocks[..=head];
        let state = super::fixtures::peer_on(0, long_storage(0), held);
        let seq = head as u32 + 1;
        assert_ne!(seq % 4, 3, "{why}: not a slot (`K = 4` under `TEST_H`)");
        match state.dropped_at_head() {
            Some(dropped) => assert_eq!(
                state.blocks.has_available_utxo(dropped),
                Some(false),
                "{why}"
            ),
            None => assert!(seq < TEST_W, "{why}"),
        }
        let (r1, r2) = (node_of_rank(&state, 1), node_of_rank(&state, 2));
        let last = &blocks[head];
        let y = deviation_after(&state, last, r1, 5);
        let carry = carry_tx(0, &[(address(), 1)]);
        let with = deviation_on(
            &state,
            &complex_tx_block(seq, last.view().hash(), 0, 0, &[&carry]),
            r2,
        );
        let without = deviation_after(&state, last, r2, 7);
        super::logging::listen();
        assert_eq!(
            supporters_of(held, &y, &with, 2, &[r1, r2], true),
            0,
            "{why}: an unowed carry-forward"
        );
        let refused = std::format!(
            "support state=withheld block={} cause=replay-mismatch",
            super::logging::name(&with)
        );
        assert!(super::logging::heard_of(&refused));
        assert!(
            supporters_of(held, &y, &without, 2, &[r1, r2], true) > 0,
            "{why}: x as y"
        );
    }
}

// --- AC9: self-clearing -------------------------------------------------------------

/// AC9 (DEC-196 (d), DEC-330) — the custodian fee clears an output over
/// repeated carries. The W6 founder's #3 mints 3 (fee 1); its own creation,
/// a transfer submitted whenever nothing is owed, carries it at #9 as 2
/// and at #15 as 1; at #21 the output is at the fee: the drop owes nothing
/// (its bit set, `TailObligation::None`) and #21 carries no carry-forward,
/// so the 1 leaves the window and the total.
#[test]
fn an_output_is_carried_until_it_reaches_the_fee() {
    let (mut founder, _) = w6_founder_with_mint(&[Ok(3)]);
    founder.replenishment_at = PARKED;
    let (_, interval, _) = founder.creation_parameters().expect("parameters");
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let mut now = founder.t_accept;
    let mut carried = std::vec::Vec::new();
    let mut nothing_owed_at_21 = None;
    while w6_head(&founder).0 < 21 {
        let seq = w6_head(&founder).0 + 1;
        if founder.next_obligation == Some(TailObligation::None) {
            if seq == 21 {
                let dropped = founder.dropped_at_head().expect("#15 drops");
                nothing_owed_at_21 = Some(founder.blocks.has_available_utxo(dropped));
            }
            let tx = NodeTransfer::new_signed(
                0,
                seq - 1,
                0,
                0,
                0,
                TEST_TRANSFER_FEE,
                u64::from(seq),
                &signer,
            );
            let view = TransactionView::from_bytes(tx.as_bytes()).expect("a transaction");
            founder.receive_transaction(view, now);
        }
        now += 2 * u64::from(interval);
        assert_eq!(tick(&mut founder, now), Some(seq), "#{seq} made");
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let kind = founder
            .view_retained(founder.active_chain_head_idx, &mut buf)
            .expect("the head")
            .payload_type();
        let first = (kind == PAYLOAD_TYPE_TRANSACTION)
            .then(|| head_txs(&founder).into_iter().next())
            .flatten();
        let carry = first.and_then(|bytes| {
            let view = TransactionView::from_bytes(&bytes).expect("a transaction");
            let cx = view.as_complex()?;
            (cx.inputs().count() == 0).then(|| {
                cx.outputs()
                    .filter_map(|o| o.as_utxo().map(|u| u.amount()))
                    .collect::<std::vec::Vec<u64>>()
            })
        });
        if let Some(amounts) = carry {
            carried.push((seq, amounts));
        }
    }
    assert_eq!(carried, [(9, std::vec![2]), (15, std::vec![1])]);
    assert_eq!(
        nothing_owed_at_21,
        Some(Some(true)),
        "#15's output, at the fee, still set: owed nothing"
    );
}

// --- AC10: the clean slots at `K = ⌊H/4⌋` (D6) ---------------------------------------

/// AC10 (DEC-551) — the blockchain's slot predicate at `H = 12` (`K = 3`,
/// `W = 24`): the slots are `s ≡ 2 (mod 3)`, and [`slot_rule`] refuses a
/// carry-forward there (an obligation-bearing drop) while a position off
/// the slot takes it; under `TEST_H = 8` the spacing stays `K = 4`, so no
/// `TEST_H` world moves.
///
/// [`slot_rule`]: crate::api::evidence::slot_rule
#[test]
fn the_slot_rule_reads_the_quarter_spacing_from_twelve() {
    use crate::api::evidence::{is_clean_slot, slot_rule};
    let slots = |h: u32| {
        (0..16u32)
            .filter(|&s| is_clean_slot(s, Some(h)))
            .collect::<std::vec::Vec<_>>()
    };
    assert_eq!(slots(12), [2, 5, 8, 11, 14]);
    assert_eq!(slots(TEST_H), [3, 7, 11, 15]);
    let carry =
        |seq: u32| complex_tx_block(seq, [0x11; 32], 0, 0, &[&carry_tx(0, &[(address(), 5)])]);
    assert_eq!(
        slot_rule(&carry(5).view(), Some(12)),
        Err(ValidationReason::SlotNotClean)
    );
    assert_eq!(slot_rule(&carry(6).view(), Some(12)), Ok(()));
    assert_eq!(slot_rule(&carry(5).view(), Some(TEST_H)), Ok(()));
}

/// AC10 (DEC-551's restatement of DEC-506) — on the blockchain's slot
/// predicate: a twin fact block held back from `s + 1` by `r` back-to-back
/// runs, each spending one slot, takes the `(r + 1)`-th slot after `s`,
/// which lies by DEC-551's `s + 1 + (r + 1)·K`. At `H = 12` (`K = 3`) two
/// runs always land by `s + H`; at the defaults (`H = 50`, `K = 12`) three.
/// The residual (`r + 1 > (H − 1)/K`) is the model's
/// (`lifecycleCarryDenseQuarter`): this enumeration spends exactly one slot
/// per run, so it is not tight there.
/// The runs themselves, driven by the production run and creation paths at
/// `W = 24`, `H = 12`: `quarter.rs` (code review RD4).
#[test]
fn back_to_back_runs_land_the_fact_block_by_s_plus_h() {
    use crate::api::evidence::is_clean_slot;
    let landing = |s: u32, h: u32, runs: usize| {
        (s + 1..)
            .filter(|&q| is_clean_slot(q, Some(h)))
            .nth(runs)
            .expect("a slot")
    };
    for (h, k, fit) in [(12u32, 3u32, 2usize), (50, 12, 3)] {
        for s in 0..4 * h {
            for runs in 0..=fit {
                let q = landing(s, h, runs);
                assert!(
                    q <= s + 1 + (runs as u32 + 1) * k,
                    "H = {h}, s = {s}, r = {runs}"
                );
                assert!(q <= s + h, "H = {h}, s = {s}, r = {runs}: lands by s + H");
            }
        }
    }
}

// --- AC11: FR63 -------------------------------------------------------------------------

/// One event of [`carry_events`]: the created block's bytes, the `NextCall`
/// instant and the head.
type CarryEvent = (Option<std::vec::Vec<u8>>, Option<u64>, (u32, [u8; 32]));

/// A fixed event sequence on the W6 founder whose #3 mints 5, 1 and 9 (the
/// 1 at the fee): a transfer submitted at `t_accept`, then ticks every ID 1
/// / 2 — the carry-forward block #9 and the blocks after it — and the FR3
/// pass's verdict over #0..=#9 on a fresh node.
fn carry_events() -> (std::vec::Vec<CarryEvent>, Result<(), ProcessingError>) {
    let (mut founder, chain) = w6_founder_with_mint(&[Ok(5), Ok(1), Ok(9)]);
    founder.replenishment_at = PARKED;
    let (_, interval, _) = founder.creation_parameters().expect("parameters");
    let start = founder.t_accept;
    let mut events = std::vec::Vec::new();
    let tx = transfer_tx(1);
    let view = TransactionView::from_bytes(tx.as_bytes()).expect("a transaction");
    let (_, next) = founder.receive_transaction(view, start);
    events.push((None, instant_of(next), w6_head(&founder)));
    let mut nine = None;
    for k in 1..=6u64 {
        let (outcome, next) = founder.on_tick(start + k * u64::from(interval) / 2);
        let bytes = match outcome {
            TickOutcome::SendCreatedBlock(created) => {
                let mut buf = [0u8; MAX_BLOCK_SIZE];
                let view = founder.stored_block(&created, &mut buf).expect("readable");
                let bytes = view.serialized_bytes().to_vec();
                if view.sequence() == 9 {
                    nine = Block::from_bytes(&bytes).ok();
                }
                Some(bytes)
            }
            _ => None,
        };
        events.push((bytes, instant_of(next), w6_head(&founder)));
    }
    let nine = nine.expect("#9 created");
    (events, pass(&chain, &nine))
}

fn instant_of(next: NextCall) -> Option<u64> {
    match next {
        NextCall::At(at) if at != PARKED => Some(at),
        _ => None,
    }
}

fn w6_head(bc: &W6Chain) -> (u32, [u8; 32]) {
    let entry = bc.blocks.get(bc.active_chain_head_idx).expect("a head");
    (entry.sequence(), *entry.hash())
}

/// AC11 (FR63) — the carry-forward run twice from identical construction
/// inputs: the same carried output set (4 and 8; the 1 at the fee
/// discarded), the same block bytes, the same `NextCall` sequence and heads,
/// and the same verdict of the validator (valid).
#[test]
fn a_carry_forward_is_deterministic() {
    let (first, verdict) = carry_events();
    let (second, again) = carry_events();
    assert!(first == second, "FR63: identical inputs, identical outputs");
    assert_eq!(verdict, again);
    assert_eq!(verdict, Ok(()), "valid");
    let nine = first
        .iter()
        .filter_map(|(bytes, ..)| bytes.as_ref())
        .map(|bytes| Block::from_bytes(bytes).ok().expect("a block"))
        .find(|block| block.view().sequence() == 9)
        .expect("#9");
    let view = nine.view();
    let txs = view.transactions().expect("a transaction block");
    let carry = txs
        .iter()
        .next()
        .and_then(|tx| tx.as_complex())
        .expect("first");
    let amounts: std::vec::Vec<u64> = carry
        .outputs()
        .filter_map(|o| o.as_utxo().map(|u| u.amount()))
        .collect();
    assert_eq!(amounts, [4, 8]);
}

// --- AC12: deferred-work 552 ------------------------------------------------------

/// Deferred-work 552 (AC12) — a UTXO reference into the verification
/// horizon, and its bit restored by a switch. On [`carry_run_chain`] a lower
/// rank's deviation `d` at #23 (a clean slot) spends the mint #8's first
/// output; its run's carry-forward at #24 drops #8 and carries the second,
/// so #8 now lies below the tail, in the horizon, with its first bit clear.
/// The top's branch — its #23 spending the same output, then a #24 — is
/// heavier: the switch undoes #24 and `d`, restoring #8's bit, and replays
/// the top's #23, a reference into the block now in the horizon, which the
/// restored bit resolves and clears. Then:
/// - the top's #24 carries the second output: the switch wins;
/// - the top's #24 carries nothing (a filler, `TailDropUnpreserved`) or the
///   second output less two (`CarryForwardMismatch`, review P6): it is
///   refused on the replay and the switch fails — `d` and #24 re-applied,
///   #8's first bit clear again, its second set, the head unchanged.
#[test]
fn a_switch_restores_a_horizon_blocks_bit() {
    roomy(switch_restores_a_horizon_blocks_bit);
}

fn switch_restores_a_horizon_blocks_bit() {
    horizon_switch(
        false,
        &[
            ("owed, carried", T24::Owed, true),
            ("owed, a filler", T24::Filler, false),
            ("owed, an amount one below", T24::Carrying(1), false),
        ],
    );
}

/// Review P6 (AC1 on the switch replay) — [`a_switch_restores_a_horizon_blocks_bit`]
/// with the top's #23 spending both of #8's outputs: on its branch #24 owes
/// nothing (no set bit), so a filler there wins the switch and a block
/// carrying the second output (`CarryForwardUnowed`) is refused on the
/// replay.
#[test]
fn a_switch_refuses_an_unowed_carry_forward() {
    roomy(switch_refuses_an_unowed_carry_forward);
}

fn switch_refuses_an_unowed_carry_forward() {
    horizon_switch(
        true,
        &[
            ("nothing owed, a filler", T24::Filler, true),
            ("nothing owed, carried", T24::Carrying(0), false),
        ],
    );
}

/// The top's #24 in [`horizon_switch`].
#[derive(Clone, Copy)]
enum T24 {
    /// The production generator's carry-forward of the top's branch.
    Owed,
    /// A transfer block, no carry-forward.
    Filler,
    /// A carry-forward of #8's second output less the fee and this.
    Carrying(u64),
}

/// The 552 switch: `d` and its run's #24 active, then the top's #23 (with
/// `spend_both`, spending both of #8's outputs) and each `(what, t24,
/// switched)` in turn on a fresh node.
fn horizon_switch(spend_both: bool, cases: &[(&str, T24, bool)]) {
    let (g, _, blocks) = carry_run_chain(2);
    let prev = blocks[22].view().hash();
    let top = g.vote_engine.top_creator().expect("a top");
    let [first, second] = mint_amounts(8);
    let spend = |both: bool| {
        let tx = if both {
            utxo_tx_vote(
                top,
                CONFIG_RUN_P,
                &[(8, 0, first), (8, 1, second)],
                None,
                &[Err((0, first + second - CX_FEE))],
            )
        } else {
            utxo_tx_vote(
                top,
                CONFIG_RUN_P,
                &[(8, 0, first)],
                None,
                &[Err((0, first - CX_FEE))],
            )
        };
        complex_tx_block(CONFIG_RUN_P, prev, 0, 0, &[&tx])
    };
    let t23 = by_top(&g, &spend(spend_both));
    // #24 on the top's branch: signed by that branch's top (`t23`'s vote
    // moves it).
    let mut q = super::fixtures::peer_on(4, long_storage(4), &blocks);
    assert_eq!(receive(&mut q, &t23), ReceiveBlockOutcome::AcceptedSilently);
    let t24 = |kind: T24| {
        let template = match kind {
            T24::Owed => branch_carry(&blocks, &[&t23], CONFIG_RUN_P + 1),
            T24::Filler => tx_block(
                CONFIG_RUN_P + 1,
                t23.view().hash(),
                0,
                votes_to(CONFIG_RUN_P + 1, 4, 1, 5024),
            ),
            T24::Carrying(less) => {
                let carry = carry_tx(0, &[(address(), second - 1 - less)]);
                tx_block(CONFIG_RUN_P + 1, t23.view().hash(), 0, move |b| {
                    b.add_complex_transaction(&carry).ok().expect("fits");
                })
            }
        };
        by_top(&q, &template)
    };
    let (c, d) = (0..=5u32)
        .filter(|&c| c != top)
        .map(|c| (c, deviation_on(&g, &spend(false), c)))
        .find(|(_, d)| v(d) < v(&t23))
        .expect("a lower rank whose deviation is lighter than the top's block");
    let r24 = reheader(
        &branch_carry(&blocks, &[&d], CONFIG_RUN_P + 1),
        c,
        0,
        c,
        0,
        key_of(c),
    );
    assert_eq!(carried_amounts(&r24), [second - 1]);
    for &(what, kind, switched) in cases {
        let t24 = t24(kind);
        // Tier 2 leaves a Utxo drop to Tier 3 (`replay::a_side_block_at_a_
        // utxo_drop_is_not_judged_at_tier_2`), so below only the switch
        // replay can refuse an invalid #24; as an extension it is judged.
        let mut r = super::fixtures::peer_on(4, long_storage(4), &blocks);
        assert_eq!(receive(&mut r, &t23), ReceiveBlockOutcome::AcceptedSilently);
        let expected = if switched {
            ReceiveBlockOutcome::AcceptedSilently
        } else {
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
        };
        assert_eq!(
            receive(&mut r, &t24),
            expected,
            "precondition: {what} as an extension"
        );
        assert!(
            v(&t23) + v(&t24) > v(&d) + v(&r24),
            "precondition: {what}: the top's branch is heavier"
        );
        let local = if c == 5 { 4 } else { 5 };
        let mut node = super::fixtures::peer_on(local, long_storage(local), &blocks);
        for block in [&d, &r24] {
            assert_eq!(
                receive(&mut node, block),
                ReceiveBlockOutcome::AcceptedSilently,
                "{what}"
            );
        }
        let eight = node.blocks.find(8, &blocks[8].view().hash()).expect("#8");
        let tail = node
            .blocks
            .get(node.snake_chain_tail_idx)
            .expect("a tail")
            .sequence();
        assert!(tail > 8, "{what}: #8 in the horizon");
        assert_eq!(
            node.blocks.utxo_available(eight, 0),
            Some(false),
            "{what}: spent by d"
        );
        assert_eq!(
            node.blocks.utxo_available(eight, 1),
            Some(true),
            "{what}: carried, not spent"
        );
        let _ = receive(&mut node, &t23);
        assert_eq!(
            head_of(&node).1,
            r24.view().hash(),
            "{what}: #23 alone is lighter"
        );
        let _ = receive(&mut node, &t24);
        if switched {
            assert_eq!(
                head_of(&node),
                (CONFIG_RUN_P + 1, t24.view().hash()),
                "{what}: switched"
            );
            assert_eq!(
                node.blocks.utxo_available(eight, 0),
                Some(false),
                "{what}: the restored bit spent by the top's #23"
            );
        } else {
            assert_eq!(
                head_of(&node),
                (CONFIG_RUN_P + 1, r24.view().hash()),
                "{what}: the head stays"
            );
            assert!(
                node.blocks
                    .find(CONFIG_RUN_P + 1, &t24.view().hash())
                    .is_none(),
                "{what}: refused"
            );
            assert_eq!(
                node.blocks.utxo_available(eight, 0),
                Some(false),
                "{what}: clear again"
            );
            assert_eq!(node.blocks.utxo_available(eight, 1), Some(true), "{what}");
        }
    }
}

/// Record 18 (FR64): each reason a node that owes a carry-forward can fail to
/// build it.
#[test]
fn a_carry_forward_that_cannot_be_built_names_its_reason() {
    roomy(|| {
        use crate::api::creation::{CreationError, CreationFault};
        let (mut g, mut l, mut blocks) = carry_run_chain(2);
        carry_top_through(&mut g, &mut l, &mut blocks, CONFIG_RUN_P);
        let mut bc = super::fixtures::peer_on(0, failing_long_storage(0), &blocks);
        let (head, s) = (bc.active_chain_head_idx, CONFIG_RUN_P + 1);
        assert_eq!(bc.next_obligation, Some(TailObligation::Utxo));
        let dropped = bc.dropped_at_head().expect("a drop");
        let build = |bc: &Chain16<FailingLongStorage>, dropped: u32| {
            let header = bc.creation_header(head, s, false).expect("a header");
            let mut out = crate::api::creation::unbuilt_block();
            bc.build_replay_into(TailObligation::Utxo, dropped, header, &mut out)
        };
        assert_eq!(build(&bc, dropped), Ok(()), "the control");
        assert_eq!(
            build(&bc, head),
            Err(CreationError::CarryForward(CreationFault::NothingOwed)),
            "a block without outputs"
        );
        bc.storage.failing_slot = dropped;
        assert_eq!(
            build(&bc, dropped),
            Err(CreationError::CarryForward(CreationFault::Unreadable))
        );
        bc.storage.failing_slot = NONE_REF;
        bc.node_info
            .credit(0, u64::MAX - bc.node_info.balance_of(0));
        assert_eq!(
            build(&bc, dropped),
            Err(CreationError::Build(CreationFault::CreditOverflow))
        );
    });
}
