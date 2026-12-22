//! Story 9.5 — the FR51 carry-forward: the binding's refusal of an unowed one
//! (AC1), the content check in the drop's single read (AC2) and the
//! byte-decidable shape at Tier 1 (AC3).

use super::creation::PARKED;
use super::window::{admit_all, w6_founder_with_mint, w6_founder_with_mint_spending};
use super::*;
use crate::api::creation::reaches_threshold;
use moonblokz_chain_types::ComplexTransaction;

/// A carry-forward's outputs, in order.
type Outputs = std::vec::Vec<([u8; PUBLIC_KEY_SIZE], u64)>;

/// The universal test address every `utxo_tx` output pays.
fn address() -> [u8; PUBLIC_KEY_SIZE] {
    *Crypto::new([1u8; PRIVATE_KEY_SIZE])
        .ok()
        .expect("test key")
        .public_key()
        .serialize()
}

/// A zero-input complex transaction with `vote` paying `(address, amount)`
/// UTXO outputs in order.
fn carry_tx(vote: u32, outputs: &[([u8; PUBLIC_KEY_SIZE], u64)]) -> ComplexTransaction {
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
fn world(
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
/// (DEC-330), and below `W` where nothing drops. Ready deletes it, the FR3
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
/// is read — at an owed position, where the content would otherwise match.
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
        let (mut founder, _, nine) = world(&[5], None, &txs);
        assert_eq!(
            founder.tier1_admit(&nine.view(), &nine.view().hash()),
            Err(AdmitError::Rejected(Tier1Failure::CarryForwardMalformed)),
            "{what}"
        );
        assert_eq!(
            receive(&mut founder, &nine),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
            "{what}"
        );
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
    const OUTPUTS: usize = 10;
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

/// AC4 (DEC-448) — where the obligation could not be computed nothing is
/// made: no instant, no block.
#[test]
fn an_uncomputable_obligation_makes_nothing() {
    let (mut founder, _) = w6_founder_with_mint(&[Ok(5)]);
    founder.replenishment_at = PARKED;
    founder.next_obligation = None;
    let t = founder.t_accept;
    assert_eq!(founder.creation_instant(t, Creation::Open, &mut None), None);
    let stored = founder.blocks.len();
    assert_eq!(tick(&mut founder, t + 10 * 900_000), None);
    assert_eq!(founder.blocks.len(), stored);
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
