//! Story 7.6 — the circulating currency (DEC-384..388): the per-block delta,
//! its undo, the below-head walk, the Ready-entry recount, chain-info ID 2.

use super::window::{w6_balance_block, w6_founder};
use super::*;
use moonblokz_configuration::{ChainInfoSource, chain_info};

/// The independent oracle: every balance plus every available UTXO amount
/// of the logical window `[h − W + 1, h]`, from the blocks' bytes and bits —
/// none of the production sums.
fn oracle(bc: &W6Chain, w: u32) -> u128 {
    let balances: u128 = (0..16u32)
        .map(|n| u128::from(bc.node_info.balance_of(n)))
        .sum();
    let mut unspent = 0u128;
    let mut cur = bc.active_chain_head_idx;
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    for _ in 0..w {
        if cur == NONE_REF {
            break;
        }
        let view = bc.view_retained(cur, &mut buf).expect("retained");
        let mut bit = 0usize;
        for tx in view.transactions().iter().flat_map(|txs| txs.iter()) {
            for output in tx.as_complex().iter().flat_map(|cx| cx.outputs()) {
                if let Some(utxo) = output.as_utxo() {
                    if bc.blocks.utxo_available(cur, bit) == Some(true) {
                        unspent += u128::from(utxo.amount());
                    }
                    bit += 1;
                }
            }
        }
        cur = bc.blocks.get(cur).expect("held").parent_ref();
    }
    balances + unspent
}

/// The chain the section runs on, a W6 founder (genesis-anchored, Ready)
/// extended to #10, one case per delta term:
/// - #3 mints two outputs from node #0's balance, 1 and `1 + CX_FEE` (net 0);
/// - #4 spends the second into node #0's balance (net 0);
/// - #6 replays node #0's seed source #0, #7 the chain-config block #1
///   (+ the replay reward each, 100 by default);
/// - #9 registers node 1 (− the price, 100) and drops #3, whose output 0
///   (1, at most the custodian fee, so no carry-forward is owed) leaves the
///   window (− 1);
/// - #10 mints 1 and 5 from node #0's balance (net 0), unspent in the window
///   a joiner's Ready entry recounts.
///
/// Returns the founder, the blocks #0..=#10, and the total held at each
/// head.
pub(super) fn currency_chain() -> (W6Chain, std::vec::Vec<Block>, std::vec::Vec<u128>) {
    let (mut founder, g, c1) = w6_founder();
    let mut totals = std::vec![CURRENCY as u128, founder.circulating_currency];
    assert_eq!(founder.circulating_currency, CURRENCY as u128, "the mint");
    let mut chain = std::vec![g, c1];
    for seq in 2..=10u32 {
        let prev = chain.last().expect("a head").view().hash();
        let block = match seq {
            3 => {
                let tx = utxo_tx(
                    3,
                    &[],
                    Some((0, 1 + (1 + CX_FEE) + CX_FEE)),
                    &[Ok(1), Ok(1 + CX_FEE)],
                );
                complex_tx_block(3, prev, 0, 0, &[&tx])
            }
            4 => {
                let tx = utxo_tx(4, &[(3, 1, 1 + CX_FEE)], None, &[Err((0, 1))]);
                complex_tx_block(4, prev, 0, 0, &[&tx])
            }
            6 => w6_balance_block(Some(&founder), seq, prev),
            7 => w6_config_anchor_block(seq, prev),
            9 => register(seq, prev, 1, 0x31),
            10 => {
                // DEC-190: node 1 is registered, so node #0 votes for it.
                let tx = utxo_tx_vote(1, 10, &[], Some((0, 1 + 5 + CX_FEE)), &[Ok(1), Ok(5)]);
                complex_tx_block(10, prev, 0, 0, &[&tx])
            }
            _ => w6_clean_block(seq, prev, 0),
        };
        extend_active_head(&mut founder, &block, 0);
        assert_eq!(
            founder.circulating_currency,
            oracle(&founder, W6),
            "the oracle at #{seq}"
        );
        totals.push(founder.circulating_currency);
        chain.push(block);
    }
    (founder, chain, totals)
}

/// AC1 / AC5 — the total follows every block: net zero for the mint and
/// the spend, + the replay reward for each replay, − the price and the
/// dropped output at #9; the oracle agrees at every head.
#[test]
fn the_total_follows_each_block_and_its_drop() {
    let (founder, _, totals) = currency_chain();
    let base = CURRENCY as u128;
    let reward = 100u128;
    for seq in [2usize, 3, 4, 5] {
        assert_eq!(totals[seq], base, "#{seq}: nothing minted or burned");
    }
    assert_eq!(totals[6], base + reward, "#6: a balance replay");
    assert_eq!(totals[7], base + 2 * reward, "#7: a chain-config replay");
    assert_eq!(totals[8], totals[7]);
    assert_eq!(
        totals[9],
        base + 2 * reward - u128::from(TEST_REGISTRATION_PRICE) - 1,
        "#9: the price burned, #3's unspent output left the window"
    );
    assert_eq!(
        totals[10], totals[9],
        "#10 mints from a balance and drops #4, which holds no output"
    );
    assert_eq!(
        founder.recount_currency(founder.active_chain_head_idx),
        Some(founder.circulating_currency),
        "the stateless recount agrees with the maintained total"
    );
}

/// AC1 / AC6 — the undo subtracts exactly what the commit added, the drop
/// included: undoing #10..=#8 — as deep as a switch may go with the root at
/// #2 (`switch_admitted`: ancestor `≥ root + W − 1`) — returns every earlier
/// total, and the oracle agrees at every step (#9's undo puts #3's output
/// back into the window).
#[test]
fn an_undo_restores_the_total_exactly() {
    let (mut founder, _, totals) = currency_chain();
    for seq in (8..=10usize).rev() {
        founder.undo_active_head().expect("undoes");
        assert_eq!(
            founder.circulating_currency,
            totals[seq - 1],
            "below #{seq}"
        );
        assert_eq!(founder.circulating_currency, oracle(&founder, W6));
    }
}

/// AC3 (D3) — the walk from the head reproduces the total each position
/// held within `H` (= 3) below it, and costs nothing at the head itself.
#[test]
fn the_walk_reproduces_the_total_at_each_position() {
    let (founder, chain, totals) = currency_chain();
    let head = founder.active_chain_head_idx;
    for (seq, block) in chain.iter().enumerate().skip(7) {
        let idx = founder
            .blocks
            .find(seq as u32, &block.view().hash())
            .expect("retained");
        assert_eq!(
            founder.circulating_currency_at(head, idx, true),
            Some(exposed_currency(totals[seq])),
            "after #{seq}"
        );
    }
    assert_eq!(
        founder.circulating_currency_at(head, head, false),
        founder.recount_currency(head).map(exposed_currency),
        "unmaintained: the recount at the top"
    );
}

/// AC5 — a genesis-anchored pass maintains the total from block #0, and a
/// window-anchored joiner (`#2..=#10`, `W + H` blocks: #3's balance input
/// unseeded, node #0 seeded at #6) recounts it at its Ready entry: both
/// equal the founder's total and serve it as chain-info ID 2.
#[test]
fn a_window_anchored_joiner_reads_the_founders_total() {
    let (founder, chain, _) = currency_chain();
    let tip = |bc: &W6Chain| bc.blocks.find(10, &chain[10].view().hash()).expect("tip");

    let mut pass = new_w6_chain();
    for block in &chain {
        pass.tier1_admit(&block.view(), &block.view().hash())
            .expect("admitted");
    }
    let t = tip(&pass);
    // A stale value from an earlier life: the pass starts the total at 0.
    pass.circulating_currency = 777;
    pass.run_processing_pass(t).expect("the pass");
    assert_eq!(
        pass.circulating_currency, founder.circulating_currency,
        "maintained through a genesis-anchored pass"
    );

    let mut joiner = new_w6_chain();
    for block in &chain[2..] {
        joiner
            .tier1_admit(&block.view(), &block.view().hash())
            .expect("admitted");
    }
    joiner.drive_dominant_chain_acquisition();
    assert!(joiner.is_ready(), "the segment validated");
    let ten = joiner
        .blocks
        .find(10, &chain[10].view().hash())
        .expect("#10");
    assert_eq!(
        joiner.blocks.has_available_utxo(ten),
        Some(true),
        "precondition: the recounted window holds unspent outputs"
    );
    assert_eq!(joiner.circulating_currency, founder.circulating_currency);
    let id2 = |bc: &W6Chain| {
        bc.chain_info_at_head()
            .read(chain_info::CIRCULATING_CURRENCY, &[])
    };
    assert_eq!(id2(&joiner), id2(&founder));
    assert_eq!(
        id2(&founder),
        Some(exposed_currency(founder.circulating_currency))
    );
}

/// AC4 — chain-info ID 2 is served where the total is maintained and
/// declined elsewhere: Ready at the head, whatever the active set's validity
/// (DEC-390); never where the source declines (a window-anchored pass,
/// side-block Tier 2); a Collecting node declines it.
#[test]
fn chain_info_id_2_is_served_only_where_maintained() {
    let (mut founder, _, _) = currency_chain();
    let served = founder.chain_info_at_head();
    assert_eq!(
        served.read(chain_info::CIRCULATING_CURRENCY, &[]),
        Some(exposed_currency(founder.circulating_currency))
    );
    assert!(!served.declined());
    let declined = founder.projection_chain_info(false);
    assert_eq!(declined.read(chain_info::CIRCULATING_CURRENCY, &[]), None);
    assert!(declined.declined());
    // DEC-390: the active set's validity no longer gates ID 2 (a failed
    // Ready-entry walk re-enters instead).
    founder.active_set.invalidate(crate::logging::cause("test"));
    assert_eq!(
        founder
            .chain_info_at_head()
            .read(chain_info::CIRCULATING_CURRENCY, &[]),
        Some(exposed_currency(founder.circulating_currency))
    );
    let collecting = new_w6_chain();
    assert_eq!(
        collecting
            .chain_info_at_head()
            .read(chain_info::CIRCULATING_CURRENCY, &[]),
        None
    );
}

/// AC1 — FR14 intake's dry-run applies and inverts a transaction for
/// `h + 1`, never touching the total.
#[test]
fn intake_never_moves_the_total() {
    let (mut founder, _, _) = currency_chain();
    let before = founder.circulating_currency;
    let nt = transfer_tx_vote(11, 1, 5, 1);
    let tx = TransactionView::from_bytes(nt.as_bytes()).expect("a transaction");
    let (outcome, _) = founder.receive_transaction(tx, 0);
    assert_eq!(
        outcome,
        ReceiveTransactionOutcome::AcceptedToMempool,
        "the dry-run applied and inverted it"
    );
    assert_eq!(founder.circulating_currency, before);
}

/// D4 (DEC-387) — past `u64::MAX` the total stays exact through a commit
/// and its undo, and every exposed value is clamped, never wrapped.
#[test]
fn the_total_is_exact_and_the_exposed_value_clamped() {
    let (mut founder, chain, _) = currency_chain();
    let past = u128::from(u64::MAX) + 5;
    founder.circulating_currency = past;
    assert_eq!(exposed_currency(past), u64::MAX);
    assert_eq!(
        founder
            .chain_info_at_head()
            .read(chain_info::CIRCULATING_CURRENCY, &[]),
        Some(u64::MAX)
    );
    // #10 credited node 1, the top at #11 (I-10): node #0's transfer of
    // nothing votes for it, the creator, so it moves no vote.
    let nothing = tx_block(11, chain[10].view().hash(), 0, |b| {
        b.add_node_transfer(&transfer_tx_vote(11, 0, 0, 1))
            .ok()
            .expect("add transfer");
    });
    let b11 = real_on(&founder, &nothing, 1, key_of(1));
    extend_active_head(&mut founder, &b11, 0);
    assert_eq!(founder.circulating_currency, past, "#11 nets zero");
    let head = founder.active_chain_head_idx;
    let ten = founder.blocks.get(head).expect("#11").parent_ref();
    assert_eq!(
        founder.circulating_currency_at(head, ten, true),
        Some(u64::MAX),
        "the walk below the head is clamped too"
    );
    for _ in 0..3 {
        founder.undo_active_head().expect("undoes");
    }
    assert_eq!(
        founder.circulating_currency,
        past + u128::from(TEST_REGISTRATION_PRICE) + 1,
        "#9's undo gives back the price and #3's dropped output past 2^64"
    );
}

/// D3 — a failed read in the walk is local (`None`), never a value.
#[test]
fn a_failed_read_in_the_walk_is_local() {
    let (mut bc, mint) = faulty_utxo_genesis();
    let head = bc.active_chain_head_idx;
    let mint_idx = bc.blocks.find(4, &mint.view().hash()).expect("#4");
    assert_eq!(head, mint_idx);
    let parent = bc.blocks.get(head).expect("head").parent_ref();
    assert!(bc.circulating_currency_at(head, parent, true).is_some());
    bc.storage.failing_read_slot = mint_idx;
    assert_eq!(bc.circulating_currency_at(head, parent, true), None);
    assert_eq!(
        bc.circulating_currency_at(head, head, true),
        Some(exposed_currency(bc.circulating_currency)),
        "no read at the top"
    );
}

/// AC6 — a different currency at `p − 1` changes the seed: the founder's
/// total before and after #9's registration burn.
#[test]
fn a_registration_burn_changes_the_seed_input() {
    let (_, _, totals) = currency_chain();
    assert_ne!(
        subgroup_seed(10, exposed_currency(totals[8]), 0),
        subgroup_seed(10, exposed_currency(totals[9]), 0)
    );
}

/// AC6 — the delta of each block kind, from its bytes alone: a transfer
/// block nets its `mined_amount`; a registration burns its price; block
/// #0 mints its self-transfer and block #1 is exempt; a zero-input
/// carry-forward adds its outputs (UTXO and balance), a complex
/// transaction with inputs nets zero; a balance block adds the replay
/// reward; the drop is always removed.
#[test]
fn the_delta_of_each_block_kind() {
    let prev = [0x11; 32];
    let transfer_block = transfer(5, prev, 0, 7);
    assert_eq!(
        currency_delta(&transfer_block.view(), 0, 0),
        Some((u128::from(transfer_block.view().mined_amount()), 0))
    );
    let registration = register(5, prev, 1, 0x31);
    assert_eq!(
        currency_delta(&registration.view(), 0, 3),
        Some((
            u128::from(registration.view().mined_amount()),
            u128::from(TEST_REGISTRATION_PRICE) + 3
        ))
    );
    let zero = genesis_zero_block(CURRENCY);
    assert_eq!(
        currency_delta(&zero.view(), 100, 0).expect("parses"),
        (u128::from(CURRENCY), 0)
    );
    let carry = complex_tx_block(
        7,
        prev,
        0,
        4,
        &[&utxo_tx(7, &[], None, &[Ok(30), Err((0, 12))])],
    );
    assert_eq!(
        currency_delta(&carry.view(), 100, 9).expect("parses"),
        (4 + 100 + 42, 9)
    );
    let spend = complex_tx_block(
        7,
        prev,
        0,
        4,
        &[&utxo_tx(
            7,
            &[(3, 0, 50)],
            Some((0, 10)),
            &[Ok(20), Err((0, 30))],
        )],
    );
    assert_eq!(currency_delta(&spend.view(), 0, 0).expect("parses"), (4, 0));
    let replay = balance_block_mined(6, prev, &[(0, 1, 0, 1)], 0, 2);
    assert_eq!(
        currency_delta(&replay.view(), 100, 0).expect("parses"),
        (102, 0)
    );
}

/// D3 (DEC-386) — an unreadable position is local at the ranking: the
/// evidence check maps `Err` to its local fault, never to
/// `EvidenceSubgroup`, which an empty `A'` (`Ok(None)`) would be.
#[test]
fn an_unreadable_currency_is_local_at_the_ranking() {
    let (founder, _, _) = currency_chain();
    let returned = [false; 16];
    let a_prime = APrime {
        proposer: 1,
        u: 0,
        creator_d: 1,
        above: 0,
        returning_d: 0,
        returned: &returned,
    };
    let head = founder.active_chain_head_idx;
    let mut out = [0u32; MAX_SUBGROUP];
    assert_eq!(
        founder.rank_subgroup(&a_prime, 11, NONE_REF, 1, 40, (head, true), &mut out),
        Err(())
    );
}

/// RD1 (DEC-390) — a Ready entry whose window walk fails (the active set and
/// the recount share it) asks for the DEC-205 re-entry instead of serving a
/// stale total; a readable walk does not.
#[test]
fn a_failed_ready_entry_walk_asks_for_the_re_entry() {
    let (mut bc, mint) = faulty_utxo_genesis();
    bc.establish_snake_chain_window();
    assert!(!bc.reentry_due, "a readable walk recounts");
    let mint_idx = bc.blocks.find(4, &mint.view().hash()).expect("#4");
    bc.storage.failing_read_slot = mint_idx;
    bc.establish_snake_chain_window();
    assert!(bc.reentry_due, "the failed walk escalates");
    logging::listen();
    bc.record_support_state();
    assert!(logging::heard_of(
        "ERROR support-off cause=window-unreadable"
    ));
    logging::listen();
    bc.reenter_if_due();
    assert!(logging::heard_of(
        "to=collecting cause=recount-failed head="
    ));
}

/// RD1 (DEC-390) — a restart consumes a pending re-entry at its root, as
/// `receive_block` does: it re-enters, ends Ready again and leaves nothing
/// pending for an unrelated later call.
#[test]
fn a_restart_consumes_a_pending_re_entry() {
    let (bc, _, _) = ready_genesis(TEST_W);
    let mut restarted = restart(bc);
    restarted.reentry_due = true;
    let _ = restarted.initialize_from_storage(0);
    assert!(restarted.is_ready(), "re-entered and Ready again");
    assert!(!restarted.reentry_due, "consumed at the root");
}

/// P12 (code review) — DEC-388's window bound holds only for a node the
/// segment seeded: a never-seeded node (a segment whose FR50 replays omit it)
/// stays not-known, so the check is trusted rather than judged on an unknown
/// vote.
#[test]
fn the_window_bound_needs_a_seeded_node() {
    let (founder, _, _) = currency_chain();
    let projection = Projection {
        complete: false,
        roster_bounded: true,
        saw_balance_block: true,
        vote_seed_from: 0,
        first_segment_registration: u32::MAX,
        run_unknown_below: 0,
        counter_tail: u32::MAX,
        anchor: 0,
        own_aggregate: false,
        run_obligated: None,
    };
    assert!(
        founder.vote_known_at(0, 10, Some(W6), &projection),
        "seeded: the bound holds"
    );
    assert!(
        !founder.vote_known_at(15, 10, Some(W6), &projection),
        "never seeded: not known"
    );
}

/// Story 9.5 AC12 — [`currency_chain`]'s shape with a bound carry-forward:
/// #3 mints 1 and 5 from node #0's balance (net 0), both unspent; #6 and #7
/// the replays; #9 drops #3 and carries its 5 as 4 (custodian fee 1; the 1,
/// at the fee, is discarded) — a carry-forward-only block, which earns the
/// replay reward. Returns the founder, the blocks #0..=#10 and the totals.
fn currency_carry_chain() -> (W6Chain, std::vec::Vec<Block>, std::vec::Vec<u128>) {
    let (mut founder, g, c1) = w6_founder();
    let mut totals = std::vec![CURRENCY as u128, founder.circulating_currency];
    let mut chain = std::vec![g, c1];
    for seq in 2..=10u32 {
        let prev = chain.last().expect("a head").view().hash();
        let block = match seq {
            3 => {
                let tx = utxo_tx(3, &[], Some((0, 1 + 5 + CX_FEE)), &[Ok(1), Ok(5)]);
                complex_tx_block(3, prev, 0, 0, &[&tx])
            }
            6 => w6_balance_block(Some(&founder), seq, prev),
            7 => w6_config_anchor_block(seq, prev),
            9 => {
                let carry = utxo_tx(9, &[], None, &[Ok(4)]);
                complex_tx_block(9, prev, 0, 0, &[&carry])
            }
            _ => w6_clean_block(seq, prev, 0),
        };
        extend_active_head(&mut founder, &block, 0);
        assert_eq!(
            founder.circulating_currency,
            oracle(&founder, W6),
            "the oracle at #{seq}"
        );
        totals.push(founder.circulating_currency);
        chain.push(block);
    }
    (founder, chain, totals)
}

/// Story 9.5 AC12 (DEC-384, Story 7.6) — over a bound carry-forward the
/// total nets `−fee` per carried output and `−amount` per discarded one
/// (beside the carry-forward block's replay reward): #9 adds the reward,
/// 4 carried, and removes #3's unspent 1 + 5. A genesis-anchored pass and a
/// window-anchored joiner (`#2..=#10`, whose pass judges #9's carry-forward
/// at `a + W` and above) read the founder's total.
#[test]
fn a_window_anchored_joiner_reads_the_total_over_a_carry_forward() {
    let (founder, chain, totals) = currency_carry_chain();
    let reward = 100u128;
    assert_eq!(totals[3], CURRENCY as u128, "#3: the mint nets 0");
    assert_eq!(
        totals[9],
        totals[8] + reward - 1 - 1,
        "#9: −fee for the carried 5, −1 for the discarded 1"
    );

    let mut pass = new_w6_chain();
    for block in &chain {
        pass.tier1_admit(&block.view(), &block.view().hash())
            .expect("admitted");
    }
    let t = pass.blocks.find(10, &chain[10].view().hash()).expect("tip");
    pass.run_processing_pass(t).expect("the pass");
    assert_eq!(pass.circulating_currency, founder.circulating_currency);

    let mut joiner = new_w6_chain();
    for block in &chain[2..] {
        joiner
            .tier1_admit(&block.view(), &block.view().hash())
            .expect("admitted");
    }
    joiner.drive_dominant_chain_acquisition();
    assert!(joiner.is_ready(), "the segment validated");
    let nine = joiner.blocks.find(9, &chain[9].view().hash()).expect("#9");
    assert_eq!(
        joiner.blocks.has_available_utxo(nine),
        Some(true),
        "the carried output is unspent in the recounted window"
    );
    assert_eq!(joiner.circulating_currency, founder.circulating_currency);
}
