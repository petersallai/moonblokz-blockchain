//! Tests of the signatures-accepted slot flag (Story 12.4, DEC-420,
//! DEC-428): written only in the block's own write, only with a known
//! verdict; honoured by every FR3 pass at its read.

use super::evidence::{entry_of, evidence_observer, w8_long_segment};
use super::forward::assert_same_state;
use super::*;

/// The block-creator, transaction and aggregate signature verifications
/// counted on this test thread so far.
fn signature_counts() -> [u32; 3] {
    [
        counted(&BLOCK_SIGNATURE_VERIFICATIONS),
        counted(&TX_SIGNATURE_VERIFICATIONS),
        counted(&AGGREGATE_VERIFICATIONS),
    ]
}

/// A restart (FR59) of node `local` over `storage`: the node, its outcome
/// and the signature verifications the restart performed.
fn restart<S: StorageTrait>(local: u32, storage: S) -> (Chain16<S>, InitOutcome, [u32; 3]) {
    let mut node = local_node(local, storage);
    let before = signature_counts();
    let (outcome, _) = node.initialize_from_storage(500);
    let after = signature_counts();
    (
        node,
        outcome,
        [
            after[0] - before[0],
            after[1] - before[1],
            after[2] - before[2],
        ],
    )
}

/// Story 6.4's builder `g` with the evidence `e` admitted as its Ready
/// direct extension: a store of genesis and Ready extensions, every slot
/// flagged, with transaction, registration and aggregate signatures in it.
fn flagged_evidence_store() -> (SupportChain, Block) {
    let (mut g, _, e) = evidence_observer(4);
    assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&g), (7, e.view().hash()));
    (g, e)
}

// --- AC5: the flag is written only with a known verdict ---------------------

/// AC5: genesis writes both blocks with the flag set (DEC-420).
#[test]
fn genesis_blocks_are_stored_with_the_flag() {
    let (bc, b0, b1) = ready_genesis(16);
    assert!(slot_flag(&bc, &b0), "block #0");
    assert!(slot_flag(&bc, &b1), "block #1");
}

/// AC5: a Ready direct extension of the active head judged
/// `Extension::Valid` is written with the flag set.
#[test]
fn a_ready_extension_is_stored_with_the_flag() {
    let (mut bc, _, b1) = ready_genesis(16);
    let a = transfer(2, b1.view().hash(), 0, 7);
    assert_eq!(receive(&mut bc, &a), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (2, a.view().hash()), "a direct extension");
    assert!(slot_flag(&bc, &a));
}

/// AC5: an evidence block admitted as the Ready direct extension is written
/// with the flag set.
#[test]
fn an_evidence_extension_is_stored_with_the_flag() {
    let (g, e) = flagged_evidence_store();
    assert!(slot_flag(&g, &e));
}

/// AC5: the blocks a joining node stores while Collecting are written clear;
/// its Ready extensions after the join are written set. The builder, Ready
/// from genesis, holds every block flagged.
#[test]
fn blocks_stored_while_collecting_are_clear() {
    let (g, l, blocks) = support_chain(3);
    for (i, block) in blocks.iter().enumerate() {
        assert_eq!(slot_flag(&l, block), i >= 2, "the joiner's #{i}");
        assert!(slot_flag(&g, block), "the builder's #{i}");
    }
}

/// AC5: no pass writes a slot. A restart over a joiner's store (every flag
/// clear) — genesis-anchored, and window-anchored with its trusted
/// acceptance — leaves every slot's bytes and flag as they were: the pass's
/// verdicts, trusted or judged, set RAM bit 6 only.
#[test]
fn a_restart_writes_no_slot() {
    let (mut g, e) = flagged_evidence_store();
    clear_slot_flags(&mut g.storage);
    let before = slots_of(&g.storage);
    let (r, outcome, _) = restart(0, g.storage);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert!(entry_of(&r, &e).expect("held").2, "bit 6 in RAM");
    assert!(slots_of(&r.storage) == before, "genesis-anchored");

    let (mut w, blocks) = w8_long_segment();
    clear_slot_flags(&mut w.storage);
    let before = slots_of(&w.storage);
    let (r, outcome, _) = restart(0, w.storage);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert!(
        (0..5u32).all(|s| entry_of(&r, &blocks[s as usize]).is_none()),
        "precondition: a window-anchored segment from #5"
    );
    assert!(entry_of(&r, &blocks[14]).expect("held").2, "bit 6 in RAM");
    assert!(slots_of(&r.storage) == before, "window-anchored");
}

// --- AC6: every FR3 pass honours the flag -----------------------------------

/// AC6: a restart over a store of flagged blocks verifies no signature —
/// creator, transaction, input or aggregate — and the same store with every
/// flag clear (a joiner's) verifies them all. Restart ≡ join (FR59): the
/// outcome and every derived projection are identical either way.
#[test]
fn a_restart_verifies_no_signature_of_a_flagged_block() {
    let (g, e) = flagged_evidence_store();
    let (flagged, outcome, counts) = restart(0, g.storage);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert_eq!(head_of(&flagged), (7, e.view().hash()));
    assert_eq!(counts, [0, 0, 0], "nothing verified");

    let (mut g, _) = flagged_evidence_store();
    clear_slot_flags(&mut g.storage);
    let (joiner, joiner_outcome, counts) = restart(0, g.storage);
    assert_eq!(joiner_outcome, outcome);
    assert!(
        counts[0] >= 8 && counts[1] > 0 && counts[2] == 1,
        "every signature verified: {counts:?}"
    );
    assert_same_state(&flagged, &joiner, "restart ≡ join");
}

/// AC6 on a window-anchored store (`#5..=#16` of Story 7.9's W8 segment, the
/// bench's M restart): the flagged store verifies no signature, the same
/// store with every flag clear verifies them, and the two restarts reach the
/// same state (restart ≡ join, FR59).
#[test]
fn a_window_anchored_restart_is_the_same_with_or_without_flags() {
    let (w, _) = w8_long_segment();
    let (flagged, outcome, counts) = restart(0, w.storage);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert_eq!(counts, [0, 0, 0], "nothing verified");

    let (mut w, _) = w8_long_segment();
    clear_slot_flags(&mut w.storage);
    let (joiner, joiner_outcome, counts) = restart(0, w.storage);
    assert_eq!(joiner_outcome, outcome);
    assert!(
        counts[0] > 0 && counts[1] > 0,
        "the signatures verified: {counts:?}"
    );
    assert_same_state(&flagged, &joiner, "restart ≡ join");
}

/// AC6: a mixed store — the blocks a joiner stored while Collecting (clear)
/// and its Ready extensions (set) — verifies exactly the unflagged blocks'
/// signatures: as many as a restart over those blocks alone.
#[test]
fn a_mixed_store_verifies_only_its_unflagged_blocks() {
    let (_, l, blocks) = support_chain(3);
    let mut prefix = local_node(3, local_storage(3));
    for block in [&blocks[1], &blocks[0]] {
        assert_eq!(
            receive(&mut prefix, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let (_, _, unflagged) = restart(3, prefix.storage);
    assert!(
        unflagged[0] > 0 && unflagged[1] > 0,
        "precondition: the Collecting prefix carries signatures: {unflagged:?}"
    );

    let (mixed, outcome, counts) = restart(3, l.storage);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert_eq!(head_of(&mixed), (5, blocks[5].view().hash()));
    assert_eq!(counts, unflagged, "only the Collecting prefix");

    let (_, mut l, _) = support_chain(3);
    clear_slot_flags(&mut l.storage);
    let (joiner, _, all) = restart(3, l.storage);
    assert!(
        all[0] > counts[0] && all[1] > counts[1],
        "the Ready extensions' own signatures: {all:?} vs {counts:?}"
    );
    assert_same_state(&mixed, &joiner, "restart ≡ join");
}

/// AC6: an in-session FR3 pass honours the flag the same way: over the
/// flagged store it verifies no transaction or aggregate signature (the
/// creator signatures carry bit 5 from Tier 1 either way); over the same
/// store with every flag clear it verifies them.
#[test]
fn an_in_session_pass_honours_the_flag() {
    let (mut g, _) = flagged_evidence_store();
    let tip = g.active_chain_head_idx;
    let before = signature_counts();
    g.run_processing_pass(tip).expect("pass succeeds");
    let after = signature_counts();
    assert_eq!(
        (after[1] - before[1], after[2] - before[2]),
        (0, 0),
        "nothing verified"
    );

    let (mut g, _) = flagged_evidence_store();
    clear_slot_flags(&mut g.storage);
    let tip = g.active_chain_head_idx;
    let before = signature_counts();
    g.run_processing_pass(tip).expect("pass succeeds");
    let after = signature_counts();
    assert!(after[1] > before[1], "transaction signatures verified");
    assert_eq!(after[2] - before[2], 1, "the aggregate verified");
}

/// AC6: the flag skips only the checks bit 6 covers (DEC-259: the
/// transaction and UTXO input signatures, the approval evidence and twin-fact
/// checks). A block written directly with its flag set that overspends its
/// creator's balance is still refused at the pass (FR5 deletes it) and the
/// restart stays on block #1.
#[test]
fn a_flagged_block_still_fails_a_non_signature_check() {
    let (mut bc, _, b1) = ready_genesis(16);
    let overspend = transfer(2, b1.view().hash(), 0, 2 * CURRENCY);
    let reason = step_reason(&mut bc, &overspend).expect("refused by the step");
    assert!(
        !matches!(
            reason,
            ValidationReason::CreatorSignatureInvalid
                | ValidationReason::TransactionSignatureInvalid
                | ValidationReason::InputSignatureInvalid
                | ValidationReason::UtxoSignatureInvalid
        ),
        "a non-signature reason: {reason:?}"
    );
    let idx = bc.blocks.next_free_index().expect("a free slot");
    bc.storage
        .save_block(idx, &overspend, true)
        .ok()
        .expect("save");
    let (r, _, _) = restart(0, bc.storage);
    assert!(r.is_ready());
    assert_eq!(head_of(&r), (1, b1.view().hash()));
    assert!(entry_of(&r, &overspend).is_none(), "deleted by FR5");
}

/// AC6, the threat model (DEC-420): a block written directly into a slot
/// with its flag set and a forged creator signature is accepted by the
/// pass. Whoever can write the flash can write the flag; flash access
/// defeats any local check, so the trust boundary is the device. The same
/// block written clear is refused.
#[test]
fn a_flagged_forged_creator_signature_is_accepted() {
    for flag in [true, false] {
        let (mut bc, _, b1) = ready_genesis(16);
        let honest = transfer(2, b1.view().hash(), 0, 7);
        let forged = resign(&honest, 0, 0, key_of(7));
        assert_eq!(
            step_reason(&mut bc, &forged),
            Some(ValidationReason::CreatorSignatureInvalid),
            "precondition: the signature is forged"
        );
        let idx = bc.blocks.next_free_index().expect("a free slot");
        bc.storage
            .save_block(idx, &forged, flag)
            .ok()
            .expect("save");
        let (r, _, _) = restart(0, bc.storage);
        assert!(r.is_ready());
        if flag {
            assert_eq!(head_of(&r), (2, forged.view().hash()), "accepted");
        } else {
            assert_eq!(head_of(&r), (1, b1.view().hash()), "refused");
            assert!(entry_of(&r, &forged).is_none(), "deleted by FR5");
        }
    }
}
