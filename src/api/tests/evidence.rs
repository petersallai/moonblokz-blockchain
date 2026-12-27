//! Tests of `api/evidence.rs`.

use super::fact::LongStorage;
use super::*;

// ---- Story 6.7: incoming approval-evidence validation ----

/// `proposer`'s complete evidence for its own deviation `d@6` on Story
/// 6.4's chain (two supports, in rank order), with `d` and the subgroup.
fn evidence_by(proposer: u32) -> (Block, Block, std::vec::Vec<u32>) {
    let (_, mut l, _, d, d_idx) = proposer_chain(proposer);
    accumulate(&mut l, &d, d_idx, 2);
    let members = l.approval.members().to_vec();
    let e = l.build_evidence_block(d_idx).expect("evidence");
    (d, e, members)
}

/// Story 6.4's builder `g` (node #0, Ready) at `proposer`'s deviation
/// `d@6`, and the evidence `proposer` built for it: a second node about to
/// judge it as a direct extension.
pub(super) fn evidence_observer(proposer: u32) -> (SupportChain, Block, Block) {
    let (mut g, mut l, _, d, d_idx) = proposer_chain(proposer);
    accumulate(&mut l, &d, d_idx, 2);
    let e = l.build_evidence_block(d_idx).expect("evidence");
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&g), (6, d.view().hash()));
    (g, d, e)
}

/// An evidence block at `seq` on `prev` by `creator` in the FR27 override
/// header, its payload `ev` laid out per DEC-195, signed with the creator's
/// fixture key (so Tier 1's creator signature passes).
pub(super) fn evidence_block(seq: u32, prev: [u8; 32], creator: u32, ev: &Evidence) -> Block {
    let signer = Crypto::new([key_of(creator); PRIVATE_KEY_SIZE])
        .ok()
        .expect("key");
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator,
        mined_amount: 0,
        payload_type: PAYLOAD_TYPE_APPROVAL,
        consumed_votes: 0,
        first_voted_node: creator,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let bitmap_end = APPROVAL_PREFIX_SIZE + ev.bitmap.len();
    let late_at = bitmap_end + ev.aggregate.len() + APPROVAL_LATE_COUNT_SIZE;
    let len = late_at + APPROVAL_LATE_ENTRY_SIZE * ev.late.len();
    let mut builder = BlockBuilder::new().header(header);
    let payload = builder.approval_payload_mut(len).ok().expect("room");
    payload[..APPROVAL_DEVIATION_SEQUENCE_OFFSET]
        .copy_from_slice(&ev.supporter_vote_sum.to_le_bytes());
    payload[APPROVAL_DEVIATION_SEQUENCE_OFFSET..APPROVAL_M_OFFSET]
        .copy_from_slice(&ev.deviation_sequence.to_le_bytes());
    payload[APPROVAL_M_OFFSET] = ev.m as u8;
    payload[APPROVAL_PREFIX_SIZE..bitmap_end].copy_from_slice(&ev.bitmap);
    payload[bitmap_end..bitmap_end + ev.aggregate.len()].copy_from_slice(&ev.aggregate);
    payload[late_at - APPROVAL_LATE_COUNT_SIZE..late_at]
        .copy_from_slice(&(ev.late.len() as u16).to_le_bytes());
    for (i, (id, vote)) in ev.late.iter().enumerate() {
        let at = late_at + APPROVAL_LATE_ENTRY_SIZE * i;
        payload[at..at + 4].copy_from_slice(&id.to_le_bytes());
        payload[at + 4..at + 8].copy_from_slice(&vote.to_le_bytes());
    }
    builder.build_signed(&signer).ok().expect("build signed")
}

/// `e` (with `signers` marked) under the same header, its payload
/// re-assembled after `mutate` and re-signed by its creator: one changed
/// field of a passing evidence block.
fn evidence_with(e: &Block, signers: usize, mutate: impl FnOnce(&mut Evidence)) -> Block {
    let mut ev = evidence_of(e, signers);
    mutate(&mut ev);
    let view = e.view();
    let prev: [u8; 32] = view.previous_hash().try_into().expect("32 bytes");
    evidence_block(view.sequence(), prev, view.creator(), &ev)
}

/// The serialized aggregate of `signers`' supports for `proposer`'s block
/// `hash` at `p`, in this order.
fn aggregate_by(signers: &[u32], proposer: u32, p: u32, hash: &[u8; 32]) -> std::vec::Vec<u8> {
    let message = support_message_bytes(proposer, p, hash);
    let crypto: std::vec::Vec<Crypto> = signers
        .iter()
        .map(|&n| {
            Crypto::new([key_of(n); PRIVATE_KEY_SIZE])
                .ok()
                .expect("key")
        })
        .collect();
    let signatures: std::vec::Vec<MultiSignature> =
        crypto.iter().map(|c| c.multi_sign(&message)).collect();
    let keys: std::vec::Vec<[u8; PUBLIC_KEY_SIZE]> =
        crypto.iter().map(|c| *c.public_key().serialize()).collect();
    let signature_refs: std::vec::Vec<&MultiSignature> = signatures.iter().collect();
    let key_refs: std::vec::Vec<&[u8; PUBLIC_KEY_SIZE]> = keys.iter().collect();
    let aggregate = test_crypto()
        .aggregate_signatures(&signature_refs, &key_refs, &message)
        .ok()
        .expect("aggregates");
    let mut out = std::vec![
        0u8;
        AGGREGATED_SIGNATURE_CONSTANT_SIZE
            + AGGREGATED_SIGNATURE_VARIABLE_SIZE * signers.len()
    ];
    let len = aggregate.serialize(&mut out).ok().expect("serializes");
    out.truncate(len);
    out
}

/// Ready's projection for a direct extension of `bc`'s head: the active-set
/// counter corrected from the physical tail.
fn ready_projection<S: StorageTrait>(bc: &Chain16<S>) -> Projection {
    Projection {
        counter_tail: bc.physical_counter_tail(),
        ..Projection::COMPLETE
    }
}

/// A window-anchored FR3 pass's projection with the anchor `a`: the roster
/// known and every node's vote seeded unless a test changes it.
fn window_anchored(anchor: u32) -> Projection {
    Projection {
        complete: false,
        roster_bounded: true,
        saw_balance_block: true,
        vote_seed_from: 0,
        first_segment_registration: 0,
        run_unknown_below: 0,
        counter_tail: u32::MAX,
        anchor,
        own_aggregate: false,
        run_obligated: None,
    }
}

/// The evidence check's verdict on `block` as an extension of `bc`'s head
/// under `projection`, on a scratch entry removed again: `Ok`,
/// `Err(Some(reason))` (exact evidence) or `Err(None)` (a local fault).
fn judge_on<S: StorageTrait>(
    bc: &mut Chain16<S>,
    block: &Block,
    projection: &Projection,
) -> Result<(), Option<ValidationReason>> {
    let view = block.view();
    let idx = bc.blocks.next_free_index().expect("a free slot");
    let mut entry = BlockEntry::new(view.hash(), bc.active_chain_head_idx, view.sequence());
    entry.set_payload_type(view.payload_type());
    bc.blocks.insert_at(idx, entry);
    let verdict = bc.judge_evidence(&view, idx, projection);
    bc.blocks.delete(idx);
    match verdict {
        Ok(()) => Ok(()),
        Err(ProcessingError::Invalid { reason, .. }) => Err(Some(reason)),
        Err(_) => Err(None),
    }
}

/// The FR21 value of the active window, block by block from storage.
fn window_value<S: StorageTrait>(bc: &Chain16<S>) -> u64 {
    let tail = bc
        .blocks
        .get(bc.snake_chain_tail_idx)
        .expect("a tail")
        .sequence();
    let mut sum = 0;
    let mut cur = bc.active_chain_head_idx;
    loop {
        let entry = bc.blocks.get(cur).expect("on the path");
        if entry.sequence() <= tail {
            return sum;
        }
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        sum += block_value::<16>(&bc.view_retained(cur, &mut buf).expect("readable"));
        cur = entry.parent_ref();
    }
}

/// A held block's `(status, on the active chain, signatures accepted
/// (bit 6), creator signature verified (bit 5))`.
pub(super) fn entry_of<S: StorageTrait>(
    bc: &Chain16<S>,
    block: &Block,
) -> Option<(BlockStatus, bool, bool, bool)> {
    let view = block.view();
    bc.blocks
        .find(view.sequence(), &view.hash())
        .and_then(|idx| bc.blocks.get(idx))
        .map(|entry| {
            (
                entry.status(),
                entry.is_on_active_chain(),
                entry.is_signatures_accepted(),
                entry.is_signature_verified(),
            )
        })
}

/// The fixture's own pin: an evidence block re-assembled field by field
/// with nothing changed carries the builder's payload, and passes.
#[test]
fn a_rebuilt_evidence_is_the_built_one() {
    let (mut g, _, e) = evidence_observer(4);
    let same = evidence_with(&e, 2, |_| {});
    assert_eq!(same.view().payload(), e.view().payload());
    let ready = ready_projection(&g);
    assert_eq!(judge_on(&mut g, &same, &ready), Ok(()));
}

// -- AC4: the FR27 run rules and the FR48 clean slot --

/// Four blocks that may not extend `d`'s open run (`g` at `d`, by 4):
/// a foreign creator, the proposer in deviation form, the proposer voting
/// for another node with `consumed_votes = 0` (only `first_voted ≠
/// creator` breaks the override form), the proposer with `consumed_votes ≠
/// 0` (only `cv ≠ 0` breaks it). Each is the byte-equal replay of the
/// chain-config #8 its position #24 owes ([`config_run_chain`]), so FR48's
/// binding passes and only the run rules refuse it.
fn run_violations<S: StorageTrait>(g: &Chain16<S>, d: &Block) -> [(Block, ValidationReason); 4] {
    let replay = || chain_config_anchor_block(CONFIG_RUN_P + 1, d.view().hash());
    let foreign = real_on(g, &replay(), 3, key_of(3));
    let deviation = deviation_on(g, &replay(), 4);
    assert_ne!(deviation.view().first_voted_node(), 4, "deviation form");
    let other_vote = reheader(&replay(), 4, 0, 3, 0, key_of(4));
    assert_eq!(other_vote.view().consumed_votes(), 0);
    let consuming = reheader(&replay(), 4, 7, 4, 0, key_of(4));
    assert_eq!(d.view().creator(), 4);
    [
        (foreign, ValidationReason::RunCreator),
        (deviation, ValidationReason::RunHeader),
        (other_vote, ValidationReason::RunHeader),
        (consuming, ValidationReason::RunHeader),
    ]
}

/// The builder `g` of [`config_run_chain`] (head #22) with node #4's
/// deviation `d` at [`CONFIG_RUN_P`] received: the run is open, and its
/// first position #24 owes the replay of the chain-config #8.
fn config_run_opened() -> (Chain16<LongStorage>, Block) {
    let (mut g, _, blocks) = config_run_chain(1);
    let d = deviation_after(&g, &blocks[22], 4, 1);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(g.active_open_run, CONFIG_RUN_P);
    assert_eq!(g.next_obligation, Some(TailObligation::ChainConfig));
    (g, d)
}

/// AC4 rules 1–2 at intake on the direct extension of `d`: each violation
/// is exact evidence, not stored; the proposer's override replay passes.
/// (Story 9.2: re-homed on real chain-config drops — `d` at #23 on
/// [`config_run_chain`], the violations and the replay at #24, which owes
/// #8's replay; the DEC-484 seam is retired.)
#[test]
fn the_run_rules_refuse_a_direct_extension() {
    roomy(|| {
        let (mut g, d) = config_run_opened();
        for (block, reason) in run_violations(&g, &d) {
            assert_eq!(step_reason(&mut g, &block), Some(reason));
            assert_eq!(
                receive(&mut g, &block),
                ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
            );
            assert_eq!(entry_of(&g, &block), None, "not stored");
        }
        let replay = run_replay_by(4, CONFIG_RUN_P + 1, d.view().hash());
        assert_eq!(step_reason(&mut g, &replay), None);
        assert_eq!(
            receive(&mut g, &replay),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(head_of(&g), (CONFIG_RUN_P + 1, replay.view().hash()));
        assert_eq!(
            g.active_open_run, CONFIG_RUN_P,
            "a replay keeps the run open"
        );
    });
}

/// AC4 rules 1–2 at intake on a side block (Tier 2, the header walk): `d`
/// is active below the replay head, and each violation beside the replay
/// is refused. (Story 9.2: re-homed on real chain-config drops — `d` at
/// #23 on [`config_run_chain`], the replay and the violations at #24; the
/// DEC-484 seam is retired.)
#[test]
fn the_run_rules_refuse_a_side_block() {
    roomy(|| {
        let (mut g, d) = config_run_opened();
        let replay = run_replay_by(4, CONFIG_RUN_P + 1, d.view().hash());
        assert_eq!(
            receive(&mut g, &replay),
            ReceiveBlockOutcome::AcceptedSilently
        );
        for (block, _) in run_violations(&g, &d) {
            assert_eq!(
                receive(&mut g, &block),
                ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
            );
            assert_eq!(entry_of(&g, &block), None, "not stored");
        }
        assert_eq!(head_of(&g), (CONFIG_RUN_P + 1, replay.view().hash()));
    });
}

/// AC4 at connect: a foreign block above the run that arrives before its
/// parent is judged when the parent's arrival connects it (the stored
/// child), and deleted. (Story 9.2: re-homed on real chain-config drops —
/// `d` at #23 on [`config_run_chain`], the replay at #24, the foreign block
/// at #25 node #3's byte-equal replay of #9, so only the run rules refuse
/// it; the DEC-484 seam is retired.)
#[test]
fn the_run_rules_judge_a_stored_child_at_connect() {
    roomy(|| {
        let (mut g, d) = config_run_opened();
        let replay = run_replay_by(4, CONFIG_RUN_P + 1, d.view().hash());
        let foreign = real_on(
            &g,
            &chain_config_anchor_block(CONFIG_RUN_P + 2, replay.view().hash()),
            3,
            key_of(3),
        );
        assert_eq!(
            receive(&mut g, &foreign),
            ReceiveBlockOutcome::AcceptedSilently,
            "an orphan: its parent is not held"
        );
        assert!(entry_of(&g, &foreign).is_some());
        assert_eq!(
            receive(&mut g, &replay),
            ReceiveBlockOutcome::AcceptedSilently
        );
        // Story 8.4 D3 (DEC-456): small stored children wait for the tick.
        release_held(&mut g);
        assert_eq!(head_of(&g), (CONFIG_RUN_P + 1, replay.view().hash()));
        assert_eq!(entry_of(&g, &foreign), None, "deleted at connect");
    });
}

/// AC4 in the FR3 pass: a restart over storage holding a foreign block
/// above `d` refuses it (FR5) and goes Ready on `d`, whose open run the
/// pass derived (the Ready-entry value).
#[test]
fn the_run_rules_hold_in_the_pass() {
    let (mut g, _, _, d, _) = proposer_chain(4);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    let foreign = normal_after(&g, &d, 3, 2);
    let idx = g.blocks.next_free_index().expect("a free slot");
    g.storage
        .save_block(idx, &foreign, false)
        .ok()
        .expect("save");
    let mut restarted = local_node(0, g.storage);
    restarted.initialize_from_storage(500);
    assert!(restarted.is_ready());
    assert_eq!(head_of(&restarted), (6, d.view().hash()));
    assert_eq!(entry_of(&restarted, &foreign), None, "deleted by FR5");
    assert_eq!(restarted.active_open_run, 6, "the pass's final run state");
}

/// AC4 rule 3: a type-4 block closes an open run by its creator, naming
/// its `p`: another `p`, another creator, and no open run (after the run
/// closed) are exact evidence; the real one passes.
#[test]
fn an_evidence_must_close_an_open_run() {
    let (mut g, d, e) = evidence_observer(4);
    let ev = evidence_of(&e, 2);
    let wrong_p = evidence_with(&e, 2, |ev| ev.deviation_sequence = 5);
    let by_other = evidence_block(7, d.view().hash(), 3, &ev);
    for (block, reason) in [
        (wrong_p, ValidationReason::EvidencePlacement),
        (by_other, ValidationReason::RunCreator),
    ] {
        assert_eq!(step_reason(&mut g, &block), Some(reason));
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
        );
    }
    assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
    let no_run = evidence_block(8, e.view().hash(), 4, &ev);
    assert_eq!(
        step_reason(&mut g, &no_run),
        Some(ValidationReason::EvidencePlacement)
    );
    assert_eq!(
        receive(&mut g, &no_run),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(head_of(&g), (7, e.view().hash()));
}

/// A block by `creator` at `seq` in override form (no ancestry: the rules
/// read only its bytes and the run).
fn override_at(seq: u32, creator: u32) -> Block {
    reheader(
        &transfer(seq, [0x5A; 32], 1, 1),
        creator,
        0,
        creator,
        0,
        key_of(creator),
    )
}

/// AC4 rule 4 (D1): with `p = 6`, `H = 8`, a replay ends at `p + H − 1 =
/// 13` and the evidence at `p + H = 14`; a tentative configuration (no
/// `H`) judges no bound.
#[test]
fn the_run_bound_admits_replays_to_p_plus_h_minus_one() {
    let (_, e, _) = evidence_by(5);
    let ev = evidence_of(&e, 2);
    let run = Some((6, 5));
    let h = Some(TEST_H);
    let last = 6 + TEST_H;
    let bound = Err(ValidationReason::RunBound);
    assert_eq!(run_rules(&override_at(last - 1, 5).view(), run, h), Ok(()));
    assert_eq!(run_rules(&override_at(last, 5).view(), run, h), bound);
    let evidence_at = |seq: u32| evidence_block(seq, [0x5A; 32], 5, &ev);
    assert_eq!(run_rules(&evidence_at(last).view(), run, h), Ok(()));
    assert_eq!(run_rules(&evidence_at(last + 1).view(), run, h), bound);
    assert_eq!(
        run_rules(&override_at(last, 5).view(), run, None),
        Ok(()),
        "no locked H: no verdict"
    );
}

/// AC4 rule 5 (D8, DEC-502): at a slot (`s ≡ K − 1 (mod K)`,
/// `K = clean_slot_spacing(H)`, 4 at `H = 8`) a node-transfer block, an
/// evidence block and a complex transaction with only a balance output
/// are clean; a registration, a UTXO output, a balance block and a
/// chain-config block are not. The slots `K − 1`, `2K − 1` and `H + K − 1`
/// are judged; off them (`K − 2`, `K`, `2K`, genesis) all pass, and without
/// a locked `H` nothing is judged.
#[test]
fn a_slot_holds_only_clean_blocks() {
    let (_, e, _) = evidence_by(4);
    let ev = evidence_of(&e, 2);
    let h = TEST_H;
    let k = moonblokz_configuration::clean_slot_spacing(h);
    let blocks = |seq: u32| -> [(Block, bool); 9] {
        let prev = [0x5A; 32];
        let utxo = utxo_tx(seq, &[], Some((1, 100)), &[Ok(60)]);
        let balance_only = utxo_tx(seq, &[], Some((1, 100)), &[Err((2, 100))]);
        let mixed = utxo_tx(seq, &[], Some((1, 100)), &[Err((2, 40)), Ok(60)]);
        [
            // Every transaction and every output counts (review).
            (
                complex_tx_block(seq, prev, 3, 0, &[&balance_only, &utxo]),
                false,
            ),
            (complex_tx_block(seq, prev, 3, 0, &[&mixed]), false),
            (transfer(seq, prev, 1, 1), true),
            (evidence_block(seq, prev, 4, &ev), true),
            (complex_tx_block(seq, prev, 3, 0, &[&balance_only]), true),
            (register(seq, prev, 6, key_of(6)), false),
            (complex_tx_block(seq, prev, 3, 0, &[&utxo]), false),
            (balance_block(seq, prev, &[(0, 1, 0, 1)], 5), false),
            (
                chain_config_block_from(seq, prev, &mut window_config_builder(TEST_W)),
                false,
            ),
        ]
    };
    for (block, clean) in [k - 1, 2 * k - 1, h + k - 1].into_iter().flat_map(blocks) {
        assert_eq!(
            slot_rule(&block.view(), Some(h)).is_ok(),
            clean,
            "at {}: type {}",
            block.view().sequence(),
            block.view().payload_type()
        );
        assert_eq!(slot_rule(&block.view(), None), Ok(()), "no locked H");
    }
    for seq in [k - 2, k, 2 * k] {
        for (block, _) in blocks(seq) {
            assert_eq!(slot_rule(&block.view(), Some(h)), Ok(()), "off the slots");
        }
    }
    let genesis = chain_config_block_from(0, [0; 32], &mut window_config_builder(TEST_W));
    assert_eq!(slot_rule(&genesis.view(), Some(h)), Ok(()), "#0 is no slot");
}

/// AC4 rule 5 end to end: on Story 6.4's chain (`H = 8`, so
/// `K = clean_slot_spacing(H)` = 4, DEC-502) the slot #7
/// refuses a registration at intake and admits a transfer; a registration
/// at #6, off the slot, passes the step.
#[test]
fn a_ready_node_refuses_unclean_content_at_a_slot() {
    let (mut g, _, blocks) = support_chain(3);
    // Each block by the top of its parent (I-10, Story 8.2).
    let at_six = by_top(&g, &register(6, blocks[5].view().hash(), 6, key_of(6)));
    assert_eq!(step_reason(&mut g, &at_six), None, "off the slot");
    let x6 = top_credits(&g, &blocks[5], &[2], 61);
    assert_eq!(receive(&mut g, &x6), ReceiveBlockOutcome::AcceptedSilently);
    let at_seven = by_top(&g, &register(7, x6.view().hash(), 6, key_of(6)));
    assert_eq!(
        step_reason(&mut g, &at_seven),
        Some(ValidationReason::SlotNotClean)
    );
    assert_eq!(
        receive(&mut g, &at_seven),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    let clean = top_credits(&g, &x6, &[2], 62);
    assert_eq!(
        receive(&mut g, &clean),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&g), (7, clean.view().hash()));
}

/// AC4 (D4): `active_open_run` after each event — a deviation's commit
/// opens it, a replay keeps it, the evidence (built over the replays:
/// the rewind over four blocks) closes it, and the FR5 recovery resets it.
/// (Story 9.2: re-homed on real chain-config drops — node #4's `d` at #23
/// on [`config_run_chain`], its replays #24..=#26 of #8..=#10, its evidence
/// at #27; the DEC-484 seam is retired.)
#[test]
fn the_open_run_follows_the_head() {
    roomy(|| {
        let (mut g, mut l, blocks) = config_run_chain(4);
        let d = deviation_after(&g, &blocks[22], 4, 1);
        assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
        let d_idx = slot(&l, &d);
        assert_eq!(g.active_open_run, NO_OPEN_RUN);
        assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(g.active_open_run, CONFIG_RUN_P);
        for replay in run_replays_by(4, &d) {
            for node in [&mut g, &mut l] {
                assert_eq!(
                    receive(node, &replay),
                    ReceiveBlockOutcome::AcceptedSilently
                );
            }
            assert_eq!(g.active_open_run, CONFIG_RUN_P);
        }
        accumulate_package(&mut l, &d, d_idx);
        let tip = l.active_chain_head_idx;
        let e = l
            .build_evidence_block(tip)
            .expect("evidence over the replays");
        assert_eq!(e.view().sequence(), CONFIG_RUN_P + 4);
        let verified = counted(&AGGREGATE_VERIFICATIONS);
        assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(head_of(&g), (CONFIG_RUN_P + 4, e.view().hash()));
        assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1);
        assert_eq!(g.active_open_run, NO_OPEN_RUN);
        l.lifecycle_phase = LifecyclePhase::Processing;
        assert_eq!(l.active_open_run, CONFIG_RUN_P);
        l.recover_from_failed_pass(ProcessingError::StorageRead, NONE_REF);
        assert_eq!(l.active_open_run, NO_OPEN_RUN, "FR5 resets it");
    });
}

/// AC4 (D4): a window-anchored pass trusts rules 1–4 while the run state
/// is unknown — a foreign block over an open run passes — and a
/// deviation-form block or an evidence block settles it (taken as no run,
/// the evidence would be misplaced); the slot rule applies throughout.
#[test]
fn an_unknown_run_state_trusts_rules_one_to_four() {
    let (mut g, d, e) = evidence_observer(4);
    let foreign = normal_after(&g, &d, 3, 71);
    let judge = |g: &mut SupportChain, block: &Block, projection: &mut Projection| {
        let view = block.view();
        let idx = g.blocks.next_free_index().expect("a free slot");
        let mut entry = BlockEntry::new(view.hash(), g.active_chain_head_idx, view.sequence());
        entry.set_payload_type(view.payload_type());
        g.blocks.insert_at(idx, entry);
        let verdict = g.check_run_rules(&view, idx, projection);
        g.blocks.delete(idx);
        run_rule_reason(verdict)
    };
    let mut unknown = Projection {
        run_unknown_below: 100,
        ..Projection::COMPLETE
    };
    assert_eq!(judge(&mut g, &foreign, &mut unknown), Ok(()), "trusted");
    assert_eq!(
        unknown.run_unknown_below, 100,
        "a normal block settles nothing"
    );
    let unclean = real_on(
        &g,
        &register(7, d.view().hash(), 6, key_of(6)),
        3,
        key_of(3),
    );
    assert_eq!(
        judge(&mut g, &unclean, &mut unknown),
        Err(ValidationReason::SlotNotClean),
        "the slot rule still applies"
    );
    let mut settled_by_evidence = Projection {
        run_unknown_below: 100,
        ..Projection::COMPLETE
    };
    assert_eq!(judge(&mut g, &e, &mut settled_by_evidence), Ok(()));
    assert_eq!(
        settled_by_evidence.run_unknown_below, 0,
        "an evidence settles it"
    );
    let deviation = deviation_after(&g, &d, 3, 72);
    assert_eq!(judge(&mut g, &deviation, &mut unknown), Ok(()));
    assert_eq!(unknown.run_unknown_below, 0, "a deviation settles it");
    assert_eq!(
        judge(&mut g, &foreign, &mut unknown),
        Err(ValidationReason::RunCreator),
        "exact from then on"
    );
}

/// `check_run_rules` for `block` on a scratch child of the head, and the
/// storage reads it made.
fn run_rule_reads<const N: usize>(
    bc: &mut Chain16<FailingReadStorage<N>>,
    block: &Block,
) -> (Result<(), ValidationReason>, u32) {
    let view = block.view();
    let idx = bc.blocks.next_free_index().expect("a free slot");
    let mut entry = BlockEntry::new(view.hash(), bc.active_chain_head_idx, view.sequence());
    entry.set_payload_type(view.payload_type());
    bc.blocks.insert_at(idx, entry);
    let mut projection = Projection::COMPLETE;
    let reads = bc.storage.reads.get();
    let verdict = bc.check_run_rules(&view, idx, &mut projection);
    let read = bc.storage.reads.get() - reads;
    bc.blocks.delete(idx);
    (run_rule_reason(verdict), read)
}

/// A `check_run_rules` verdict as its evidence reason; a local fault is not
/// expected where this is used.
fn run_rule_reason(verdict: Result<(), ProcessingError>) -> Result<(), ValidationReason> {
    verdict.map_err(|err| match err {
        ProcessingError::Invalid { reason, .. } => reason,
        _ => panic!("a local fault, not a verdict"),
    })
}

/// `deviation_run_at(idx)` and the storage reads it made.
fn walk_reads<const N: usize>(
    bc: &Chain16<FailingReadStorage<N>>,
    idx: u32,
) -> (Result<Option<(u32, u32)>, ()>, u32) {
    let reads = bc.storage.reads.get();
    let run = bc.deviation_run_at(idx).map_err(|_| ());
    (run, bc.storage.reads.get() - reads)
}

/// AC4 (D4) read counts: the head's rules read nothing outside a run and
/// `d`'s header once inside one; the side walk stops on a normal header
/// (one read), walks a run to its `d`, and reads nothing above a type-4
/// entry (the RAM flag). (Story 9.2: re-homed on real chain-config drops —
/// node #4's `d` at #23 on [`config_run_chain_on`] over a failing
/// [`LongStorage`]-sized backend, its replays #24..=#26 (the walk reads one
/// header per replay, then `d`'s), its evidence at #27 planted on #26; the
/// normal header is the top's #22. The DEC-484 seam is retired.)
#[test]
fn the_run_rules_read_only_inside_a_run() {
    roomy(|| {
        let (_, _, _, _, e) = config_run_evidence(4);
        let (g, mut l, blocks) = config_run_chain_on(3, failing_long_storage(3));
        let prev = blocks[22].view().hash();
        let x = by_top(
            &g,
            &tx_block(CONFIG_RUN_P, prev, 0, votes_to(CONFIG_RUN_P, 4, 1, 61)),
        );
        assert_eq!(run_rule_reads(&mut l, &x), (Ok(()), 0), "no run: RAM only");
        let a22 = slot(&l, &blocks[22]);
        assert_ne!(blocks[22].view().consumed_votes(), 0);
        assert_eq!(
            walk_reads(&l, a22),
            (Ok(None), 1),
            "a normal header ends it"
        );

        let d = deviation_after(&g, &blocks[22], 4, 1);
        assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
        let d_idx = l.active_chain_head_idx;
        let replays = run_replays_by(4, &d);
        assert_eq!(
            run_rule_reads(&mut l, &replays[0]),
            (Ok(()), 1),
            "d's header"
        );
        assert_eq!(walk_reads(&l, d_idx), (Ok(Some((CONFIG_RUN_P, 4))), 1));
        for (k, replay) in replays.iter().enumerate() {
            assert_eq!(
                receive(&mut l, replay),
                ReceiveBlockOutcome::AcceptedSilently
            );
            assert_eq!(
                walk_reads(&l, l.active_chain_head_idx),
                (Ok(Some((CONFIG_RUN_P, 4))), k as u32 + 2),
                "the replays, then d"
            );
        }
        let tip = l.active_chain_head_idx;
        plant_child(&mut l, &e, tip, true, true);
        let e_idx = slot(&l, &e);
        assert_eq!(
            walk_reads(&l, e_idx),
            (Ok(None), 0),
            "a closed run: no read"
        );
    });
}

/// AC4: a failed read in the side block's header walk is no evidence:
/// the foreign block above `d` (whose header cannot be read) is admitted,
/// not refused; readable, the same block is refused.
#[test]
fn a_read_fault_in_the_walk_is_not_evidence() {
    let (_, e, _) = evidence_by(4);
    for fault in [true, false] {
        walk_fault_case(&e, fault);
    }
}

fn walk_fault_case(e: &Block, fault: bool) {
    let (mut g, mut l, blocks) = support_chain_on(3, failing_storage(3), 16, |_| {});
    let d = deviation_after(&g, &blocks[5], 4, 1);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    for block in [&d, e] {
        assert_eq!(
            receive(&mut l, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(
        head_of(&l),
        (7, e.view().hash()),
        "the run closed on the head"
    );
    let foreign = normal_after(&g, &d, 3, 71);
    if fault {
        l.storage.failing_slot = l.blocks.find(6, &d.view().hash()).expect("d");
        assert_eq!(
            receive(&mut l, &foreign),
            ReceiveBlockOutcome::AcceptedSilently,
            "no verdict"
        );
        assert!(entry_of(&l, &foreign).is_some(), "held, not deleted");
    } else {
        assert_eq!(
            receive(&mut l, &foreign),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
        );
    }
    assert_eq!(head_of(&l), (7, e.view().hash()));
}

/// AC4 (D4) — in Ready, a block whose held parent is only Stored (neither
/// the head nor Connected) is judged at intake too, by the header walk: a
/// foreign block above a stored deviation is refused before its write.
#[test]
fn a_block_on_a_stored_deviation_is_judged_at_intake() {
    let (mut g, mut l, blocks) = support_chain(3);
    let d = deviation_after(&g, &blocks[5], 4, 1);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    plant(&mut l, &d, false, true);
    let foreign = normal_after(&g, &d, 3, 71);
    assert_eq!(
        receive(&mut l, &foreign),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert!(entry_of(&l, &foreign).is_none(), "not stored");
}

/// AC4 — a failed read of `d`'s header in the per-block step gives no
/// verdict: the block above the open run is held Stored, neither refused
/// nor applied or marked, and the run state stays (local I/O is never
/// evidence and never acceptance). Regression: it used to be committed.
#[test]
fn an_unreadable_deviation_header_neither_refuses_nor_applies() {
    let (mut g, mut l, blocks) = support_chain_on(3, failing_storage(3), 16, |_| {});
    let d = deviation_after(&g, &blocks[5], 4, 1);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(l.active_open_run, 6);
    let foreign = normal_after(&g, &d, 3, 71);
    l.storage.failing_slot = l.blocks.find(6, &d.view().hash()).expect("d");
    assert_eq!(
        receive(&mut l, &foreign),
        ReceiveBlockOutcome::AcceptedSilently,
        "no verdict"
    );
    assert_eq!(head_of(&l), (6, d.view().hash()), "not applied");
    let (status, on_chain, accepted, _) = entry_of(&l, &foreign).expect("held");
    assert!(status == BlockStatus::Stored && !on_chain && !accepted);
    assert_eq!(l.active_open_run, 6);
}

// -- Story 6.7 code review (production code): the regressions --

/// Review (header-walk faults) — genesis #0 is never inside a run: the
/// walk from it answers "no run", not "unknown".
#[test]
fn the_run_walk_ends_at_genesis() {
    let (_, l, blocks) = support_chain(3);
    let genesis = l.blocks.find(0, &blocks[0].view().hash()).expect("#0");
    assert_eq!(l.deviation_run_at(genesis), Ok(None));
}

/// Review (header-walk faults) — at intake an unreadable ancestry still
/// judges the slot rule, which reads the block alone: a registration block
/// at a slot above a Stored deviation whose header cannot be read is
/// refused before its write, while a clean block there gets no verdict
/// (held). (Story 9.3: a registration, not a balance block — one at #7,
/// below `W`, would be invalid on presence too, DEC-519.)
#[test]
fn an_unreadable_ancestry_still_judges_the_slot_at_intake() {
    let (mut g, mut l, blocks) = support_chain_on(3, failing_storage(3), 16, |_| {});
    let h = l.verification_horizon().expect("locked");
    assert!(
        crate::api::evidence::is_clean_slot(7, Some(h)),
        "#7 is a slot"
    );
    let d = deviation_after(&g, &blocks[5], 4, 1);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    plant(&mut l, &d, false, true);
    l.storage.failing_slot = l.blocks.find(6, &d.view().hash()).expect("d");
    let template = register(7, d.view().hash(), 6, key_of(6));
    let unclean = reheader(&template, 4, 0, 4, 0, key_of(4));
    assert_eq!(
        receive(&mut l, &unclean),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert!(entry_of(&l, &unclean).is_none(), "not stored");
    let clean = normal_after(&g, &d, 4, 71);
    assert_eq!(
        receive(&mut l, &clean),
        ReceiveBlockOutcome::AcceptedSilently,
        "no verdict"
    );
    let (status, on_chain, accepted, _) = entry_of(&l, &clean).expect("held");
    assert!(status == BlockStatus::Stored && !on_chain && !accepted);
}

/// Review (AC10, D3) — only the local node's own evidence above `d`
/// releases its accumulator: another creator's evidence held above `d`
/// (it can be held unjudged after a walk fault at intake; planted here)
/// does not.
#[test]
fn a_foreign_evidence_above_d_does_not_release() {
    let (_, e, _) = evidence_by(4);
    let ev = evidence_of(&e, 2);
    let (_, mut l, _, d, d_idx) = proposer_chain(5);
    assert!(l.open_approval(d_idx).is_ok());
    let foreign = evidence_block(7, d.view().hash(), 3, &ev);
    plant_child(&mut l, &foreign, d_idx, true, true);
    assert!(l.approval_live().is_ok(), "not the proposer's");
    let own = evidence_block(7, d.view().hash(), 5, &ev);
    plant_child(&mut l, &own, d_idx, true, true);
    assert!(l.approval_live().is_err(), "the proposer's own releases");
}

/// Review (AC8) — outside the pass the evidence check reads the
/// active-set counter only while it is valid: an invalid counter is a
/// local fault, never an `EvidenceSubgroup` verdict.
#[test]
fn an_invalid_counter_is_a_local_fault() {
    let (mut g, _, e) = evidence_observer(4);
    let ready = ready_projection(&g);
    g.active_set.invalidate(crate::logging::cause("test"));
    assert_eq!(judge_on(&mut g, &e, &ready), Err(None));
}

/// Review (AC5 step 1) — the pass builds its own counter over the window
/// at `p − 1`; a read fault there leaves it invalid: a local fault, no
/// verdict and nothing verified. The control: the same pass without the
/// fault accepts. (Story 9.2: re-homed on real chain-config drops — node
/// #0's run at #23 on [`config_run_chain`], the fault at #12 in the window
/// `#7..=#22` at `p − 1`; the DEC-484 seam is retired.)
#[test]
fn a_window_read_fault_in_the_pass_is_local() {
    roomy(|| {
        let (blocks, d, replays, e, _) = replay_evidence();
        let pass = || Projection {
            counter_tail: u32::MAX,
            ..Projection::COMPLETE
        };
        let mut l = failing_observer(&blocks, &d, &replays);
        assert_eq!(judge_on(&mut l, &e, &pass()), Ok(()), "the control");
        let mut l = failing_observer(&blocks, &d, &replays);
        l.storage.failing_slot = l
            .ancestor_at(l.active_chain_head_idx, 12)
            .ok()
            .flatten()
            .expect("#12 in the window");
        let verified = counted(&AGGREGATE_VERIFICATIONS);
        assert_eq!(judge_on(&mut l, &e, &pass()), Err(None));
        assert!(l.storage.attempts.get() > 0, "the window read was hit");
        assert_eq!(counted(&AGGREGATE_VERIFICATIONS), verified);
    });
}

/// Review (AC8) — a failed restore inside the FR3 pass is the pass's own
/// local failure: it does not also mark the root's re-entry due (a
/// second, spurious re-entry). Every read budget of `r` is tried; at least
/// one hits the restore (the engine is left changed). The control: the
/// same fault under Ready's projection marks it. (Story 9.2: re-homed on
/// real chain-config drops — node #0's run at #23 on [`config_run_chain`],
/// `r` its last replay #26; the DEC-484 seam is retired.)
#[test]
fn a_failed_restore_in_the_pass_marks_no_reentry() {
    roomy(|| {
        let (blocks, d, replays, e, _) = replay_evidence();
        for in_pass in [true, false] {
            let mut restore_failures = 0;
            for reads in 0..4 {
                let mut l = failing_observer(&blocks, &d, &replays);
                let projection = if in_pass {
                    Projection {
                        counter_tail: u32::MAX,
                        ..Projection::COMPLETE
                    }
                } else {
                    ready_projection(&l)
                };
                let before = engine_votes(&l);
                l.storage.failing_slot = l.active_chain_head_idx;
                l.storage.reads_left.set(reads);
                l.storage.failures_left.set(1);
                let verdict = judge_on(&mut l, &e, &projection);
                let restore_failed = engine_votes(&l) != before;
                if restore_failed {
                    restore_failures += 1;
                    assert_eq!(verdict, Err(None), "reads {reads}");
                }
                assert_eq!(
                    l.reentry_due,
                    restore_failed && !in_pass,
                    "in the pass {in_pass}, reads {reads}"
                );
            }
            assert!(restore_failures > 0, "a restore failed (pass {in_pass})");
        }
    });
}

// -- AC5 / AC6: the Tier-3 evidence check and the accepted mark --

/// AC5 / AC6: a valid evidence admitted by a second node as a direct
/// extension is verified exactly once, marked "signatures accepted" (bit
/// 6 with bit 5), and closes the run.
#[test]
fn a_valid_evidence_is_verified_once_and_marked() {
    let (mut g, _, e) = evidence_observer(4);
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&g), (7, e.view().hash()));
    assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1);
    let (_, active, accepted, verified) = entry_of(&g, &e).expect("held");
    assert!(active && accepted && verified);
    assert_eq!(g.active_open_run, NO_OPEN_RUN);
}

/// AC6 (D2): the one marker sets bits 6 and 5 together; an empty slot is
/// refused.
#[test]
fn the_accepted_mark_sets_both_bits() {
    let mut table = BlockTable::<4, TEST_UTXO_BYTES>::new();
    let idx = table
        .insert(BlockEntry::new([7; 32], NONE_REF, 3))
        .expect("a slot");
    let bits = |table: &BlockTable<4, TEST_UTXO_BYTES>| {
        let entry = table.get(idx).expect("held");
        (
            entry.is_signatures_accepted(),
            entry.is_signature_verified(),
        )
    };
    assert_eq!(bits(&table), (false, false));
    assert!(table.mark_signatures_accepted(idx));
    assert_eq!(bits(&table), (true, true), "bit 6 implies bit 5");
    assert!(!table.mark_signatures_accepted(idx + 1), "an empty slot");
    table.clear_signatures_accepted();
    assert_eq!(bits(&table), (false, true), "the pass clears bit 6 only");
}

/// One invalid family: `mutate` applied to `proposer`'s evidence (with
/// two signers) gives `reason` from the check, the block is refused at
/// intake and not stored, and the real evidence passes afterwards.
fn refused_evidence_case(
    proposer: u32,
    reason: ValidationReason,
    mutate: impl FnOnce(&mut Evidence),
) {
    let (mut g, _, e) = evidence_observer(proposer);
    let bad = evidence_with(&e, 2, mutate);
    let ready = ready_projection(&g);
    assert_eq!(judge_on(&mut g, &bad, &ready), Err(Some(reason)));
    assert_eq!(
        receive(&mut g, &bad),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(entry_of(&g, &bad), None, "not stored");
    assert_eq!(head_of(&g).0, 6);
    assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&g), (7, e.view().hash()), "the control");
}

/// AC5 step 2: a wrong `m`, or a signer count other than `r_eff` — one
/// support, or (Story 7.7 AC3, DEC-347) every member's, each with its own valid
/// aggregate — is `EvidenceSubgroup`.
#[test]
fn a_wrong_subgroup_is_refused() {
    refused_evidence_case(4, ValidationReason::EvidenceSubgroup, |ev| ev.m += 1);
    let (d, _, members) = evidence_by(4);
    let hash = d.view().hash();
    refused_evidence_case(4, ValidationReason::EvidenceSubgroup, |ev| {
        ev.bitmap = std::vec![0b01];
        ev.aggregate = aggregate_by(&members[..1], 4, 6, &hash);
    });
    // Proposer 2's subgroup has a spare member (`m = 3`, `r_eff = 2`): all
    // three sign.
    let (d, _, members) = evidence_by(2);
    let hash = d.view().hash();
    assert_eq!(members.len(), 3, "m = 3, r_eff = 2");
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    refused_evidence_case(2, ValidationReason::EvidenceSubgroup, |ev| {
        ev.bitmap = std::vec![0b111];
        ev.aggregate = aggregate_by(&members, 2, 6, &hash);
    });
    assert_eq!(
        counted(&AGGREGATE_VERIFICATIONS) - verified,
        1,
        "a padded evidence is refused before its aggregate (only the control verifies)"
    );
}

/// AC5 step 4: `supporter_vote_sum` one above or below `B_k − cv(d)` is
/// `EvidenceVoteSum`, before any aggregate verification.
#[test]
fn a_wrong_vote_sum_is_refused() {
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    refused_evidence_case(4, ValidationReason::EvidenceVoteSum, |ev| {
        ev.supporter_vote_sum += 1
    });
    refused_evidence_case(4, ValidationReason::EvidenceVoteSum, |ev| {
        ev.supporter_vote_sum -= 1
    });
    assert_eq!(
        counted(&AGGREGATE_VERIFICATIONS) - verified,
        2,
        "only the two controls are verified"
    );
}

/// AC5 step 4: proposer 2's late list (`u`, then nodes 5 and 0, DEC-344)
/// dropped, extended, reordered, or with a wrong value at the tip is
/// `EvidenceLateList`.
#[test]
fn a_wrong_late_list_is_refused() {
    let (_, e, _) = evidence_by(2);
    assert_eq!(evidence_of(&e, 2).late.len(), 3, "three late entries");
    let late = ValidationReason::EvidenceLateList;
    refused_evidence_case(2, late, |ev| {
        ev.late.pop();
    });
    refused_evidence_case(2, late, |ev| ev.late.push((4, 0)));
    refused_evidence_case(2, late, |ev| ev.late.swap(0, 1));
    refused_evidence_case(2, late, |ev| ev.late[0].1 += 1);
    // Review: the right count, one listed id wrong — beyond the roster
    // (99), or a registered node that is not late at `p − 1` (the proposer
    // 2, nodes 3 and 4; `u` = 1 is listed now, Story 7.7).
    for id in [99, 3, 2, 4] {
        refused_evidence_case(2, late, |ev| ev.late[1].0 = id);
    }
    // Story 7.7 (DEC-344): `u` is the list's first entry; the pre-7.7 form,
    // the same list without it, is short by one.
    let (_, d, _) = evidence_observer(2);
    let u = d.view().first_voted_node();
    assert_eq!(evidence_of(&e, 2).late[0].0, u, "u first");
    refused_evidence_case(2, late, |ev| {
        ev.late.remove(0);
    });
}

/// AC5 step 5: a corrupted aggregate byte (the framing kept) is
/// `EvidenceAggregate`. Under BLS a `count` other than the population
/// also ends there; under Schnorr the framing refuses it at Tier 1, before
/// any verification. AC13.4: under Schnorr the keys enter in rank order,
/// so an aggregate over the signers in swapped order does not verify (a
/// BLS aggregate is order-free).
#[test]
fn a_wrong_aggregate_is_refused() {
    refused_evidence_case(4, ValidationReason::EvidenceAggregate, |ev| {
        let last = ev.aggregate.len() - 1;
        ev.aggregate[last] ^= 1;
    });
    #[cfg(not(feature = "schnorr"))]
    refused_evidence_case(4, ValidationReason::EvidenceAggregate, |ev| {
        ev.aggregate[1] = ev.aggregate[1].wrapping_add(1)
    });
    #[cfg(feature = "schnorr")]
    {
        let (mut g, _, e) = evidence_observer(4);
        let bad = evidence_with(&e, 2, |ev| {
            ev.aggregate[1] = ev.aggregate[1].wrapping_add(1)
        });
        let verified = counted(&AGGREGATE_VERIFICATIONS);
        assert_eq!(
            receive(&mut g, &bad),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
        );
        assert_eq!(counted(&AGGREGATE_VERIFICATIONS), verified, "Tier 1");
        assert_eq!(head_of(&g).0, 6);

        let (d, e, members) = evidence_by(4);
        assert_eq!(evidence_of(&e, 2).bitmap, [0b011], "ranks 0 and 1");
        let hash = d.view().hash();
        refused_evidence_case(4, ValidationReason::EvidenceAggregate, |ev| {
            ev.aggregate = aggregate_by(&[members[1], members[0]], 4, 6, &hash)
        });
    }
}

/// The other valid evidence of proposer 2's deviation: ranks 0 and 2 of
/// `m = 3` marked instead of 0 and 1 (FR27 accepts any `n ≥ r_eff`).
fn alternative_evidence(d: &Block, e: &Block, members: &[u32]) -> Block {
    let hash = d.view().hash();
    evidence_with(e, 2, |ev| {
        assert_eq!(ev.bitmap, [0b011]);
        ev.bitmap = std::vec![0b101];
        ev.aggregate = aggregate_by(&[members[0], members[2]], 2, 6, &hash);
    })
}

/// A block by the top on `e_alt` (I-10, Story 8.2), which a node holding
/// `d`, `e_alt` builds (any deviation and its evidence). Nodes 1 and 5 held
/// the chain's votes (1 000 each at #5) until the evidence, whose late list
/// resets them (Story 7.7, DEC-344), so `x8` is worth 0: it lengthens the
/// branch, nothing more.
fn child_of_alternative(d: &Block, e_alt: &Block) -> Block {
    let (mut g, _, _) = support_chain(2);
    for block in [d, e_alt] {
        assert_eq!(
            receive(&mut g, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(head_of(&g), (7, e_alt.view().hash()));
    let top = g.vote_engine.top_creator().expect("a top");
    let x8 = normal_after(&g, e_alt, top, 81);
    assert_eq!(x8.view().consumed_votes(), 0, "worth nothing");
    x8
}

/// Two blocks on `e_alt` that make its branch outrank the active one by
/// value, not by a hash-dependent tie-break: the evidence leaves every vote
/// at 0 (its late list resets nodes 1, 5 and 0, Story 7.7), so `x8` (by the
/// top, I-10) votes for node 4, and `x9` (node 4, then the top) is worth
/// `I(1000)`.
fn valued_children_of_alternative(d: &Block, e_alt: &Block) -> (Block, Block) {
    let (mut g, _, _) = support_chain(2);
    for block in [d, e_alt] {
        assert_eq!(
            receive(&mut g, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let x8 = by_top(
        &g,
        &tx_block(8, e_alt.view().hash(), 0, votes_for(8, 4, 1, 81)),
    );
    assert_eq!(receive(&mut g, &x8), ReceiveBlockOutcome::AcceptedSilently);
    let x9 = real_on(
        &g,
        &tx_block(9, x8.view().hash(), 0, votes_for(9, 3, 1, 82)),
        4,
        key_of(4),
    );
    assert!(x9.view().consumed_votes() > 0, "x9 carries value");
    (x8, x9)
}

/// Stories 6.12, 8.7 (FR70, DEC-503) — a second valid evidence of one
/// deviation is a twin: `e` and `e'` are the proposer's two children of `d`
/// (FR16 admits only its blocks above `d`). There is no hold: FR21 decides,
/// and the twin branch, extended by `x8` and `x9`, outranks the evidence
/// adopted first under every scheme, so the node switches to it; the
/// switch's replay judges `e'` (one aggregate verification), and the values
/// are exact. An honest proposer never builds it (`holds_own_evidence`).
#[test]
fn a_second_evidence_of_one_deviation_is_a_twin_fr21_decides() {
    let (d, e, members) = evidence_by(2);
    let e_alt = alternative_evidence(&d, &e, &members);
    let (x8, x9) = valued_children_of_alternative(&d, &e_alt);
    let (mut g, _, built) = evidence_observer(2);
    assert_eq!(built.serialized_bytes(), e.serialized_bytes());
    assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    for block in [&e_alt, &x8, &x9] {
        assert_eq!(
            receive(&mut g, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(head_of(&g), (9, x9.view().hash()), "FR21 switched");
    assert_eq!(
        entry_of(&g, &e).map(|entry| entry.0),
        Some(BlockStatus::Connected)
    );
    assert_eq!(
        entry_of(&g, &e_alt).map(|entry| entry.0),
        Some(BlockStatus::Active)
    );
    assert_eq!(
        counted(&AGGREGATE_VERIFICATIONS) - verified,
        1,
        "e' judged once, on the switch"
    );
    assert_eq!(g.active_branch_value, window_value(&g));
}

/// AC5 / AC6 / AC9 / AC4 — a switch over evidence on both branches, an
/// honest fork (Story 6.12): the active `d2, e2` (proposer 2) and the
/// heavier `d4, e4, x8` (proposer 4's deviation at the same #6, another
/// creator). The walk undoes `e2` and `d2` (exact inverses), applies `e4`
/// (verified once, the FR23 cross-check holds), and every value is exact.
#[test]
fn a_switch_judges_the_evidence_of_the_new_branch() {
    let (d4, e4, _) = evidence_by(4);
    let x8 = child_of_alternative(&d4, &e4);
    let (mut g, d2, e2) = evidence_observer(2);
    assert_eq!(receive(&mut g, &e2), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&g), (7, e2.view().hash()));
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    for block in [&d4, &e4, &x8] {
        assert_eq!(
            receive(&mut g, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(head_of(&g), (8, x8.view().hash()), "switched");
    assert!(entry_of(&g, &e4).expect("held").1);
    assert!(!entry_of(&g, &e2).expect("held").1);
    assert!(!entry_of(&g, &d2).expect("held").1);
    assert_eq!(
        counted(&AGGREGATE_VERIFICATIONS) - verified,
        1,
        "e4 once, on the walk"
    );
    assert!(entry_of(&g, &e4).expect("held").2);
    assert_eq!(g.active_open_run, NO_OPEN_RUN);
    assert_eq!(g.active_branch_value, window_value(&g));
}

/// AC6 — a switch to an evidence block that lies below the old head's
/// sequence: the active `x6..x8` (the top's blocks, worth less than the
/// evidence's claim) gives way to node 4's `d@6, e@7`, judged on the walk
/// with the engine at `d` below the old head #8. (The window is not full on
/// this fixture, so the counter's tail is #0 and the correction range is
/// empty.) (Story 9.2: the DEC-484 seam is retired. The old branch was node
/// 2's deviation and two run blocks above it, worth nothing; a run block
/// above `d` is valid only where its position owes a replay, so only on a
/// chain past `W` — where FR21 admits no tip below the head (DEC-205,
/// `is_admissible`). The test stays in the growth phase, the old branch the
/// top's blocks, lighter by value.)
#[test]
fn a_switch_to_an_evidence_below_the_old_head() {
    let (d, e, _) = evidence_by(4);
    let (mut g, _, blocks) = support_chain(3);
    let mut old: std::vec::Vec<Block> = std::vec::Vec::new();
    let mut prev = blocks[5].view().hash();
    for seq in 6..=8u32 {
        // The top votes for itself (wiped): no node gains a credit.
        let top = g.vote_engine.top_creator().expect("a top");
        let x = by_top(
            &g,
            &tx_block(seq, prev, 0, votes_to(seq, top, 1, 60 + u64::from(seq))),
        );
        assert_eq!(receive(&mut g, &x), ReceiveBlockOutcome::AcceptedSilently);
        prev = x.view().hash();
        old.push(x);
    }
    assert!(
        old.iter().map(v).sum::<u64>() < block_value::<16>(&e.view()),
        "the old branch is lighter by value"
    );
    assert_eq!(head_of(&g), (8, prev));
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    for block in [&d, &e] {
        assert_eq!(
            receive(&mut g, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(
        head_of(&g),
        (7, e.view().hash()),
        "the lighter-by-length branch"
    );
    assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1);
    assert_eq!(g.active_open_run, NO_OPEN_RUN);
    assert_eq!(g.active_branch_value, window_value(&g));
}

/// AC6 / AC9 / AC4 — an aborted switch over a junk claim: `other`'s
/// deviation with an evidence claiming `u64::MAX` (worth
/// `value_cap::<16>()`) outweighs the active branch of `active` (its `d`
/// and evidence). The walk undoes the active blocks, refuses the junk at
/// its Tier 3 (the vote sum, before any aggregate verification), restores,
/// and deletes it. The restore verifies nothing again — no aggregate, and
/// of the transaction signatures only the new branch's `d` — and every
/// value is as before. (The open-run case, `d` and its replays active, is
/// [`an_aborted_switch_restores_an_open_run`], on real chain-config drops.)
fn junk_switch_case(active: u32, other: u32) {
    let (d_other, e_other, _) = evidence_by(other);
    let junk = evidence_with(&e_other, 2, |ev| ev.supporter_vote_sum = u64::MAX);
    assert_eq!(block_value::<16>(&junk.view()), value_cap::<16>());
    let (mut g, _, top) = evidence_observer(active);
    assert_eq!(receive(&mut g, &top), ReceiveBlockOutcome::AcceptedSilently);
    let head = head_of(&g);
    assert_eq!(head, (7, top.view().hash()));
    assert_eq!(g.active_open_run, NO_OPEN_RUN);
    assert_eq!(
        receive(&mut g, &d_other),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&g), head, "d_other alone is lighter");
    let other_idx = g
        .blocks
        .find(6, &d_other.view().hash())
        .expect("a side block");
    let values = (
        g.active_branch_value,
        g.chain_heads.branch_value_of(other_idx),
    );
    assert_eq!(values.0, window_value(&g));
    let (aggregates, signatures) = (
        counted(&AGGREGATE_VERIFICATIONS),
        counted(&TX_SIGNATURE_VERIFICATIONS),
    );
    assert_eq!(
        receive(&mut g, &junk),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(entry_of(&g, &junk), None, "deleted by the walk");
    assert_eq!(head_of(&g), head, "restored");
    assert_eq!(g.active_open_run, NO_OPEN_RUN, "the exact inverse");
    assert_eq!(counted(&AGGREGATE_VERIFICATIONS), aggregates);
    let other_txs = d_other.view().transactions().expect("txs").iter().count() as u32;
    assert_eq!(
        counted(&TX_SIGNATURE_VERIFICATIONS) - signatures,
        other_txs,
        "only d_other's, forward"
    );
    assert_eq!(
        (
            g.active_branch_value,
            g.chain_heads.branch_value_of(other_idx)
        ),
        values
    );
    assert_eq!(g.active_branch_value, window_value(&g));
    let (_, active, accepted, _) = entry_of(&g, &top).expect("held");
    assert!(active && accepted);
}

#[test]
fn an_aborted_switch_restores_without_judging_again() {
    junk_switch_case(4, 5);
}

/// The number of signers an evidence block's bitmap marks.
fn signers_of(e: &Block) -> usize {
    let payload = e.view().payload();
    let m = usize::from(payload[APPROVAL_M_OFFSET]);
    payload[APPROVAL_PREFIX_SIZE..APPROVAL_PREFIX_SIZE + m.div_ceil(8)]
        .iter()
        .map(|byte| byte.count_ones() as usize)
        .sum()
}

/// [`junk_switch_case`] with the run left open: node #0's `d` at #23 on
/// [`config_run_chain`] and its replays #24..=#26 of the chain-config
/// #8..=#10 are the active branch (worth node #0's snapshot), node 4's
/// `d_other` and its replays a lighter side branch (worth 0), and the junk
/// node 4's evidence at #27 over them. The restore leaves the open run at
/// #23 as before. (Story 9.2: re-homed on real chain-config drops — node #0
/// is the active proposer, the only non-top holding votes at #22; the
/// DEC-484 seam is retired.)
#[test]
fn an_aborted_switch_restores_an_open_run() {
    roomy(|| {
        let (_, _, d_other, other_replays, e_other) = config_run_evidence(4);
        let junk = evidence_with(&e_other, signers_of(&e_other), |ev| {
            ev.supporter_vote_sum = u64::MAX
        });
        assert_eq!(block_value::<16>(&junk.view()), value_cap::<16>());
        let (g, mut l, blocks) = config_run_chain(1);
        // Node #0's vote for node 5, as `d_other`'s for node 4 (the seam
        // world's pair): on the kept chain the re-added copy of `d_other`'s
        // transaction conflicts with `d`'s.
        let prev = blocks[22].view().hash();
        let d = deviation_on(
            &g,
            &tx_block(CONFIG_RUN_P, prev, 0, votes_by(CONFIG_RUN_P, 0, 5, 1, 1)),
            0,
        );
        assert!(v(&d_other) < v(&d), "precondition: lighter by value");
        let replays = run_replays_by(0, &d);
        for block in core::iter::once(&d).chain(&replays) {
            assert_eq!(
                receive(&mut l, block),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        let top = replays.last().expect("the run's head");
        let head = head_of(&l);
        assert_eq!(head, (CONFIG_RUN_P + 3, top.view().hash()));
        assert_eq!(l.active_open_run, CONFIG_RUN_P);
        for block in core::iter::once(&d_other).chain(&other_replays) {
            assert_eq!(
                receive(&mut l, block),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        assert_eq!(head_of(&l), head, "d_other's branch alone is lighter");
        let other_idx = slot(&l, other_replays.last().expect("its tip"));
        let values = (
            l.active_branch_value,
            l.chain_heads.branch_value_of(other_idx),
        );
        assert_eq!(values.0, window_value(&l));
        let (aggregates, signatures) = (
            counted(&AGGREGATE_VERIFICATIONS),
            counted(&TX_SIGNATURE_VERIFICATIONS),
        );
        assert_eq!(
            receive(&mut l, &junk),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(entry_of(&l, &junk), None, "deleted by the walk");
        assert_eq!(head_of(&l), head, "restored");
        assert_eq!(l.active_open_run, CONFIG_RUN_P, "the exact inverse");
        assert_eq!(counted(&AGGREGATE_VERIFICATIONS), aggregates);
        let other_txs = d_other.view().transactions().expect("txs").iter().count() as u32;
        assert_eq!(
            counted(&TX_SIGNATURE_VERIFICATIONS) - signatures,
            other_txs,
            "only d_other's, forward"
        );
        assert_eq!(
            (
                l.active_branch_value,
                l.chain_heads.branch_value_of(other_idx)
            ),
            values
        );
        assert_eq!(l.active_branch_value, window_value(&l));
        let (_, active, accepted, _) = entry_of(&l, top).expect("held");
        assert!(active && accepted);
    });
}

/// AC6: a local fault in the step (`d`'s header unreadable from its first
/// read, the run rules') leaves the direct extension Stored, unmarked and
/// off the chain; once the read works, a later admission's continuation
/// judges it as a stored child of the head and accepts it.
#[test]
fn a_local_fault_leaves_the_evidence_unjudged() {
    let (_, e, _) = evidence_by(4);
    let (mut g, mut l, blocks) = support_chain_on(3, failing_storage(3), 16, |_| {});
    let d = deviation_after(&g, &blocks[5], 4, 1);
    assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    let d_idx = l.active_chain_head_idx;
    l.storage.failing_slot = d_idx;
    assert_eq!(receive(&mut l, &e), ReceiveBlockOutcome::AcceptedSilently);
    let (status, _, accepted, _) = entry_of(&l, &e).expect("held");
    assert_eq!(status, BlockStatus::Stored);
    assert!(!accepted, "never marked on a local fault");
    assert_eq!(head_of(&l), (6, d.view().hash()));
    l.storage.failing_slot = NONE_REF;
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    let sibling = normal_after(&g, &blocks[5], 2, 91);
    assert_eq!(
        receive(&mut l, &sibling),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&l), (7, e.view().hash()), "the stored child");
    assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1);
    assert!(entry_of(&l, &e).expect("held").2);
    // Story 12.4 (DEC-420): stored on `Extension::Local`, the evidence is
    // written clear and stays clear after the continuation accepts it.
    assert!(!slot_flag(&l, &e), "no verdict at the write");
}

/// AC5 step 1 / AC6 (review): the evidence check's own read of `d`'s
/// header fails — the run rules' read before it succeeds — so the check
/// gives no verdict: the evidence is held Stored, unmarked, off the chain,
/// and nothing is verified.
#[test]
fn an_unreadable_deviation_header_in_the_evidence_check_is_local() {
    let (_, e, _) = evidence_by(4);
    let (mut g, mut l, blocks) = support_chain_on(3, failing_storage(3), 16, |_| {});
    let d = deviation_after(&g, &blocks[5], 4, 1);
    assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
    l.storage.failing_slot = l.active_chain_head_idx;
    l.storage.reads_left.set(1);
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    assert_eq!(receive(&mut l, &e), ReceiveBlockOutcome::AcceptedSilently);
    assert!(
        l.storage.attempts.get() >= 2,
        "the run rules read d, then the check"
    );
    let (status, on_chain, accepted, _) = entry_of(&l, &e).expect("held");
    assert!(status == BlockStatus::Stored && !on_chain && !accepted);
    assert_eq!(counted(&AGGREGATE_VERIFICATIONS), verified);
    assert_eq!(head_of(&l), (6, d.view().hash()));
}

/// AC6: after a restart (FR59) the genesis-anchored pass judges the
/// evidence again — one verification — and accepts it. On a joiner's store
/// (Story 12.4: slot flags clear); a flagged evidence is not judged again
/// (`slot_flag::a_restart_verifies_no_signature_of_a_flagged_block`).
#[test]
fn a_restart_judges_the_evidence_again() {
    let (mut g, _, e) = evidence_observer(4);
    assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
    clear_slot_flags(&mut g.storage);
    let mut restarted = local_node(0, g.storage);
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    let (outcome, _) = restarted.initialize_from_storage(500);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert_eq!(head_of(&restarted), (7, e.view().hash()));
    assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1, "re-judged");
    assert!(entry_of(&restarted, &e).expect("held").2);
    assert_eq!(restarted.active_open_run, NO_OPEN_RUN);
}

// -- AC7: the FR3 pass --

/// AC7: a genesis-anchored pass checks the evidence exactly: a restart
/// over storage holding an evidence with a wrong vote sum refuses it
/// (FR5) and goes Ready on `d`.
#[test]
fn a_genesis_anchored_pass_refuses_an_invalid_evidence() {
    let (mut g, d, e) = evidence_observer(4);
    let junk = evidence_with(&e, 2, |ev| ev.supporter_vote_sum += 1);
    let idx = g.blocks.next_free_index().expect("a free slot");
    g.storage.save_block(idx, &junk, false).ok().expect("save");
    let mut restarted = local_node(0, g.storage);
    restarted.initialize_from_storage(500);
    assert!(restarted.is_ready());
    assert_eq!(head_of(&restarted), (6, d.view().hash()));
    assert_eq!(entry_of(&restarted, &junk), None, "deleted by FR5");
}

/// AC7 (D5) unit-level on Story 6.4's chain (`W = 16 > p`): in a
/// window-anchored pass the window at `p − 1` never lies in the segment,
/// so a junk claim is trusted; a genesis-anchored pass checks it exactly.
#[test]
fn a_window_anchored_pass_trusts_an_evidence_without_its_window() {
    let (mut g, _, e) = evidence_observer(4);
    let junk = evidence_with(&e, 2, |ev| ev.supporter_vote_sum += 1);
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    assert_eq!(
        judge_on(&mut g, &junk, &window_anchored(0)),
        Ok(()),
        "trusted"
    );
    assert_eq!(
        counted(&AGGREGATE_VERIFICATIONS),
        verified,
        "nothing verified"
    );
    let genesis = Projection {
        counter_tail: u32::MAX,
        ..Projection::COMPLETE
    };
    assert_eq!(
        judge_on(&mut g, &junk, &genesis),
        Err(Some(ValidationReason::EvidenceVoteSum))
    );
    assert_eq!(judge_on(&mut g, &e, &genesis), Ok(()));
    assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1);
}

/// Story 6.4's chain on `W = 8` (`H = 4`), with the clean blocks `x6`
/// (node 1) and `x7` (node 5), each by the top of its parent (I-10, Story
/// 8.2) and one credit for node 2, so `u = 2` at #7, and node 5's balance
/// deviation `d@8` (listing node 2; it drops #0, node #0's seed source, as
/// its replay): the window at `p − 1` is `[0, 7]`, so `p − W = 0`, and
/// `A' = {0, 1, 3, 4}` (`m = 4`, `r_eff = 3`).
/// Returns node #0 at `d` and node 5's evidence (built, never admitted: its
/// own drop of #1 would need a chain-config replay).
fn w8_evidence() -> (SupportChain, Block) {
    let (g, e, _) = w8_chain();
    (g, e)
}

/// [`w8_evidence`] with the blocks above `a5` that `g` holds — `x6`, `x7`,
/// `d` — for a second observer of the same chain.
fn w8_chain() -> (SupportChain, Block, [Block; 3]) {
    w8_chain_with(|_| {})
}

/// [`w8_chain`] on the configuration `extra` adds to the `W = 8` one.
fn w8_chain_with(
    extra: impl FnOnce(&mut ChainConfigPayloadBuilder),
) -> (SupportChain, Block, [Block; 3]) {
    let (mut g, mut l, blocks) = support_chain_on(5, local_storage(5), 8, extra);
    let x6 = top_credits(&g, &blocks[5], &[2], 61);
    for node in [&mut g, &mut l] {
        assert_eq!(receive(node, &x6), ReceiveBlockOutcome::AcceptedSilently);
    }
    let x7 = top_credits(&g, &x6, &[2], 62);
    for node in [&mut g, &mut l] {
        assert_eq!(receive(node, &x7), ReceiveBlockOutcome::AcceptedSilently);
    }
    let top = g.vote_engine.top_creator().expect("a top");
    let snapshot = |n| vote_snapshot(g.vote_engine.accumulated_vote_of(n));
    let template = balance_snapshot(&g, 8, x7.view().hash());
    let d = reheader(&template, 5, snapshot(5), top, snapshot(top), key_of(5));
    for node in [&mut g, &mut l] {
        assert_eq!(receive(node, &d), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(head_of(node), (8, d.view().hash()));
    }
    let d_idx = l.active_chain_head_idx;
    accumulate(&mut l, &d, d_idx, 3);
    let e = l.build_evidence_block(d_idx).expect("evidence");
    (g, e, [x6, x7, d])
}

/// Review (D5) — the window condition is judged before `d` is resolved:
/// an evidence whose `d` the pass cannot resolve (here above the tip) is
/// trusted under `p − W < a`, and a local fault only in the exact zone.
#[test]
fn the_window_condition_is_judged_before_d() {
    let (mut g, e) = w8_evidence();
    let unresolvable = evidence_with(&e, 3, |ev| ev.deviation_sequence = 100);
    assert_eq!(
        judge_on(&mut g, &unresolvable, &window_anchored(200)),
        Ok(())
    );
    assert_eq!(
        judge_on(&mut g, &unresolvable, &window_anchored(0)),
        Err(None),
        "the exact zone"
    );
}

/// AC7 (D5) — the exact zone of a window-anchored pass. Nodes from #2 on
/// count as registered inside the segment; #0 (seed source #0) and #1
/// (seed source #2) are vote-seeded through their sources, below `p`. With
/// `p − W = a` the evidence is then checked exactly (the real one
/// verifies, a junk claim is refused); trusted when each condition fails
/// alone: `p − W = a − 1`, the roster unknown, node #0's source below
/// `vote_seed_from`. Node 2 judged by its source, which is `d` itself (its
/// balance lists node 2), would count as seeded at `p` only — but the base
/// projection's `vote_seed_from` is 0 ≤ `p − W`, so FR50's window bound makes
/// it exact anyway (Story 7.6 D5, DEC-388).
#[test]
fn a_window_anchored_pass_checks_its_exact_zone() {
    let (mut g, e) = w8_evidence();
    let junk = evidence_with(&e, 3, |ev| ev.supporter_vote_sum += 1);
    let junk_aggregate = evidence_with(&e, 3, |ev| {
        let last = ev.aggregate.len() - 1;
        ev.aggregate[last] ^= 1;
    });
    let base = || Projection {
        first_segment_registration: 2,
        ..window_anchored(0)
    };
    let exact = base();
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    assert_eq!(judge_on(&mut g, &e, &exact), Ok(()));
    assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1, "exact");
    assert_eq!(
        judge_on(&mut g, &junk, &exact),
        Err(Some(ValidationReason::EvidenceVoteSum)),
        "every node seeded below p: exact"
    );
    // Story 7.9 (DEC-396): without its window or roster the content is
    // trusted and nothing is verified (a junk aggregate passes); with only a
    // vote unknown the vote projection is trusted (a junk sum passes) and the
    // aggregate still verified.
    for (projection, block, why) in [
        (
            Projection {
                anchor: 1,
                ..base()
            },
            &junk_aggregate,
            "p − W = a − 1",
        ),
        (
            Projection {
                roster_bounded: false,
                ..base()
            },
            &junk_aggregate,
            "the roster unknown",
        ),
        (
            Projection {
                vote_seed_from: 1,
                ..base()
            },
            &junk,
            "node #0 not vote-seeded",
        ),
    ] {
        let verified = counted(&AGGREGATE_VERIFICATIONS);
        assert_eq!(judge_on(&mut g, block, &projection), Ok(()), "{why}");
        let expected = u32::from(projection.anchor == 0 && projection.roster_bounded);
        assert_eq!(
            counted(&AGGREGATE_VERIFICATIONS) - verified,
            expected,
            "{why}: aggregate verifications"
        );
    }
    // Story 7.6 D5 (DEC-388): node 2's seed source is `d` itself (its pointer
    // at `p`), but here `p − W ≥ vote_seed_from`, so FR50 gave it a seed
    // event in `[p − W, p − 1]` and the check stays exact.
    let pointer_at_p = Projection {
        first_segment_registration: 3,
        ..base()
    };
    assert_eq!(
        judge_on(&mut g, &junk, &pointer_at_p),
        Err(Some(ValidationReason::EvidenceVoteSum)),
        "node 2's pointer at `p`, `p − W ≥ vote_seed_from` (the fixture's `a + H`): exact"
    );
}

// -- Story 7.9: the vote-independent half in a window-anchored pass (DEC-396, DEC-397) --

/// The vote-trusted zone on the w8 chain, as a synthetic projection: the
/// window at `p − 1` lies in the segment (`p − W = a = 0`) and the roster is
/// known, but node #0's vote is not seeded (its source #0 lies below
/// `vote_seed_from`); nodes from #2 on count as registered inside the
/// segment, node #1 is seeded through #2. No real pass builds it (from
/// `a = 0` a pass is genesis-anchored, and `vote_seed_from` would be
/// `a + H = 4`); it isolates the predicate the check reads.
fn vote_trusted() -> Projection {
    Projection {
        first_segment_registration: 2,
        vote_seed_from: 1,
        ..window_anchored(0)
    }
}

/// No node's vote known at all (no segment registration, every source
/// below `vote_seed_from`), the window and the roster still in hand: a
/// synthetic projection, like [`vote_trusted`].
fn no_vote_known() -> Projection {
    Projection {
        first_segment_registration: u32::MAX,
        vote_seed_from: 100,
        ..window_anchored(0)
    }
}

/// AC1 / AC6.1 (DEC-396) — in the vote-trusted zone the subgroup, the
/// signers and the aggregate are judged exactly: the real evidence passes
/// with one aggregate verification, a junk aggregate or subgroup is refused.
/// The vote projection is trusted: a junk `supporter_vote_sum` passes, its
/// aggregate verified (the residual DEC-396 records).
#[test]
fn a_vote_trusted_evidence_checks_its_subgroup_and_aggregate() {
    let (mut g, e) = w8_evidence();
    let projection = vote_trusted();
    assert!(
        !(0..=5).all(|n| g.vote_known_at(n, 8, Some(8), &projection)),
        "precondition: a vote unknown at `p − 1`"
    );
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    assert_eq!(judge_on(&mut g, &e, &projection), Ok(()));
    assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1, "verified");

    let junk_aggregate = evidence_with(&e, 3, |ev| {
        let last = ev.aggregate.len() - 1;
        ev.aggregate[last] ^= 1;
    });
    assert_eq!(
        judge_on(&mut g, &junk_aggregate, &projection),
        Err(Some(ValidationReason::EvidenceAggregate))
    );
    let wrong_m = evidence_with(&e, 3, |ev| ev.m += 1);
    assert_eq!(
        judge_on(&mut g, &wrong_m, &projection),
        Err(Some(ValidationReason::EvidenceSubgroup))
    );
    // Ranks 0, 1 and 4 of `m = 4`: a bitmap bit at or beyond `m`, which
    // Tier 1 refuses from the bytes; the check, which names no member at
    // rank 4, refuses it too. (Subgroup membership itself shows through the
    // aggregate: signers taken from a wrong `A'` would not verify.)
    let off_subgroup = evidence_with(&e, 3, |ev| ev.bitmap = std::vec![0b1_0011]);
    assert_eq!(
        judge_on(&mut g, &off_subgroup, &projection),
        Err(Some(ValidationReason::EvidenceSubgroup))
    );

    let junk_sum = evidence_with(&e, 3, |ev| ev.supporter_vote_sum += 1);
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    assert_eq!(judge_on(&mut g, &junk_sum, &projection), Ok(()), "trusted");
    assert_eq!(
        counted(&AGGREGATE_VERIFICATIONS) - verified,
        1,
        "the sum trusted, the aggregate verified"
    );
}

/// AC3 / AC6.2 (DEC-397) — where the vote projection is trusted, each late
/// entry the pass can judge still is: a junk value of a node whose vote the
/// pass knows at the tip is refused, the same value of an unknown node is
/// trusted, and a listed id above the watermark is refused either way.
#[test]
fn a_vote_trusted_evidence_checks_the_late_values_it_knows() {
    let (mut g, e) = w8_evidence();
    let late = evidence_of(&e, 3).late;
    let known = late
        .iter()
        .position(|&(id, _)| id != 0)
        .expect("a listed node other than #0");
    let id = late[known].0;
    assert!(
        !(0..=5).all(|n| g.vote_known_at(n, 8, Some(8), &vote_trusted())),
        "precondition: a vote unknown at `p − 1`"
    );
    assert!(g.vote_seeded(id, &vote_trusted()), "precondition: known");
    assert!(
        !g.vote_seeded(id, &no_vote_known()),
        "precondition: unknown"
    );

    let junk_value = evidence_with(&e, 3, |ev| ev.late[known].1 += 1);
    assert_eq!(
        judge_on(&mut g, &junk_value, &vote_trusted()),
        Err(Some(ValidationReason::EvidenceLateList))
    );
    assert_eq!(
        judge_on(&mut g, &junk_value, &no_vote_known()),
        Ok(()),
        "an unknown node's value is trusted"
    );
    let beyond = evidence_with(&e, 3, |ev| ev.late[known].0 = 99);
    for projection in [vote_trusted(), no_vote_known()] {
        assert_eq!(
            judge_on(&mut g, &beyond, &projection),
            Err(Some(ValidationReason::EvidenceLateList)),
            "an id above the watermark"
        );
    }
    assert_eq!(
        judge_on(&mut g, &e, &no_vote_known()),
        Ok(()),
        "the control"
    );
}

/// DEC-514 / DEC-536 (Story 9.2 review) — the late-node list names nodes
/// ranked at `p − 1`, so its id range is the watermark there, not at the
/// evidence's parent. Node #1's `d` at #28 on [`watermark_world`] registers
/// node #6, and its evidence at #29 follows. A judge whose head is `d` knows
/// nodes 0..=6, but only 0..=5 at `p − 1`. In the vote-trusted zone (no vote
/// known, so no listed value is judged, DEC-397) a forged entry naming node
/// #6 is refused by the range alone. With the range at the parent it would be
/// accepted (mutant M7b). A fresh Ready judge refuses it at intake (exactly:
/// not late) and accepts the real evidence (the control).
#[test]
fn a_late_entry_registered_inside_d_names_no_node_at_p_minus_one() {
    roomy(|| {
        let (g, mut l, blocks) = watermark_world();
        let prev = blocks[27].view().hash();
        let reg = registration_tx(27, 0, 6, 0x36);
        let d = deviation_on(
            &g,
            &tx_block(28, prev, 0, |b| {
                b.add_registration(&reg).ok().expect("add registration");
            }),
            1,
        );
        assert!(matches!(
            receive(&mut l, &d),
            ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
        ));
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
        let (outcome, _) = l.on_tick(now);
        let e = created(&l, outcome);
        assert_eq!(e.view().sequence(), 29);

        let mut judge = peer_of(3, &blocks);
        assert!(matches!(
            receive(&mut judge, &d),
            ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
        ));
        assert_eq!(
            head_of(&judge),
            (28, d.view().hash()),
            "the judge stands at d"
        );
        assert_eq!(judge.node_info.max_known_node_id(), 6, "d's registration");
        assert_eq!(judge.watermark_below(28), Some(5), "the range at p − 1");

        let signers = signers_of(&e);
        let forged = evidence_with(&e, signers, |ev| ev.late.push((6, 0)));
        let trusted = no_vote_known();
        assert_eq!(judge_on(&mut judge, &e, &trusted), Ok(()), "the control");
        assert_eq!(
            judge_on(&mut judge, &forged, &trusted),
            Err(Some(ValidationReason::EvidenceLateList)),
            "node #6 names no node at p − 1"
        );
        // Exactly, on a fresh Ready judge at `d` (the scratch judgments above
        // leave `judge` out of it): the forged list is refused at intake and
        // not stored, the real evidence is accepted.
        let mut ready = peer_of(3, &blocks);
        assert!(matches!(
            receive(&mut ready, &d),
            ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
        ));
        assert!(ready.is_ready());
        assert_eq!(
            receive(&mut ready, &forged),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence),
            "exactly: node #6 is not late"
        );
        assert_eq!(entry_of(&ready, &forged), None, "not stored");
        assert_eq!(
            receive(&mut ready, &e),
            ReceiveBlockOutcome::AcceptedSilently,
            "the control, exact"
        );
    });
}

/// RD1 (DEC-398) — where a vote is unknown at `p − 1`, the late list's shape
/// is still judged, with no vote: the proposer is never listed, no id twice,
/// a deviation run's list opens with `u` and is not empty, and (P8) an id one
/// above the watermark names no node.
#[test]
fn a_vote_trusted_evidence_checks_its_late_list_shape() {
    let (mut g, e, [_, _, d]) = w8_chain();
    let late = evidence_of(&e, 3).late;
    let u = d.view().first_voted_node();
    assert_eq!(late[0].0, u, "precondition: u first");
    assert!(late.len() > 1, "precondition: a late node besides u");
    let last_node = g.node_info.max_known_node_id();
    let refused = Err(Some(ValidationReason::EvidenceLateList));
    for (block, why) in [
        (
            evidence_with(&e, 3, |ev| ev.late.push((5, 0))),
            "the proposer listed",
        ),
        (
            evidence_with(&e, 3, |ev| {
                let first = ev.late[0];
                ev.late.push(first);
            }),
            "an id twice",
        ),
        // Every node but the proposer ranks above it here (it created #7,
        // I-10, Story 8.2), so every other node is listed: without `u` the
        // list opens with another late node and breaks only the u-first rule
        // (no value is judged under `no_vote_known`).
        (
            evidence_with(&e, 3, |ev| {
                ev.late.remove(0);
            }),
            "u not first",
        ),
        (evidence_with(&e, 3, |ev| ev.late.clear()), "an empty list"),
        (
            evidence_with(&e, 3, |ev| ev.late.push((last_node + 1, 0))),
            "an id one above the watermark",
        ),
    ] {
        for projection in [vote_trusted(), no_vote_known()] {
            assert_eq!(judge_on(&mut g, &block, &projection), refused, "{why}");
        }
    }
    assert_eq!(
        judge_on(&mut g, &e, &no_vote_known()),
        Ok(()),
        "the control"
    );
}

/// RD1 (DEC-398) (d) — a late list longer than the room the configured block
/// size leaves beside the evidence's fixed part is refused without a vote.
/// The default limit is the build's block capacity, so no block could carry
/// such a list there; a limit one entry smaller makes the bound reachable.
/// In this six-node world a list past its room also repeats an id, so the
/// refusal here does not isolate the room rule (its mutants are equivalent in
/// the fixture world; story-7-9-review.mutation.log): it pins that such a
/// list is refused at all, and the room rule stands for networks with more
/// nodes than the room holds.
#[test]
fn a_vote_trusted_late_list_past_its_room_is_refused() {
    // One late entry below the build capacity: legal under every scheme, and
    // a list one entry past its room still fits a block.
    let limit = (MAX_BLOCK_SIZE - APPROVAL_LATE_ENTRY_SIZE) as u32;
    let (mut g, e, _) = w8_chain_with(|c| {
        c.add_literal(parameter::BLOCK_SIZE_LIMIT, &limit.to_le_bytes())
            .ok()
            .expect("a four-byte literal");
    });
    let ev = evidence_of(&e, 3);
    let room = (limit as usize - HEADER_SIZE).min(MAX_PAYLOAD_SIZE);
    let fits = crate::api::evidence::late_room(room, ev.m, 3).expect("room");
    let long = evidence_with(&e, 3, |ev| {
        while ev.late.len() <= fits {
            ev.late.push((0, 0));
        }
    });
    assert_eq!(
        judge_on(&mut g, &long, &vote_trusted()),
        Err(Some(ValidationReason::EvidenceLateList))
    );
    assert_eq!(judge_on(&mut g, &e, &vote_trusted()), Ok(()), "the control");
}

/// P7 (DEC-397 at the tip) — on the W8 chain whose deviation `d@8` is the
/// owed canonical balance replay (Story 9.3: every node's seed pointer is
/// `d` itself), under a synthetic projection with `p − W = a = 0` below
/// `vote_seed_from = 1` (DEC-388's window bound off): node 2's vote is
/// unknown at `p − 1` but known at the tip, where the engine stands and the
/// late values are judged. A junk value of node 2 is refused there; judged
/// at `p − 1` it would be trusted. (Before Story 9.3 the long W8 chain held
/// a balance block listing node 2 alone at `p = 13`, which DEC-517 / DEC-519
/// make invalid.)
#[test]
fn a_late_value_is_judged_at_the_tip_not_at_p_minus_one() {
    let (mut g, e) = w8_evidence();
    let projection = Projection {
        first_segment_registration: u32::MAX,
        vote_seed_from: 1,
        ..window_anchored(0)
    };
    assert!(
        !g.vote_known_at(2, 8, Some(8), &projection) && g.vote_seeded(2, &projection),
        "precondition: node 2 unknown at p − 1, known at the tip"
    );
    let late = evidence_of(&e, 3).late;
    let at = late
        .iter()
        .position(|&(id, _)| id == 2)
        .expect("precondition: node 2 is listed");
    let junk = evidence_with(&e, 3, |ev| ev.late[at].1 += 1);
    assert_eq!(
        judge_on(&mut g, &junk, &projection),
        Err(Some(ValidationReason::EvidenceLateList))
    );
    assert_eq!(judge_on(&mut g, &e, &projection), Ok(()), "the control");
}

/// AC6.7 — a failed read in the vote-trusted zone is the node's own fault:
/// no verdict, no aggregate verification. The failing slot #3 is first read
/// by the active-set walk over `[p − W, p − 1] = [0, 7]` (steps 1–2), before
/// the currency recount and walk.
#[test]
fn a_read_fault_in_the_vote_trusted_zone_is_local() {
    let (_, e, [x6, x7, d]) = w8_chain();
    let observer = || {
        let (_, mut o, _) = support_chain_on(3, failing_storage(3), 8, |_| {});
        for block in [&x6, &x7, &d] {
            assert_eq!(
                receive(&mut o, block),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        o
    };
    let mut o = observer();
    assert!(
        !(0..=5).all(|n| o.vote_known_at(n, 8, Some(8), &vote_trusted())),
        "precondition: a vote unknown at `p − 1`"
    );
    assert_eq!(judge_on(&mut o, &e, &vote_trusted()), Ok(()), "the control");
    let mut o = observer();
    o.storage.failing_slot = o
        .ancestor_at(o.active_chain_head_idx, 3)
        .ok()
        .flatten()
        .expect("#3 in the window");
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    assert_eq!(judge_on(&mut o, &e, &vote_trusted()), Err(None));
    assert!(o.storage.attempts.get() > 0, "the window read was hit");
    assert_eq!(counted(&AGGREGATE_VERIFICATIONS), verified);
}

/// Story 7.9's world: Story 6.4's chain on `W = 8` (`H = 4`) carried past
/// genesis as `support.rs`'s `long_support_chain` is, each block by the
/// top of its parent (I-10, Story 8.2) — `a6` (node 1), `a7` (node 5), `r8`
/// (node #0's canonical balance replay, every node), `r9` (node 3's
/// chain-config replay), `a10` (node 1), `a11` (node 2) — then `b12` by
/// node 1 and node 5's deviation `d@13`, a transaction block (#13 drops
/// `a5`, which owes nothing: a balance block there is invalid, DEC-519).
/// Every node's entries are its first seed (#0, #2) and `r8`. A segment from
/// `a = 5` puts `p − W = a`, and below `a + H = 9` no node has a vote seed
/// until the canonical replay #16. Returns `g` at `d`, node 5's evidence
/// `e@14` (three of `m = 4` signers), and the blocks `#0..=#13`.
fn w8_long_evidence() -> (SupportChain, Block, std::vec::Vec<Block>) {
    let (mut g, mut l, mut blocks, _) = w8_long_chain();
    let d = deviation_after(&g, blocks.last().expect("b12"), 5, 1300);
    for node in [&mut g, &mut l] {
        assert_eq!(receive(node, &d), ReceiveBlockOutcome::AcceptedSilently);
    }
    blocks.push(d);
    let d_idx = l.active_chain_head_idx;
    accumulate(&mut l, blocks.last().expect("d"), d_idx, 3);
    let e = l.build_evidence_block(d_idx).expect("evidence");
    assert_eq!(e.view().sequence(), 14);
    (g, e, blocks)
}

/// [`w8_long_evidence`]'s chain up to `b12` (node 1, the top at #11, one
/// credit each for nodes 4 and 2: node 4, with its liveness credit, is `u`
/// at #12 and node 2 ranks second, above the proposer node 5): `g`, node 5
/// (`l`), the blocks `#0..=#12`, and `y12`, node 1's twin of `b12` (one
/// credit for node 3 instead), built on the same state.
pub(super) fn w8_long_chain() -> (SupportChain, SupportChain, std::vec::Vec<Block>, Block) {
    let (mut g, mut l, base) = support_chain_on(5, local_storage(5), 8, |_| {});
    let tail = super::support::long_tail(&mut g, &base[5], |g, b| {
        assert_eq!(receive(g, b), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(receive(&mut l, b), ReceiveBlockOutcome::AcceptedSilently);
    });
    let mut blocks: std::vec::Vec<Block> = base.into_iter().chain(tail).collect();
    let a11 = blocks.last().expect("a11");
    let b12 = top_credits(&g, a11, &[4, 2], 1200);
    let y12 = top_credits(&g, a11, &[3], 1200);
    for node in [&mut g, &mut l] {
        assert_eq!(receive(node, &b12), ReceiveBlockOutcome::AcceptedSilently);
    }
    blocks.push(b12);
    (g, l, blocks, y12)
}

/// AC6.4 (the 7.6 code review's deferred item) — the pointer-based fallback
/// alone: on the W8 chain whose deviation `d@8` is the owed canonical
/// balance replay, every node's pointer is `d` itself (`p`), with `p − W <
/// vote_seed_from` (so DEC-388's clause, every vote known once `p − W ≥
/// vote_seed_from`, is off; a synthetic projection, `a = 0`,
/// `vote_seed_from = 1`). The vote projection is skipped (a junk sum
/// passes), the aggregate is judged (a junk one is refused). (Before Story
/// 9.3 one node's pointer alone lay at `p`, under a balance block listing
/// that node only — not canonical, DEC-517.)
#[test]
fn the_pointer_fallback_alone_still_judges_the_aggregate() {
    let (mut g, e) = w8_evidence();
    let projection = Projection {
        first_segment_registration: u32::MAX,
        vote_seed_from: 1,
        ..window_anchored(0)
    };
    let unknown: std::vec::Vec<u32> = (0..=5)
        .filter(|&n| !g.vote_known_at(n, 8, Some(8), &projection))
        .collect();
    assert_eq!(
        unknown,
        [0, 1, 2, 3, 4, 5],
        "precondition: every node, by its pointer at `p`"
    );
    let junk_sum = evidence_with(&e, 3, |ev| ev.supporter_vote_sum += 1);
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    assert_eq!(judge_on(&mut g, &junk_sum, &projection), Ok(()), "trusted");
    assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1, "verified");
    let junk_aggregate = evidence_with(&e, 3, |ev| {
        let last = ev.aggregate.len() - 1;
        ev.aggregate[last] ^= 1;
    });
    assert_eq!(
        judge_on(&mut g, &junk_aggregate, &projection),
        Err(Some(ValidationReason::EvidenceAggregate))
    );
    // With every node registered inside the segment every vote is known:
    // exact.
    let exact = Projection {
        first_segment_registration: 0,
        ..projection
    };
    assert_eq!(
        judge_on(&mut g, &junk_sum, &exact),
        Err(Some(ValidationReason::EvidenceVoteSum))
    );
}

/// [`w8_long_evidence`]'s `g` carried to #16, each block by the top of its
/// parent (I-10, Story 8.2): `e`, `b15` (node #0, a clean slot, one credit
/// for node 4) and `r16` (node 3's canonical balance replay: #16 drops
/// `r8`, every node's seed source). Returns `g` there and the blocks
/// `#0..=#16`.
pub(super) fn w8_long_segment() -> (SupportChain, std::vec::Vec<Block>) {
    let (mut g, e, mut blocks) = w8_long_evidence();
    assert_eq!(receive(&mut g, &e), ReceiveBlockOutcome::AcceptedSilently);
    blocks.push(e);
    let b15 = top_credits(&g, blocks.last().expect("e"), &[4], 1500);
    assert_eq!(receive(&mut g, &b15), ReceiveBlockOutcome::AcceptedSilently);
    blocks.push(b15);
    let head = blocks.last().expect("b15").view().hash();
    let r16 = by_top(&g, &balance_snapshot(&g, 16, head));
    assert_eq!(receive(&mut g, &r16), ReceiveBlockOutcome::AcceptedSilently);
    blocks.push(r16);
    assert_eq!(head_of(&g), (16, blocks[16].view().hash()));
    (g, blocks)
}

/// AC6.6 (DEC-396) end to end: a restart over `g`'s storage holds `#5..=#16`,
/// a minimal window-anchored segment (`a = 5`, `a + H = 9`, `top = 16`).
/// Node #0's entries #0 and #8 lie below `a + H`, so its vote is unknown at
/// `p − 1 = 12` and the pass cannot judge `e`'s vote projection. The real
/// evidence still has its aggregate verified in the pass, gets bits 5 and 6,
/// and the restart reaches the founder's projections (`node_info`, the
/// votes, the currency; the block tables differ in slots and bits, so
/// `assert_same_state` does not apply). That the pass took the vote-trusted
/// branch shows in the mutation log: the pre-7.9 early return (M5) fails
/// this test and the next one. On a joiner's store (Story 12.4: slot flags
/// clear), so the pass judges `e` itself.
#[test]
fn a_restart_judges_the_aggregate_of_its_vote_trusted_evidence() {
    let (mut g, blocks) = w8_long_segment();
    clear_slot_flags(&mut g.storage);
    let (founder, _) = w8_long_segment();
    let mut restarted = local_node(0, g.storage);
    let verified = counted(&AGGREGATE_VERIFICATIONS);
    let (outcome, _) = restarted.initialize_from_storage(500);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert!(
        (0..5u32).all(|s| entry_of(&restarted, &blocks[s as usize]).is_none()),
        "precondition: a window-anchored segment from #5"
    );
    assert_eq!(head_of(&restarted), (16, blocks[16].view().hash()));
    assert_eq!(
        counted(&AGGREGATE_VERIFICATIONS) - verified,
        1,
        "the aggregate verified in the pass"
    );
    let (_, _, accepted, verified_creator) = entry_of(&restarted, &blocks[14]).expect("e held");
    assert!(accepted && verified_creator, "bits 6 and 5");
    assert!(restarted.node_info == founder.node_info, "node_info");
    assert!(restarted.vote_engine == founder.vote_engine, "votes");
    assert_eq!(restarted.circulating_currency, founder.circulating_currency);
}

/// AC6.6 (DEC-396) — the same restart with `e`'s aggregate corrupted (and
/// `b15`, `r16` rebuilt on it): the pass refuses `e` at its own step and
/// FR5 deletes it and its descendants; the shorter segment is not Ready.
#[test]
fn a_restart_refuses_a_junk_aggregate_in_its_vote_trusted_zone() {
    let (mut g, blocks) = w8_long_segment();
    let junk = evidence_with(&blocks[14], 3, |ev| {
        let last = ev.aggregate.len() - 1;
        ev.aggregate[last] ^= 1;
    });
    // `b15` and `r16` on the junk evidence: the same vote effects, so the
    // headers come from a node holding the real ones.
    let (mut at_e, _) = {
        let (mut h, e, blocks) = w8_long_evidence();
        assert_eq!(receive(&mut h, &e), ReceiveBlockOutcome::AcceptedSilently);
        (h, blocks)
    };
    let b15 = super::support::normal_votes(&at_e, &junk, 3, 4);
    assert_eq!(
        receive(&mut at_e, &blocks[15]),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let r16 = real_on(
        &at_e,
        &balance_snapshot(&at_e, 16, b15.view().hash()),
        0,
        key_of(0),
    );
    for (real, junk_block) in [
        (&blocks[14], &junk),
        (&blocks[15], &b15),
        (&blocks[16], &r16),
    ] {
        let view = real.view();
        let idx = g.blocks.find(view.sequence(), &view.hash()).expect("held");
        g.storage
            .save_block(idx, junk_block, false)
            .ok()
            .expect("overwrite");
    }
    let mut restarted = local_node(0, g.storage);
    let (outcome, _) = restarted.initialize_from_storage(500);
    assert_ne!(outcome, InitOutcome::ResumedReady);
    assert!(!restarted.is_ready(), "the shorter segment is not Ready");
    for block in [&junk, &b15, &r16] {
        assert_eq!(entry_of(&restarted, block), None, "deleted by FR5");
    }
    assert!(entry_of(&restarted, &blocks[13]).is_some(), "d stays");
}

// -- Story 8.2 AC2 (D2, DEC-438): where a window-anchored pass judges a top --

/// A registered node other than the top of `state`'s creator order and
/// than `avoid`.
fn non_top(state: &SupportChain, avoid: &[u32]) -> u32 {
    let top = state.vote_engine.top_creator().expect("a top creator");
    (1..=5u32)
        .find(|&n| n != top && !avoid.contains(&n))
        .expect("a non-top node")
}

/// A restart over [`w8_long_segment`]'s store (its pass anchors at
/// `a = 4`, `a + H = 8`: the candidate is the `W + H + 1` blocks
/// `#4..=#16`; roster-bounded by the balance blocks `r8`, `r16`) with
/// each of `writes` saved over the slot of the segment's block at its
/// sequence, or (`None`) into a free slot, on a joiner's store (slot flags
/// clear): the outcome, the restarted node's head and whether it holds
/// `probe`.
fn restart_with(
    writes: &[(Option<usize>, &Block)],
    probe: &Block,
) -> (InitOutcome, (u32, [u8; 32]), bool) {
    let (mut g, blocks) = w8_long_segment();
    for (over, block) in writes {
        let idx = match over {
            Some(s) => {
                let view = blocks[*s].view();
                g.blocks.find(view.sequence(), &view.hash()).expect("held")
            }
            None => g.blocks.next_free_index().expect("a free slot"),
        };
        g.storage.save_block(idx, block, false).ok().expect("saved");
    }
    clear_slot_flags(&mut g.storage);
    let mut restarted = local_node(0, g.storage);
    let (outcome, _) = restarted.initialize_from_storage(500);
    assert!(
        entry_of(&restarted, &blocks[0]).is_none() && entry_of(&restarted, &blocks[6]).is_some(),
        "precondition: a window-anchored restart (no #0, #6 held)"
    );
    (
        outcome,
        head_of(&restarted),
        entry_of(&restarted, probe).is_some(),
    )
}

/// AC2 (D2, DEC-438) — before every registered vote is known at `p − 1` the
/// window-anchored pass trusts the top. A joiner given [`w8_long_segment`]'s
/// `#5..=#16` passes them as a window-anchored segment (`a = 5`,
/// `a + H = 9`): every node's seed sources (#0 / #2 and #8) lie below `a + H` and
/// `b15` (its own block, the creator reset) is its next, so at `p − 1 = 14`
/// its vote is unknown. `bad15` takes `b15`'s place by a non-top node `x`
/// (node #1 credits node #4, so node #0's balance and vote stay as at #14):
/// in normal form it is refused in Ready for `CreatorNotTop`, as a deviation
/// naming a non-top `first_voted_node` for `VoteHeaderMismatch` (review P3:
/// `check_header`'s own top-known gate). With `r16` rebuilt on it (the
/// canonical replay at `bad15`'s state, by `x` at its reset vote 0, node #0
/// still unknown at #15) the
/// joiner's pass applies both and is Ready on them.
#[test]
fn a_window_anchored_pass_trusts_the_top_before_every_vote_is_known() {
    for deviation in [false, true] {
        trusts_the_top_before_every_vote_is_known(deviation);
    }
}

fn trusts_the_top_before_every_vote_is_known(deviation: bool) {
    let (blocks, bad15, r16) = {
        let (mut at14, e, mut blocks) = w8_long_evidence();
        assert_eq!(
            receive(&mut at14, &e),
            ReceiveBlockOutcome::AcceptedSilently
        );
        let e = {
            blocks.push(e);
            blocks[14].view().hash()
        };
        // Not node 2, `#11`'s creator, whose liveness credit `#15` pays,
        // nor node 4, `bad15`'s credit target.
        let x = non_top(&at14, &[2, 4]);
        let template = tx_block(15, e, 0, votes_by(15, 1, 4, 1, 1500));
        let (bad15, reason) = if deviation {
            let first = non_top(&at14, &[2, 4, x]);
            let snapshot = |n| vote_snapshot(at14.vote_engine.accumulated_vote_of(n));
            let bad = reheader(&template, x, snapshot(x), first, snapshot(first), key_of(x));
            (bad, ValidationReason::VoteHeaderMismatch)
        } else {
            let bad = real_on(&at14, &template, x, key_of(x));
            (bad, ValidationReason::CreatorNotTop)
        };
        assert_eq!(
            step_reason(&mut at14, &bad15),
            Some(reason),
            "refused in Ready (deviation {deviation})"
        );
        // The canonical replay at #15's state, which `bad15`'s fees moved
        // (no Ready node holds it): a probe's pass over `#5..=#14`, `bad15`.
        let segment: std::vec::Vec<&Block> = blocks[5..=14].iter().chain([&bad15]).collect();
        let replay = pass_snapshot(&segment, 8);
        let r16 = resign(&replay, x, vote_snapshot(0), key_of(x));
        (blocks, bad15, r16)
    };
    let mut joiner = local_node(5, local_storage(5));
    for block in blocks[5..=14].iter().chain([&bad15, &r16]) {
        assert_eq!(
            receive(&mut joiner, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert!(joiner.is_ready(), "trusted in the pass ({deviation})");
    assert!(
        entry_of(&joiner, &blocks[4]).is_none(),
        "precondition: a window-anchored segment from #5"
    );
    assert_eq!(head_of(&joiner), (16, r16.view().hash()), "{deviation}");
    assert!(entry_of(&joiner, &bad15).is_some(), "{deviation}");
}

/// AC2 (D2, DEC-438) — once every registered vote is known at `p − 1` the
/// window-anchored pass judges the top: at #16 every node is vote-seeded by
/// the canonical `r16` (and node #0 by `b15`'s reset too). At #17, which
/// drops `r9`, a chain-config
/// replay by a non-top node in normal form (`CreatorNotTop` in Ready) and
/// one as a deviation naming a non-top `first_voted_node`
/// (`VoteHeaderMismatch`) are refused there and FR5 deletes them, the
/// restart Ready on `r16`; the top's own replay at #17 is applied (the
/// refusal is the creator's).
#[test]
fn a_window_anchored_pass_judges_the_top_once_every_vote_is_known() {
    let (r16, good, refused) = {
        let (mut g, blocks) = w8_long_segment();
        let r16 = blocks[16].view().hash();
        let replay = chain_config_block_from(17, r16, &mut window_config_builder(8));
        let good = by_top(&g, &replay);
        assert_eq!(step_reason(&mut g, &good), None, "the top's replay");
        let x = non_top(&g, &[]);
        let normal = real_on(&g, &replay, x, key_of(x));
        let first = non_top(&g, &[x]);
        let snapshot = |n| vote_snapshot(g.vote_engine.accumulated_vote_of(n));
        let deviation = reheader(&replay, x, snapshot(x), first, snapshot(first), key_of(x));
        let mut refused = std::vec::Vec::new();
        for (bad, reason) in [
            (normal, ValidationReason::CreatorNotTop),
            (deviation, ValidationReason::VoteHeaderMismatch),
        ] {
            assert_eq!(step_reason(&mut g, &bad), Some(reason), "in Ready");
            refused.push((bad, reason));
        }
        (r16, good, refused)
    };
    let (outcome, head, _) = restart_with(&[(None, &good)], &good);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert_eq!(head, (17, good.view().hash()), "the top's replay applied");
    for (bad, reason) in &refused {
        let (outcome, head, held) = restart_with(&[(None, bad)], bad);
        assert_eq!(outcome, InitOutcome::ResumedReady, "{reason:?}");
        assert_eq!(head, (16, r16), "{reason:?}");
        assert!(!held, "{reason:?}: deleted by FR5");
    }
}

/// Story 8.2 AC3 (D3, DEC-439) — in a roster-bounded window-anchored pass
/// a creator id that names no node is refused, where it was trusted before
/// (no key, no vote to judge it by). The block sits where I-10 trusts the
/// top (review P2), so only the range check can refuse it: a joiner given
/// [`w8_long_segment`]'s `#5..=#14` (`a = 5`, node #0's vote unknown at
/// `p − 1 = 14`, as in the test above) receives `bad15` (node #1 crediting
/// node #4) by `max_known_node_id + 1` (`NodeIdOutOfRange`) or by
/// `max_node_count` (`NodeCountExceeded`), and node #0's replay `r16` on it.
/// `bad15` is refused at its step, before its signature, and FR5 deletes it
/// with `r16`; the real `b15` and `r16` then make the joiner Ready.
#[test]
fn a_window_anchored_pass_refuses_a_creator_id_that_names_no_node() {
    let (blocks, refused) = {
        let (mut at14, e, _) = w8_long_evidence();
        assert_eq!(
            receive(&mut at14, &e),
            ReceiveBlockOutcome::AcceptedSilently
        );
        let (_, blocks) = w8_long_segment();
        assert_eq!(head_of(&at14), (14, blocks[14].view().hash()), "one build");
        let template = tx_block(15, blocks[14].view().hash(), 0, votes_by(15, 1, 4, 1, 1500));
        let w = at14.node_info.max_known_node_id();
        let mut refused = std::vec::Vec::new();
        for (creator, reason) in [
            (w + 1, ValidationReason::NodeIdOutOfRange),
            (16, ValidationReason::NodeCountExceeded),
        ] {
            let bad = resign(&template, creator, 0, 0x60);
            assert_eq!(step_reason(&mut at14, &bad), Some(reason), "in Ready");
            let replay = balance_snapshot(&at14, 16, bad.view().hash());
            let child = resign(&replay, 0, 0, key_of(0));
            refused.push((bad, child, reason));
        }
        (blocks, refused)
    };
    for (bad, child, reason) in &refused {
        let mut joiner = local_node(5, local_storage(5));
        for block in blocks[5..=14].iter().chain([bad, child]) {
            assert_eq!(
                receive(&mut joiner, block),
                ReceiveBlockOutcome::AcceptedSilently,
                "{reason:?}"
            );
        }
        assert!(
            entry_of(&joiner, bad).is_none(),
            "{reason:?}: deleted by FR5"
        );
        assert!(
            entry_of(&joiner, child).is_none(),
            "{reason:?}: with its child"
        );
        for block in &blocks[15..=16] {
            assert_eq!(
                receive(&mut joiner, block),
                ReceiveBlockOutcome::AcceptedSilently,
                "{reason:?}"
            );
        }
        assert!(joiner.is_ready(), "{reason:?}");
        assert!(
            entry_of(&joiner, &blocks[4]).is_none(),
            "window-anchored from #5"
        );
        assert_eq!(
            head_of(&joiner),
            (16, blocks[16].view().hash()),
            "{reason:?}"
        );
    }
}

// -- AC9: the FR21 value arm --

/// AC9 (D7): an evidence block counts its claimed `supporter_vote_sum`,
/// clamped at `value_cap`: `u64::MAX` counts the cap, the cap and one below
/// count themselves.
#[test]
fn an_evidence_counts_its_claim_clamped_at_the_cap() {
    let (_, e, _) = evidence_by(4);
    let claimed = evidence_of(&e, 2).supporter_vote_sum;
    assert!(claimed > 0);
    assert_eq!(block_value::<16>(&e.view()), claimed);
    let cap = value_cap::<16>();
    for (claim, value) in [(u64::MAX, cap), (cap, cap), (cap - 1, cap - 1)] {
        let block = evidence_with(&e, 2, |ev| ev.supporter_vote_sum = claim);
        assert_eq!(block_value::<16>(&block.view()), value);
    }
}

// -- AC10: the stop on active evidence and the proposer's release --

/// AC10 (D3): the proposer's own evidence held as a side block (the
/// heavier `y@6` active) releases its accumulator, and the builder
/// refuses a tip at or above it.
#[test]
fn the_own_side_evidence_releases_the_accumulator() {
    let (_, mut l, _, d, d_idx, y) = sibling_proposer();
    accumulate(&mut l, &d, d_idx, 2);
    let e = l.build_evidence_block(d_idx).expect("evidence");
    assert!(l.approval_live().is_ok());
    plant_child(&mut l, &e, d_idx, true, true);
    let e_idx = l.blocks.find(7, &e.view().hash()).expect("held");
    assert!(
        !l.blocks.get(e_idx).expect("e").is_on_active_chain(),
        "a side block"
    );
    assert_eq!(head_of(&l), (6, y.view().hash()));
    assert_eq!(
        l.approval_live(),
        Err(crate::api::support::ApprovalEnd::OwnEvidence),
        "released"
    );
    assert!(l.build_evidence_block(d_idx).is_none());
    assert!(l.build_evidence_block(e_idx).is_none());
    assert_eq!(
        l.approval_step(7, Ok(TailObligation::None), 0, 0),
        ApprovalStep::Hold
    );
}

/// AC10 (D3): an evidence at `p` on another fork (its `p − 1` is not the
/// proposer's) stops nothing, even the proposer's own (review: the
/// ancestry condition of the release, not the creator's).
#[test]
fn an_evidence_on_another_fork_stops_nothing() {
    let (_, e, _) = evidence_by(4);
    let ev = evidence_of(&e, 2);
    let (g, mut l, blocks, _, d_idx) = proposer_chain(5);
    assert!(l.open_approval(d_idx).is_ok());
    let x5 = normal_after(&g, &blocks[4], 2, 51);
    let x6 = normal_after(&g, &x5, 2, 52);
    for block in [&x5, &x6] {
        assert_eq!(
            receive(&mut l, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let x6_idx = l.blocks.find(6, &x6.view().hash()).expect("held");
    let other = evidence_block(7, x6.view().hash(), 5, &ev);
    assert_eq!(evidence_of(&other, 2).deviation_sequence, 6);
    plant_child(&mut l, &other, x6_idx, true, true);
    assert!(l.approval_live().is_ok(), "another p − 1");
}

// -- AC13.3: AR16 replay --

/// AR16: one block stream — a deviation, an evidence with a wrong vote
/// sum, the valid one, a competing deviation and its junk claim — on two fresh modules gives identical
/// verdicts, heads, open runs and branch values.
#[test]
fn evidence_verdicts_are_replay_deterministic() {
    let (d4, e4, _) = evidence_by(4);
    let (d5, e5, _) = evidence_by(5);
    let bad_sum = evidence_with(&e4, 2, |ev| ev.supporter_vote_sum += 1);
    let junk = evidence_with(&e5, 2, |ev| ev.supporter_vote_sum = u64::MAX);
    let stream = [&d4, &bad_sum, &e4, &d5, &junk];
    let run = || {
        let (_, mut l, _) = support_chain(3);
        let outcomes: std::vec::Vec<ReceiveBlockOutcome> =
            stream.iter().map(|block| receive(&mut l, block)).collect();
        (
            outcomes,
            head_of(&l),
            l.active_open_run,
            l.active_branch_value,
            stream.map(|block| entry_of(&l, block).map(|entry| entry.0)),
        )
    };
    let first = run();
    assert_eq!(first.1, (7, e4.view().hash()));
    assert_eq!(
        first.0[1],
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(first.4[4], None, "the junk deleted");
    assert_eq!(first, run());
}

// -- Story 6.7 follow-up: the evidence check's local faults (N24a, N23),
// the tentative intake (N31), the registration signature on restore (N35b) --

/// Story 9.2 — node #0's run on [`config_run_chain`] ([`config_run_evidence`]):
/// the blocks #0..=#22, its `d` at #23 (worth node #0's snapshot), its
/// replays #24..=#26 of the chain-config #8..=#10, its evidence `e@27` built
/// over them (the rewind reads the replays; `r`, the last, is the head
/// below `e`), and node 4's sibling `x@23` (a later admission, worth 0:
/// lighter than `d`'s branch by value, never by a tie).
fn replay_evidence() -> (
    std::vec::Vec<Block>,
    Block,
    std::vec::Vec<Block>,
    Block,
    Block,
) {
    let (g, blocks, d, replays, e) = config_run_evidence(0);
    let sibling = normal_after(&g, &blocks[22], 4, 91);
    assert!(v(&sibling) < v(&d), "precondition: lighter by value");
    (blocks, d, replays, e, sibling)
}

/// Node 3 over a failing backend, Ready at `r` (the blocks, `d` and the
/// replays received).
fn failing_observer(blocks: &[Block], d: &Block, replays: &[Block]) -> Chain16<FailingLongStorage> {
    let mut l = peer_on(3, failing_long_storage(3), blocks);
    for block in core::iter::once(d).chain(replays) {
        assert_eq!(
            receive(&mut l, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let r = replays.last().expect("a replay");
    assert_eq!(head_of(&l), (CONFIG_RUN_P + 3, r.view().hash()));
    l
}

/// N24a (AC5) — a refused rewind is a local fault, not evidence: with
/// `r`'s slot unreadable the projection cannot undo `r` (the run rules
/// read only `d`'s header and pass), so the evidence is admitted Stored,
/// unmarked and off the chain, the head unchanged; once the read works, a
/// later admission's continuation judges it and accepts it. (Story 9.2:
/// re-homed on real chain-config drops — node #0's run at #23 on
/// [`config_run_chain`], `r` its last replay #26, `e` at #27; the DEC-484
/// seam is retired.)
#[test]
fn an_unreadable_rewind_leaves_the_evidence_stored() {
    roomy(|| {
        let (blocks, d, replays, e, sibling) = replay_evidence();
        let r = replays.last().expect("r");
        let mut l = failing_observer(&blocks, &d, &replays);
        l.storage.failing_slot = l.active_chain_head_idx;
        assert_eq!(receive(&mut l, &e), ReceiveBlockOutcome::AcceptedSilently);
        assert!(l.storage.attempts.get() > 0, "the rewind read r");
        let (status, active, accepted, _) = entry_of(&l, &e).expect("held, not deleted");
        assert_eq!(
            (status, active, accepted),
            (BlockStatus::Stored, false, false),
            "unjudged and unmarked"
        );
        assert_eq!(head_of(&l), (CONFIG_RUN_P + 3, r.view().hash()));
        assert!(l.is_ready());
        l.storage.failing_slot = NONE_REF;
        let verified = counted(&AGGREGATE_VERIFICATIONS);
        assert_eq!(
            receive(&mut l, &sibling),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(
            head_of(&l),
            (CONFIG_RUN_P + 4, e.view().hash()),
            "judged and accepted"
        );
        assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1);
        assert!(entry_of(&l, &e).expect("held").2);
    });
}

/// N23 (AC8) — a failed restore inside the evidence check escalates at the
/// root: `r`'s first read (the rewind's undo) succeeds and its second (the
/// restore's re-apply) fails once. The check returns a local fault and
/// marks the re-entry due; the root skips the continuation, the driver and
/// the comparison while it is due (the engine is not at `r`), and
/// `receive_block` then re-enters collecting, whose spine re-derives the
/// tree and reaches Ready again at the evidence. Nothing is deleted, the
/// flag is consumed, and the engine equals a node that judged the evidence
/// without a fault. (Story 9.2: re-homed on real chain-config drops — node
/// #0's run at #23 on [`config_run_chain`], `r` its last replay #26, `e` at
/// #27; the DEC-484 seam is retired.)
#[test]
fn a_failed_restore_in_the_evidence_check_reenters_at_the_root() {
    roomy(|| {
        let (blocks, d, replays, e, _) = replay_evidence();
        let reference = {
            let mut clean = failing_observer(&blocks, &d, &replays);
            assert_eq!(
                receive(&mut clean, &e),
                ReceiveBlockOutcome::AcceptedSilently
            );
            assert_eq!(head_of(&clean), (CONFIG_RUN_P + 4, e.view().hash()));
            engine_votes(&clean)
        };
        let mut l = failing_observer(&blocks, &d, &replays);
        l.storage.failing_slot = l.active_chain_head_idx;
        l.storage.reads_left.set(2);
        l.storage.failures_left.set(1);
        let exits = counted(&READY_EXITS);
        logging::listen();
        assert_eq!(receive(&mut l, &e), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(counted(&READY_EXITS), exits + 1, "it re-entered");
        assert!(logging::heard_of(
            "to=collecting cause=projection-restore head="
        ));
        assert!(l.storage.attempts.get() >= 3, "the restore's read of r");
        assert_eq!(l.storage.failures_left.get(), 0, "the fault was hit");
        assert!(!l.reentry_due, "consumed at the root");
        assert!(l.is_ready(), "the re-entry's spine reached Ready again");
        assert_eq!(head_of(&l), (CONFIG_RUN_P + 4, e.view().hash()));
        let (status, active, accepted, _) = entry_of(&l, &e).expect("not deleted");
        assert!(status == BlockStatus::Active && active && accepted);
        assert_eq!(
            engine_votes(&l),
            reference,
            "re-derived, not the broken engine"
        );
    });
}

/// N31 (AC4, FR9) — outside Ready, intake judges rules 1–3 only until the
/// configuration is durably locked: a Collecting node holding the
/// tentative configuration of #1 (no genesis #0, so it stays Collecting)
/// admits a registration at the slot #7 (rule 5 waits for the lock), and
/// refuses a foreign creator above node 4's open run at #6
/// (`DeviationRun`).
#[test]
fn a_tentative_intake_judges_only_rules_one_to_three() {
    let (blocks, d, x6, foreign) = {
        let (mut g, _, blocks) = support_chain(3);
        let d = deviation_after(&g, &blocks[5], 4, 1);
        let x6 = normal_after(&g, &blocks[5], 2, 61);
        assert_eq!(receive(&mut g, &d), ReceiveBlockOutcome::AcceptedSilently);
        let foreign = normal_after(&g, &d, 3, 71);
        (blocks, d, x6, foreign)
    };
    let unclean = register(7, x6.view().hash(), 6, key_of(6));
    let mut c = local_node(3, local_storage(3));
    for block in blocks[1..].iter().chain([&d, &x6]) {
        assert_eq!(
            receive(&mut c, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(c.lifecycle_phase, LifecyclePhase::Collecting);
    assert!(c.chain_config.active_configuration().is_some(), "tentative");
    assert!(!c.chain_config.is_durable_locked());
    assert_eq!(
        slot_rule(&unclean.view(), Some(TEST_H)),
        Err(ValidationReason::SlotNotClean)
    );
    assert_eq!(
        receive(&mut c, &unclean),
        ReceiveBlockOutcome::AcceptedSilently,
        "rule 5 waits for the lock"
    );
    assert!(entry_of(&c, &unclean).is_some());
    assert_eq!(
        c.tier1_admit(&foreign.view(), &foreign.view().hash()),
        Err(AdmitError::Rejected(Tier1Failure::DeviationRun(
            ValidationReason::RunCreator
        )))
    );
    assert_eq!(
        receive(&mut c, &foreign),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert_eq!(entry_of(&c, &foreign), None, "not stored");
}

/// N35b (AC6) — the registration signature is final with bit 6: an
/// aborted switch over junk undoes and restores node 1's registration
/// block `x6` (heavier than node 4's `d@6`: node 1, `u`, holds 1 000 and
/// node 4 none; node 5's, at node 5's equal 1 000, would tie it under
/// I-10, Story 8.2) without verifying its
/// registration again; only `d`'s transaction is verified, forward — and
/// once more when FR15 judges its re-added copy on the kept chain at the
/// restore's end (DEC-371): `d` holds transfers only, so the registration
/// still is not.
#[test]
fn a_restore_verifies_no_registration_again() {
    let (d4, e4, _) = evidence_by(4);
    let junk = evidence_with(&e4, 2, |ev| ev.supporter_vote_sum = u64::MAX);
    let (mut g, _, blocks) = support_chain(3);
    let x6 = real_on(
        &g,
        &register(6, blocks[5].view().hash(), 6, key_of(6)),
        1,
        key_of(1),
    );
    assert!(
        x6.view().consumed_votes() > d4.view().consumed_votes(),
        "x6 is heavier"
    );
    assert_eq!(receive(&mut g, &x6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(receive(&mut g, &d4), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&g), (6, x6.view().hash()));
    let value = g.active_branch_value;
    let signatures = counted(&TX_SIGNATURE_VERIFICATIONS);
    assert_eq!(
        receive(&mut g, &junk),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(entry_of(&g, &junk), None, "deleted by the walk");
    assert_eq!(head_of(&g), (6, x6.view().hash()), "restored");
    assert_eq!(
        g.node_info.max_known_node_id(),
        6,
        "the registration restored"
    );
    let d_txs = d4.view().transactions().expect("txs").iter().count() as u32;
    // `d`'s transactions once forward, and once more when FR15 judges their
    // re-added copies on the kept chain at the restore's end (DEC-371).
    assert_eq!(counted(&TX_SIGNATURE_VERIFICATIONS) - signatures, 2 * d_txs);
    assert_eq!(g.active_branch_value, value);
}

/// Story 8.7 AC7 (F3, DEC-503; M7) — DEC-216's value refuses `k = 0` for
/// every deviation: a proposer no node ranks above (the top itself) has no
/// value, while any lower rank has one with its `k` ranks above it. The
/// twin retries' exemption (`top_allowed`) went with them.
#[test]
fn a_deviation_sum_with_no_rank_above_the_proposer_is_refused() {
    let (g, _, _) = support_chain(0);
    let engine = &g.vote_engine;
    let last_node = g.node_info.max_known_node_id();
    let top = engine.top_creator().expect("a top");
    let sum = |proposer| crate::api::evidence::deviation_sum(engine, last_node, proposer, 1, 1, 0);
    assert_eq!(sum(top), Ok(None), "k = 0");
    let lower = (0..=last_node).find(|&n| n != top).expect("a lower rank");
    let Ok(Some((_, k))) = sum(lower) else {
        panic!("a lower rank has a value");
    };
    assert!(k >= 1);
}

// -- Story 9.7: the residuals 667 (N27, N29b) and 674 --

/// N27 (deferred-work 667) — the active-set correction on a switch walk
/// reads the walk's own tail. Node #2 creates only #9 in `[7, 22]`, the window
/// of `A'` at #23, and it is in node #5's subgroup. The active branch is node
/// #0's deviation at #23 (tail #8); node #5's lighter run is a side branch,
/// and its evidence at #27 lifts it above. When the walk judges the evidence,
/// its virtual tail is #11: `[7, 10]` returns to the set, node #2 with it.
/// From the physical tail only #7 would return, the subgroup would lose node
/// #2, and the valid evidence would be deleted.
#[test]
fn a_switch_judges_evidence_against_its_virtual_tail() {
    /// Node #2's votes stop once it created #9.
    fn targets(seq: u32) -> std::vec::Vec<u32> {
        match seq {
            7 => std::vec![4, 2],
            13.. => std::vec![1, 3, 4, 5],
            _ => turn_targets(seq),
        }
    }
    roomy(|| {
        let (g, blocks, d_other, other_replays, e_other) =
            config_run_evidence_voting(5, false, targets);
        let by_two: std::vec::Vec<u32> = blocks[7..]
            .iter()
            .map(|b| b.view())
            .filter(|b| b.creator() == 2)
            .map(|b| b.sequence())
            .collect();
        assert_eq!(by_two, [9], "precondition: node #2 only at #9");
        let content = tx_block(
            CONFIG_RUN_P,
            blocks[22].view().hash(),
            0,
            votes_by(CONFIG_RUN_P, 0, 5, 1, 1),
        );
        let d = deviation_on(&g, &content, 0);
        assert!(v(&d_other) < v(&d), "precondition: lighter by value");
        let mut l = peer_of(3, &blocks);
        for block in core::iter::once(&d).chain([&d_other]).chain(&other_replays) {
            assert_eq!(
                receive(&mut l, block),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        assert_eq!(head_of(&l), (CONFIG_RUN_P, d.view().hash()));
        assert_eq!(l.physical_counter_tail(), CONFIG_RUN_P + 1 - TEST_W);
        let verified = counted(&AGGREGATE_VERIFICATIONS);
        assert_eq!(
            receive(&mut l, &e_other),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(head_of(&l), (CONFIG_RUN_P + 4, e_other.view().hash()));
        assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1);
        let mut alone = peer_of(3, &blocks);
        for block in core::iter::once(&d_other)
            .chain(&other_replays)
            .chain([&e_other])
        {
            assert_eq!(
                receive(&mut alone, block),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        assert_eq!(head_of(&alone), head_of(&l));
        assert_eq!(engine_votes(&l), engine_votes(&alone));
        assert_active_set_matches(&l, "after the switch");
    });
}

/// N29b (deferred-work 667) — a stored evidence block whose creator
/// signature is bad, met by the FR3 pass: the step refuses it before the
/// evidence check, so no aggregate is verified for it. The pass deletes it
/// and the node is Ready on the block below; the honest evidence then costs
/// one verification. (Node 4's: node #0's key is the FR69 anchor, so intake
/// refuses its bad signature.) The segment is window-anchored at #1, and the
/// evidence's window lies in it, so the pass would judge it.
#[test]
fn the_pass_refuses_a_badly_signed_evidence_before_its_aggregate() {
    roomy(|| {
        let (_, blocks, d, replays, e) = config_run_evidence(4);
        let r = replays.last().expect("r");
        let forged = {
            let mut bytes = e.view().serialized_bytes().to_vec();
            let signature = HEADER_SIZE - SIGNATURE_SIZE..HEADER_SIZE;
            bytes[signature.clone()].copy_from_slice(&r.view().serialized_bytes()[signature]);
            Block::from_bytes(&bytes).ok().expect("a block")
        };
        assert_ne!(forged.view().hash(), e.view().hash());
        let mut l = local_node(3, long_storage(3));
        let verified = counted(&AGGREGATE_VERIFICATIONS);
        // `d` comes last: before it no segment holds `W + H` blocks.
        for block in blocks[1..].iter().chain(&replays).chain([&forged, &d]) {
            assert_eq!(
                receive(&mut l, block),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        assert!(l.is_ready());
        assert_eq!(head_of(&l), (CONFIG_RUN_P + 3, r.view().hash()));
        assert_eq!(entry_of(&l, &forged), None, "deleted by the pass");
        assert_eq!(counted(&AGGREGATE_VERIFICATIONS), verified);
        assert_eq!(receive(&mut l, &e), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(head_of(&l), (CONFIG_RUN_P + 4, e.view().hash()));
        assert_eq!(counted(&AGGREGATE_VERIFICATIONS) - verified, 1);

        // The control: the same pass over the honest evidence judges it.
        let mut l = local_node(3, long_storage(3));
        let verified = counted(&AGGREGATE_VERIFICATIONS);
        for block in blocks[1..].iter().chain(&replays).chain([&e, &d]) {
            assert_eq!(
                receive(&mut l, block),
                ReceiveBlockOutcome::AcceptedSilently
            );
        }
        assert!(l.is_ready());
        assert_eq!(head_of(&l), (CONFIG_RUN_P + 4, e.view().hash()));
        assert_eq!(
            counted(&AGGREGATE_VERIFICATIONS) - verified,
            1,
            "in the pass"
        );
    });
}

/// AC7.4 (deferred-work 674) — the continuation loop judges a stored
/// evidence `e` once its parent `r` arrives. One read fault at every point
/// of `r`: the call always ends Ready with the re-entry consumed and nothing
/// deleted. Where the evidence check cannot restore the vote engine, no
/// further step runs on it and the re-entry ends on `e`, as without a fault;
/// a plain local failure leaves `e` Stored above `r`.
#[test]
fn a_read_fault_under_a_continued_evidence_leaves_a_sound_node() {
    roomy(|| {
        let (blocks, d, replays, e, _) = replay_evidence();
        let (r, below) = replays.split_last().expect("r");
        let run = |fault: u32| {
            let mut l = peer_on(3, failing_long_storage(3), &blocks);
            for block in core::iter::once(&d).chain(below).chain([&e]) {
                assert_eq!(
                    receive(&mut l, block),
                    ReceiveBlockOutcome::AcceptedSilently
                );
            }
            l.storage.failing_slot = l.blocks.next_free_index().expect("a free slot");
            l.storage.reads_left.set(fault);
            l.storage.failures_left.set(1);
            let exits = counted(&READY_EXITS);
            assert_eq!(receive(&mut l, r), ReceiveBlockOutcome::AcceptedSilently);
            (l, counted(&READY_EXITS) - exits)
        };
        let (clean, _) = run(u32::MAX);
        assert_eq!(head_of(&clean), (CONFIG_RUN_P + 4, e.view().hash()));
        let (mut stored, mut on_e) = (0, 0);
        for fault in 0..clean.storage.attempts.get() {
            let (l, exits) = run(fault);
            assert_eq!(l.storage.failures_left.get(), 0, "fault {fault} fired");
            assert!(l.is_ready() && !l.reentry_due, "fault {fault}");
            let status = entry_of(&l, &e).expect("not deleted").0;
            if head_of(&l) == (CONFIG_RUN_P + 3, r.view().hash()) {
                stored += 1;
                assert_eq!(status, BlockStatus::Stored, "fault {fault}");
                assert_eq!(exits, 0, "fault {fault}");
            } else {
                assert_eq!(head_of(&l), (CONFIG_RUN_P + 4, e.view().hash()));
                on_e += 1;
                assert_eq!(exits, 1, "fault {fault}: one re-entry");
                super::switch::assert_same_projection(&l, &clean, "as without the fault");
                assert_eq!(l.circulating_currency, clean.circulating_currency);
            }
            assert_active_set_matches(&l, "after the fault");
        }
        assert!(stored > 0 && on_e > 0, "both ends are reached");
    });
}

/// FR5 (DEC-037, DEC-577) — the drive asks FR2 again only after evidence: a
/// pass that ends in a read fault is not repeated in the call. It deletes
/// nothing, and the next admission's pass makes the node Ready.
#[test]
fn a_pass_that_ends_in_a_read_fault_waits_for_the_next_admission() {
    roomy(|| {
        let (_, _, blocks) = config_run_chain(3);
        let (top, held) = blocks.split_last().expect("blocks");
        let run = |fault: u32| {
            let mut l = local_node(3, failing_long_storage(3));
            for block in &held[1..] {
                assert_eq!(
                    receive(&mut l, block),
                    ReceiveBlockOutcome::AcceptedSilently
                );
            }
            l.storage.failing_slot = l.blocks.find(7, &blocks[7].view().hash()).expect("#7");
            l.storage.attempts.set(0);
            l.storage.reads_left.set(fault);
            l.storage.failures_left.set(1);
            assert_eq!(
                receive(&mut l, &blocks[0]),
                ReceiveBlockOutcome::AcceptedSilently
            );
            l
        };
        let clean = run(u32::MAX);
        assert!(clean.is_ready());
        let mut waited = 0;
        for fault in 0..clean.storage.attempts.get() {
            let mut l = run(fault);
            assert_eq!(l.blocks.len(), held.len(), "fault {fault}: all kept");
            waited += u32::from(!l.is_ready());
            assert_eq!(receive(&mut l, top), ReceiveBlockOutcome::AcceptedSilently);
            assert!(l.is_ready(), "fault {fault}");
            assert_eq!(head_of(&l), (CONFIG_RUN_P - 1, top.view().hash()));
        }
        assert!(waited > 0, "the pass's own read is among the faults");
    });
}

/// DEC-579 (amends DEC-390) — a Ready entry's currency recount meets a read
/// fault, and so does the recount of the re-entry in the same call: the node
/// ends in Collecting with nothing deleted, not Ready on a stale total, and
/// the next admission makes it Ready on the right one. One fault alone is
/// cured in the call. At a join and at a restart.
#[test]
fn a_second_failed_recount_ends_the_call_in_collecting() {
    roomy(|| {
        let (_, blocks, d, replays, e) = config_run_evidence(4);
        let joined = |faults: &[u32]| {
            let mut l = local_node(3, listed_faults(long_storage(3)));
            for block in blocks[1..].iter().chain(&replays) {
                assert_eq!(
                    receive(&mut l, block),
                    ReceiveBlockOutcome::AcceptedSilently
                );
            }
            // `d` is in the window, so the recount reads it.
            let at = l.blocks.next_free_index().expect("a free slot");
            l.storage.arm(at, faults);
            let _ = receive(&mut l, &d);
            l
        };
        let restarted = |faults: &[u32]| {
            let ready = joined(&[]);
            let at = slot(&ready, &d);
            let mut l = local_node(3, listed_faults(ready.storage.inner));
            l.storage.arm(at, faults);
            let _ = l.initialize_from_storage(0);
            l
        };
        let check = |what: &str, run: &dyn Fn(&[u32]) -> Chain16<ListedFaults>| {
            let exits_of = |faults: &[u32]| {
                let before = counted(&READY_EXITS);
                let l = run(faults);
                (counted(&READY_EXITS) - before, l)
            };
            let (exits, clean) = exits_of(&[]);
            assert_eq!(exits, 0, "{what}");
            // The recount is the entry's last reading: search from the end.
            let first = (0..clean.storage.reads.get())
                .rev()
                .find(|&i| exits_of(&[i]).0 == 1)
                .expect("a read of the first recount");
            let (_, once) = exits_of(&[first]);
            assert!(once.is_ready() && !once.reentry_due, "{what}: cured");
            assert_eq!(once.circulating_currency, clean.circulating_currency);
            let (exits, mut twice) = (first + 1..once.storage.reads.get())
                .rev()
                .map(|j| exits_of(&[first, j]))
                .find(|(exits, l)| *exits == 2 || l.reentry_due)
                .expect("a read of the second recount");
            assert_eq!(exits, 2, "{what}");
            assert!(!twice.is_ready() && !twice.reentry_due, "{what}");
            assert_eq!(twice.blocks.len(), clean.blocks.len(), "{what}: kept");
            twice.storage.arm(NONE_REF, &[]);
            let mut clean = clean;
            for l in [&mut twice, &mut clean] {
                assert_eq!(receive(l, &e), ReceiveBlockOutcome::AcceptedSilently);
                assert!(l.is_ready(), "{what}");
            }
            super::switch::assert_same_projection(&twice, &clean, what);
            assert_eq!(twice.circulating_currency, clean.circulating_currency);
        };
        check("join", &joined);
        check("restart", &restarted);
    });
}
