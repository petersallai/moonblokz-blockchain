//! Stories 6.13, 8.7 — the twin fact block (payload type 5): its Tier-1 and
//! Tier-3 checks (I-43), the FR72 credit drop and its FR23 inverse
//! (DEC-278..281, DEC-503, DEC-504). The block is evidence for the penalty
//! only: no round, no run of its own (DEC-503).
//!
//! The world is [`two_creator_chain`]: node #1's `a3` on node #0's `a2` is
//! active, and node #1's FR21-lighter sibling `y` of `a3` is its twin, kept
//! as a side branch (FR21 decides between twins). The local node #0 is the
//! top at `a3`, so its fact block at 4 proving `y` is in normal form.

use super::fixtures::*;
use super::*;
use crate::api::fact::CreditDrop;
use crate::staged_validation::tier1_gate;
use moonblokz_chain_types::{TWIN_FACT_SIZE, calculate_hash};

/// Node #1's sibling of the fixtures' `a3` on `a2` (`a3` rebuilt here with
/// the fixtures' parameters), voting once for node #0 (one credit, DEC-176):
/// FR21-lighter than `a3` by construction ([`lighter_twin`]), so it stays a
/// side branch (Story 8.7 F6: no hold).
pub(super) fn twin_y(a2: &Block) -> Block {
    let a3 = alt(3, a2.view().hash(), 1, 1, 0, 8, false);
    lighter_twin(&a3, 40, |salt| {
        alt(3, a2.view().hash(), 1, 1, 1, salt, false)
    })
}

/// A normal-form twin fact block at `seq` on `prev` by `creator` (signed
/// with `[key; 32]`), worth `consumed`, proving `proof` with `snapshot`.
pub(super) fn fact_with(
    seq: u32,
    prev: [u8; 32],
    creator: u32,
    key: u8,
    consumed: u32,
    proof: &Block,
    snapshot: u32,
) -> Block {
    fact_form(
        seq,
        prev,
        (creator, key, consumed),
        (creator, 0),
        proof,
        snapshot,
    )
}

/// [`fact_with`] under a header with `first_voted` and its recorded vote:
/// the deviation form when `first_voted` is not the creator.
pub(super) fn fact_form(
    seq: u32,
    prev: [u8; 32],
    (creator, key, consumed): (u32, u8, u32),
    (first_voted, recorded): (u32, u32),
    proof: &Block,
    snapshot: u32,
) -> Block {
    let view = proof.view();
    let mut header = [0u8; HEADER_SIZE];
    header.copy_from_slice(&view.serialized_bytes()[..HEADER_SIZE]);
    fact_form_raw(
        seq,
        prev,
        (creator, key, consumed),
        (first_voted, recorded),
        (&header, &calculate_hash(view.payload())),
        snapshot,
    )
}

/// [`fact_form`] over a raw proof — any header bytes and payload hash — its
/// payload written by the chain-types writer (Story 8.6 AC9, DEC-504).
pub(super) fn fact_form_raw(
    seq: u32,
    prev: [u8; 32],
    (creator, key, consumed): (u32, u8, u32),
    (first_voted, recorded): (u32, u32),
    (proof_header, proof_payload_hash): (&[u8; HEADER_SIZE], &[u8; 32]),
    snapshot: u32,
) -> Block {
    let signer = Crypto::new([key; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let mut builder = BlockBuilder::new().header(BlockHeader {
        version: 1,
        sequence: seq,
        creator,
        mined_amount: 0,
        payload_type: 0,
        consumed_votes: consumed,
        first_voted_node: first_voted,
        consumed_votes_from_first_voted_node: recorded,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    });
    let payload = builder
        .twin_fact_payload_mut(TWIN_FACT_SIZE)
        .ok()
        .expect("fits");
    moonblokz_chain_types::write_twin_fact(payload, proof_header, proof_payload_hash, snapshot)
        .ok()
        .expect("writes");
    builder.build_signed(&signer).ok().expect("signs")
}

/// The fact block proving `proof` on `head`, with the real header of `bc`'s
/// top creator and the real snapshot of `proof`'s creator: `bc` stands at
/// `head`.
pub(super) fn fact_on<S: StorageTrait>(bc: &Chain16<S>, head: &Block, proof: &Block) -> Block {
    fact_at(bc, head.view().sequence(), head.view().hash(), proof)
}

/// [`fact_on`] over a head given by its sequence and hash.
pub(super) fn fact_at<S: StorageTrait>(
    bc: &Chain16<S>,
    head_seq: u32,
    head_hash: [u8; 32],
    proof: &Block,
) -> Block {
    let creator = bc.vote_engine.top_creator().expect("a top");
    let engine = &bc.vote_engine;
    fact_with(
        head_seq + 1,
        head_hash,
        creator,
        key_of(creator),
        vote_snapshot(engine.accumulated_vote_of(creator)),
        proof,
        vote_snapshot(engine.accumulated_vote_of(proof.view().creator())),
    )
}

/// The per-block step's verdict on `block` as a direct extension of `bc`'s
/// head, the I-43 check included, on a scratch entry removed again.
pub(super) fn fact_reason<S: StorageTrait>(
    bc: &mut Chain16<S>,
    block: &Block,
) -> Option<ValidationReason> {
    let view = block.view();
    let idx = bc.blocks.next_free_index().expect("a free slot");
    let head = bc.active_chain_head_idx;
    let head_hash = *bc.blocks.get(head).expect("head").hash();
    let mut entry = BlockEntry::new(view.hash(), head, view.sequence());
    entry.set_payload(&view);
    bc.blocks.insert_at(idx, entry);
    let mut projection = Projection {
        counter_tail: bc.physical_counter_tail(),
        ..Projection::COMPLETE
    };
    let verdict = bc
        .derive_block(&view, idx, Some(head_hash), &mut projection)
        .and_then(|_| bc.judge_evidence_step(&view, idx, &projection));
    bc.blocks.delete(idx);
    match verdict {
        Ok(()) => None,
        Err(ProcessingError::Invalid { reason, .. }) => Some(reason),
        Err(other) => panic!("not a validation failure: {other:?}"),
    }
}

/// [`two_creator_chain`] with `y` admitted: FR21-lighter, a side branch.
pub(super) fn twin_chain() -> (TestChain, Block, Block, Block) {
    let (mut bc, _, a2, a3) = two_creator_chain();
    let y = twin_y(&a2);
    assert_eq!(receive(&mut bc, &y), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (3, a3.view().hash()), "y stays a side branch");
    assert_eq!(status_of(&bc, &y), Some(BlockStatus::Connected));
    (bc, a2, a3, y)
}

/// Room for a chain past `s + W` (32 slots).
/// [`LongStorage`]'s byte size, shared with its fault-injecting twin.
pub(super) const LONG_STORAGE_BYTES: usize = 32 * MAX_BLOCK_SIZE + 8000;
pub(super) type LongStorage = MemoryBackend<LONG_STORAGE_BYTES>;

/// [`two_creator_chain`] over [`LongStorage`], extended to `last` with
/// creators alternating (#0 at even sequences), each block crediting the
/// next creator once; `y` is not admitted. Each block carries its creator's
/// real vote, so the DEC-178 liveness credit, due from `s = H`, is in it.
/// Returns the chain, `a2`, and the head's hash.
pub(super) fn long_chain(last: u32) -> (Chain16<LongStorage>, Block, [u8; 32]) {
    long_chain_on(long_storage(0), last)
}

/// [`long_chain`] over `storage`, initialized for node #0.
pub(super) fn long_chain_on<S: StorageTrait>(
    storage: S,
    last: u32,
) -> (Chain16<S>, Block, [u8; 32]) {
    let mut bc = local_node(0, storage);
    let genesis = bc
        .process_genesis(CURRENCY, window_config_builder(16).content())
        .ok()
        .expect("genesis succeeds");
    let a2 = alt(2, genesis.block_one.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 0, 8, false);
    for block in [&a2, &a3] {
        assert_eq!(
            receive(&mut bc, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    let prev = grow_long_chain(&mut bc, last);
    (bc, a2, prev)
}

/// Extends a [`long_chain`] to `last` and returns the head's hash.
pub(super) fn grow_long_chain<S: StorageTrait>(bc: &mut Chain16<S>, last: u32) -> [u8; 32] {
    let (head, mut prev) = head_of(bc);
    for seq in head + 1..=last {
        let creator = u32::from(seq % 2 == 1);
        let received = u32::from(seq != 4);
        let block = alt(seq, prev, creator, received, 1, 100 + u64::from(seq), false);
        let key = if creator == 0 { 1 } else { NODE_ONE_KEY };
        let block = real_on(bc, &block, creator, key);
        assert_eq!(
            receive(bc, &block),
            ReceiveBlockOutcome::AcceptedSilently,
            "seq {seq}"
        );
        prev = block.view().hash();
    }
    assert_eq!(head_of(bc), (last, prev));
    prev
}

// --- AC1 / AC2: Tier 1 and the cache ---------------------------------------

#[test]
fn the_payload_type_cache_holds_types_one_to_five() {
    for payload_type in 1..=5 {
        let mut entry = BlockEntry::<TEST_UTXO_BYTES>::new([0; 32], NONE_REF, 7);
        entry.set_payload_type(payload_type);
        assert_eq!(entry.payload_type(), payload_type);
        // Only a type-5 entry names an equivocator (unstamped here: 0).
        assert_eq!(entry.equivocator_filter().is_some(), payload_type == 5);
    }
}

/// The type's high bit (bit 7) survives every other flag setter.
#[test]
fn the_high_type_bit_survives_the_other_flag_setters() {
    let mut entry = BlockEntry::<TEST_UTXO_BYTES>::new([0; 32], NONE_REF, 7);
    entry.set_payload_type(PAYLOAD_TYPE_TWIN_FACT);
    entry.set_signature_verified();
    entry.set_on_active_chain(true);
    entry.set_on_active_chain(false);
    entry.set_head_ref_count(3);
    entry.set_head_ref_count(0);
    entry.set_status(BlockStatus::Connected);
    entry.set_len(500);
    for bit in 0..TestChain::UTXO_BITFIELD_WIDTH as usize {
        entry.set_utxo_available(bit, true);
        entry.set_utxo_available(bit, false);
    }
    assert_eq!(entry.payload_type(), PAYLOAD_TYPE_TWIN_FACT);
    // And the low bits do not leak into it: type 1 after type 5.
    entry.set_payload_type(PAYLOAD_TYPE_TRANSACTION);
    assert_eq!(entry.payload_type(), PAYLOAD_TYPE_TRANSACTION);
}

/// AC3 (DEC-483, DEC-504) — Tier 1: the proof names a defined payload type
/// (1..=5, a fact block included) and a sequence `≥ 1` below the fact
/// block's own.
#[test]
fn tier1_refuses_a_malformed_proof() {
    let (bc, a2, a3, y) = twin_chain();
    let gate = |block: &Block| {
        tier1_gate(
            &block.view(),
            &bc.node_zero_public_key,
            MAX_BLOCK_SIZE as u32,
            TestChain::UTXO_BITFIELD_WIDTH,
            None,
            &bc.crypto,
        )
    };
    assert_eq!(gate(&fact_on(&bc, &a3, &y)), Ok(()));
    // The proof's sequence must lie below the fact block's own.
    let same_height = fact_with(3, a2.view().hash(), 0, key_of(0), 0, &y, 0);
    assert_eq!(gate(&same_height), Err(Tier1Failure::MalformedPayload));
    // DEC-483 (Story 8.6 AC16): a proof of a fact block is a twin proof —
    // the 6.13 review's 1..=4 bound widened to 1..=5.
    let inner = fact_on(&bc, &a3, &y);
    let nested = fact_with(9, inner.view().hash(), 0, key_of(0), 0, &inner, 0);
    assert_eq!(gate(&nested), Ok(()));
    // A proof naming no defined payload type (0, 6) is still refused.
    let y_header = &y.view().serialized_bytes()[..HEADER_SIZE];
    assert_eq!(
        y_header[13],
        y.view().payload_type(),
        "the header's type byte"
    );
    for payload_type in [0u8, 6] {
        let mut header = [0u8; HEADER_SIZE];
        header.copy_from_slice(y_header);
        header[13] = payload_type;
        let block = fact_form_raw(
            4,
            a3.view().hash(),
            (0, key_of(0), 0),
            (0, 0),
            (&header, &calculate_hash(y.view().payload())),
            0,
        );
        assert_eq!(
            gate(&block),
            Err(Tier1Failure::MalformedPayload),
            "type {payload_type}"
        );
    }
}

/// AC3 (D1, DEC-504; M10) — the fixed frame at Tier 1: a payload one byte
/// short of [`TWIN_FACT_SIZE`] does not frame and is refused. Bytes after
/// the frame are padding to the framing (`content_length`), as for every
/// other type: the view reads the same fields, and Tier 1 refuses a block
/// carrying them (FR27 "no trailing bytes", Story 6.6).
#[test]
fn tier1_frames_the_fixed_payload() {
    let (bc, _, a3, y) = twin_chain();
    let good = fact_on(&bc, &a3, &y);
    let gate = |block: &Block| {
        tier1_gate(
            &block.view(),
            &bc.node_zero_public_key,
            MAX_BLOCK_SIZE as u32,
            TestChain::UTXO_BITFIELD_WIDTH,
            None,
            &bc.crypto,
        )
    };
    let view = good.view();
    let with_payload = |len: usize| {
        let signer = Crypto::new([key_of(0); PRIVATE_KEY_SIZE])
            .ok()
            .expect("key");
        let mut builder = BlockBuilder::new().header(BlockHeader {
            version: 1,
            sequence: view.sequence(),
            creator: view.creator(),
            mined_amount: view.mined_amount(),
            payload_type: 0,
            consumed_votes: view.consumed_votes(),
            first_voted_node: view.first_voted_node(),
            consumed_votes_from_first_voted_node: 0,
            previous_hash: view.previous_hash().try_into().expect("32 bytes"),
            signature: [0u8; SIGNATURE_SIZE],
        });
        let payload = builder.twin_fact_payload_mut(len).ok().expect("fits");
        let copied = len.min(TWIN_FACT_SIZE);
        payload[..copied].copy_from_slice(&view.payload()[..copied]);
        builder.build_signed(&signer).ok().expect("signs")
    };
    assert_eq!(view.payload().len(), TWIN_FACT_SIZE);
    assert_eq!(gate(&good), Ok(()));
    assert_eq!(
        gate(&with_payload(TWIN_FACT_SIZE - 1)),
        Err(Tier1Failure::MalformedPayload),
        "one byte short"
    );
    let padded = with_payload(TWIN_FACT_SIZE + 3);
    assert_eq!(
        padded.view().content_length(),
        Some(HEADER_SIZE + TWIN_FACT_SIZE),
        "the frame"
    );
    assert_eq!(
        gate(&padded),
        Err(Tier1Failure::MalformedPayload),
        "no trailing bytes"
    );
    let framed = TwinFactView::from_payload(padded.view().payload()).expect("frames");
    let original = TwinFactView::from_payload(view.payload()).expect("frames");
    assert_eq!(framed.proof_header(), original.proof_header());
    assert_eq!(framed.snapshot(), original.snapshot());
}

// --- AC3: I-43 at Tier 3 ---------------------------------------------------

/// AC3 / AC4 (DEC-503) — the top's fact block at `f = s + 1` is accepted
/// silently: no round, no run, no support; FR72 resets `c` and the block's
/// equivocator filter names it.
#[test]
fn a_fact_block_is_accepted_silently_and_resets_the_equivocator() {
    let (mut bc, _, a3, y) = twin_chain();
    let e = fact_on(&bc, &a3, &y);
    let votes = TwinFactView::from_payload(e.view().payload())
        .expect("frames")
        .snapshot();
    assert_eq!(
        e.view().creator(),
        e.view().first_voted_node(),
        "normal form"
    );
    super::logging::listen();
    assert_eq!(receive(&mut bc, &e), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (4, e.view().hash()));
    assert_eq!(bc.vote_engine.accumulated_vote_of(1), 0, "c's twin reset");
    let entry = bc.blocks.get(slot(&bc, &e)).expect("held");
    assert_eq!(entry.payload_type(), PAYLOAD_TYPE_TWIN_FACT);
    assert_eq!(entry.equivocator_filter(), Some(1));
    assert_eq!(bc.active_open_run, NO_OPEN_RUN, "no run");
    super::logging::said(
        &["credit-drop"],
        &[std::format!(
            "INFO credit-drop state=starts creator=1 fact={} votes={votes}",
            super::logging::name(&e)
        )],
    );
}

/// AC3 — I-43 rules 1, 2, 3 and 7, each refused with its reason (the round
/// rules 5 and 6 are gone with the rounds, DEC-503).
#[test]
fn every_i43_rule_refuses_its_violation() {
    let (mut bc, a2, a3, y) = twin_chain();
    let good = fact_on(&bc, &a3, &y);
    assert_eq!(fact_reason(&mut bc, &good), None);
    let top = bc.vote_engine.top_creator().expect("top");
    let valid = |proof: &Block, snapshot: u32| {
        fact_with(4, a3.view().hash(), top, key_of(top), 0, proof, snapshot)
    };
    // Rule 2: the proof is the branch's own block.
    assert_eq!(
        fact_reason(&mut bc, &valid(&a3, 0)),
        Some(ValidationReason::TwinFactProof)
    );
    // Rule 1: the branch's block at 3 is node #1's, the proof node #0's.
    let node_zero_on_a2 = alt(3, a2.view().hash(), 0, 0, 1, 50, false);
    assert_eq!(
        fact_reason(&mut bc, &valid(&node_zero_on_a2, 0)),
        Some(ValidationReason::TwinFactProof)
    );
    // Rule 1: node #1's block at 3 on another parent is no twin of `a3`.
    let off_parent = alt(3, [0x5A; 32], 1, 1, 3, 40, false);
    assert_eq!(
        fact_reason(&mut bc, &valid(&off_parent, 0)),
        Some(ValidationReason::TwinFactProof)
    );
    // Rule 3: a proof whose signature does not verify.
    let mut bytes = std::vec::Vec::from(y.serialized_bytes());
    bytes[HEADER_SIZE - 1] ^= 0x01;
    let forged = Block::from_bytes(&bytes).ok().expect("parses");
    assert_eq!(
        fact_reason(&mut bc, &valid(&forged, 0)),
        Some(ValidationReason::TwinFactProof)
    );
    // Rule 7: the snapshot.
    assert_eq!(
        fact_reason(&mut bc, &valid(&y, 5)),
        Some(ValidationReason::TwinFactSnapshot)
    );
}

#[test]
fn one_fact_block_per_creator_and_sequence_in_the_window() {
    let (mut bc, _, a3, y) = twin_chain();
    let e = fact_on(&bc, &a3, &y);
    assert_eq!(receive(&mut bc, &e), ReceiveBlockOutcome::AcceptedSilently);
    let head = slot(&bc, &e);
    assert_eq!(bc.fact_unique(head, 16, 1, 3), Ok(false), "(1, 3) is taken");
    assert_eq!(bc.fact_unique(head, 16, 1, 2), Ok(true));
    assert_eq!(bc.fact_unique(head, 16, 0, 3), Ok(true));
}

/// A late twin (FR70): `y` arrives when the head is 10, and a fact block at
/// `q = 11 = s + H`, the producer's horizon (DEC-503), is accepted like one
/// at `s + 1`: it gathers no support, opens no run and drops `c`'s credits
/// for `H` blocks.
#[test]
fn a_late_twin_gets_its_fact_block_at_s_plus_h() {
    let (mut bc, a2, head) = long_chain(10);
    let y = twin_y(&a2);
    assert_eq!(receive(&mut bc, &y), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&bc), (10, head), "y is a side branch");
    let fact = fact_at(&bc, 10, head, &y);
    assert_eq!(fact_reason(&mut bc, &fact), None);
    assert_eq!(
        receive(&mut bc, &fact),
        ReceiveBlockOutcome::AcceptedSilently,
        "no support"
    );
    assert_eq!(head_of(&bc), (11, fact.view().hash()));
    assert_eq!(bc.active_open_run, NO_OPEN_RUN, "no run");
    let idx = slot(&bc, &fact);
    assert_eq!(
        bc.blocks.get(idx).expect("held").equivocator_filter(),
        Some(1)
    );
    let drop = CreditDrop::<_, TEST_MAX_BLOCKS, 16, TEST_UTXO_BYTES>::new(
        &bc.blocks,
        &bc.storage,
        &bc.slot_faults,
        idx,
        Some(8),
    );
    assert!(drop.excluded(1) && !drop.excluded(0));
}

/// I-43 rule 4a: a fact block at `q ≥ s + W` is refused, whatever it carries.
/// A chain past `s + W` needs balance snapshots before the genesis leaves the
/// window, so the rule (pure arithmetic, checked first) is judged on a
/// scratch entry at `q` over the real tip.
#[test]
fn a_fact_block_past_the_window_is_refused() {
    let (mut bc, _, a3, y) = twin_chain();
    let judge = |bc: &mut TestChain, q: u32| {
        let block = fact_with(q, a3.view().hash(), 0, key_of(0), 0, &y, 0);
        let view = block.view();
        let idx = bc.blocks.next_free_index().expect("a free slot");
        let mut entry = BlockEntry::new(view.hash(), slot(bc, &a3), q);
        entry.set_payload(&view);
        bc.blocks.insert_at(idx, entry);
        let verdict = bc.judge_twin_fact(&view, idx, &Projection::COMPLETE);
        bc.blocks.delete(idx);
        match verdict {
            Err(ProcessingError::Invalid { reason, .. }) => Some(reason),
            _ => None,
        }
    };
    // `s + W = 19`.
    assert_eq!(judge(&mut bc, 19), Some(ValidationReason::TwinFactWindow));
    assert_ne!(judge(&mut bc, 18), Some(ValidationReason::TwinFactWindow));
}

// --- D8: the slot, the run -------------------------------------------------

/// DEC-281 — a fact block is clean at a slot (the rule reads only the
/// payload kind), and it opens a run only in deviation form (DEC-501 (a)):
/// the normal-form one is the top's next block, no run of its own (DEC-503).
#[test]
fn a_fact_block_is_clean_at_a_slot_and_opens_a_run_only_as_a_deviation() {
    let (bc, _, a3, y) = twin_chain();
    let e = fact_on(&bc, &a3, &y);
    // H = 8: sequence 7 is a slot.
    let at_slot = fact_with(7, a3.view().hash(), 0, key_of(0), 0, &y, 0);
    assert_eq!(
        crate::api::evidence::slot_rule(&at_slot.view(), Some(8)),
        Ok(())
    );
    assert_eq!(crate::api::evidence::slot_rule(&e.view(), Some(8)), Ok(()));
    assert!(!crate::api::evidence::opens_run(&e.view()));
    let deviation = as_deviation(&e, 1, 0, key_of(0));
    assert!(crate::api::evidence::opens_run(&deviation.view()));
}

// --- FR72: the credit drop -------------------------------------------------

/// Record 25: the drop ends with the block `H` above the fact block, the last
/// one it reaches (DEC-279), neither one earlier nor one later.
#[test]
pub(super) fn a_credit_drop_is_told_until_it_ends() {
    let (mut bc, a2, head) = long_chain(3);
    let y = twin_y(&a2);
    receive(&mut bc, &y);
    let e = fact_at(&bc, 3, head, &y);
    receive(&mut bc, &e);
    let h = bc.verification_horizon().expect("configured");
    let mut prev = e.view().hash();
    super::logging::listen();
    for seq in 5..=4 + h + 1 {
        super::logging::said::<&str>(&["credit-drop"], &[]);
        let next = by_top(&bc, &alt(seq, prev, 0, 0, 2, 31, false));
        receive(&mut bc, &next);
        assert_eq!(head_of(&bc), (seq, next.view().hash()));
        prev = next.view().hash();
        if seq == 4 + h {
            super::logging::said(
                &["credit-drop"],
                &[std::format!(
                    "INFO credit-drop state=ends creator=1 fact={} cause=passed",
                    super::logging::name(&e)
                )],
            );
            super::logging::listen();
        }
    }
    super::logging::said::<&str>(&["credit-drop"], &[]);
}

#[test]
fn credits_to_the_equivocator_are_dropped_inside_the_horizon() {
    let (mut bc, _, a3, y) = twin_chain();
    let e = fact_on(&bc, &a3, &y);
    assert_eq!(receive(&mut bc, &e), ReceiveBlockOutcome::AcceptedSilently);
    // Node #0's next block voting twice for node #1.
    let five = alt(5, e.view().hash(), 0, 0, 2, 31, false);
    assert_eq!(
        receive(&mut bc, &five),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&bc), (5, five.view().hash()));
    assert_eq!(bc.vote_engine.accumulated_vote_of(1), 0, "no credit");

    // Control: the same votes without a fact block are credited — once,
    // under the per-target cap (DEC-176).
    let (mut control, _, _, a3) = two_creator_chain();
    let four = alt(4, a3.view().hash(), 0, 0, 2, 31, false);
    assert_eq!(
        receive(&mut control, &four),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(control.vote_engine.accumulated_vote_of(1), 1000);
}

/// The set reads exactly `[b − H, b − 1]`: a fact block `H` below the block
/// counts, one further down does not, whatever the window.
#[test]
fn the_credit_drop_reads_the_horizon_not_the_window() {
    let (mut bc, _, a3, y) = twin_chain();
    let e = fact_on(&bc, &a3, &y);
    assert_eq!(receive(&mut bc, &e), ReceiveBlockOutcome::AcceptedSilently);
    let e_idx = slot(&bc, &e);
    // A synthetic chain of plain entries above `e` (sequence 4).
    let mut parent = e_idx;
    let mut tips = std::vec::Vec::new();
    for seq in 5..=13u32 {
        let mut entry = BlockEntry::new([seq as u8; 32], parent, seq);
        entry.set_payload_type(PAYLOAD_TYPE_TRANSACTION);
        let idx = bc.blocks.next_free_index().expect("free");
        bc.blocks.insert_at(idx, entry);
        tips.push((seq, idx));
        parent = idx;
    }
    for (seq, idx) in tips {
        // The block above `idx` is `seq + 1`; it drops credits while `e`
        // (4) lies in `[seq + 1 − 8, seq]`.
        let expected = seq < 4 + 8; // b = seq + 1 ≤ e + H
        assert_eq!(
            CreditDrop::<_, TEST_MAX_BLOCKS, 16, TEST_UTXO_BYTES>::new(
                &bc.blocks,
                &bc.storage,
                &bc.slot_faults,
                idx,
                Some(8)
            )
            .excluded(1),
            expected,
            "b = {}",
            seq + 1
        );
        assert!(
            !CreditDrop::<_, TEST_MAX_BLOCKS, 16, TEST_UTXO_BYTES>::new(
                &bc.blocks,
                &bc.storage,
                &bc.slot_faults,
                idx,
                Some(8)
            )
            .excluded(0),
            "only c"
        );
    }
}

// --- FR59 / FR63 -----------------------------------------------------------

#[test]
fn a_restart_restamps_the_fact_block() {
    let (mut bc, _, a3, y) = twin_chain();
    let e = fact_on(&bc, &a3, &y);
    assert_eq!(receive(&mut bc, &e), ReceiveBlockOutcome::AcceptedSilently);
    let mut bc = restart(bc);
    let (outcome, _) = bc.initialize_from_storage(0);
    assert_eq!(
        outcome,
        InitOutcome::ResumedReady,
        "the FR3 pass accepts the fact block"
    );
    let entry = bc
        .blocks
        .get(bc.blocks.find(4, &e.view().hash()).expect("rebuilt"))
        .expect("held");
    assert_eq!(entry.payload_type(), PAYLOAD_TYPE_TWIN_FACT);
    assert_eq!(entry.equivocator_filter(), Some(1));
}

/// AR16 (FR63): one stream — a twin, the fact block, a block with votes for
/// the equivocator — replayed twice gives equal outcomes, heads and votes.
#[test]
fn twin_resolution_is_replay_deterministic() {
    let run = || {
        let (mut bc, _, a2, a3) = two_creator_chain();
        let y = twin_y(&a2);
        let mut outcomes = std::vec::Vec::new();
        outcomes.push(receive(&mut bc, &y));
        let e = fact_on(&bc, &a3, &y);
        outcomes.push(receive(&mut bc, &e));
        let five = alt(5, e.view().hash(), 0, 0, 2, 31, false);
        outcomes.push(receive(&mut bc, &five));
        let votes: std::vec::Vec<u32> = (0..2)
            .map(|n| bc.vote_engine.accumulated_vote_of(n))
            .collect();
        (outcomes, head_of(&bc), votes, bc.active_branch_value)
    };
    let first = run();
    assert_eq!(first.1.0, 5);
    assert_eq!(first, run());
}

/// AR16 over the late fact block at `s + H`: equal outcomes, heads and votes
/// on a replay.
#[test]
fn penalty_streams_are_replay_deterministic() {
    let penalty = || {
        let (mut bc, a2, head) = long_chain(10);
        let y = twin_y(&a2);
        let fact = fact_at(&bc, 10, head, &y);
        let outcomes = [receive(&mut bc, &y), receive(&mut bc, &fact)];
        let votes = [0, 1].map(|n| bc.vote_engine.accumulated_vote_of(n));
        (outcomes, head_of(&bc), votes, bc.active_branch_value)
    };
    assert_eq!(penalty(), penalty());
}

/// FR72: the fact block's snapshot carries the vote the equivocator banked
/// between its twin and the fact block, and undoing the block restores it. In
/// this two-node world the fact block's creator is the equivocator itself
/// (the top), so its creator reset and the twin reset coincide; the vote
/// crate's own test observes the twin reset alone, and
/// `twin_producer.rs`'s `fr72_is_undone_and_reapplied_across_a_real_switch` the
/// inverse on a real FR23 switch (Story 8.7 AC6).
#[test]
fn the_snapshot_restores_credits_banked_since_the_twin() {
    let (mut bc, _, a3, y) = twin_chain();
    // Node #0's block voting twice for node #1 (the equivocator).
    let b4 = alt(4, a3.view().hash(), 0, 0, 2, 61, false);
    assert_eq!(receive(&mut bc, &b4), ReceiveBlockOutcome::AcceptedSilently);
    let banked = bc.vote_engine.accumulated_vote_of(1);
    assert_eq!(banked, 1000, "two votes, one credit (DEC-176)");
    let e = fact_on(&bc, &b4, &y);
    let snapshot = TwinFactView::from_payload(e.view().payload())
        .expect("frames")
        .snapshot();
    assert_eq!(snapshot, vote_snapshot(banked));
    assert_eq!(receive(&mut bc, &e), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(bc.vote_engine.accumulated_vote_of(1), 0, "the twin reset");
    // The inverse: undoing the fact block restores the banked credits.
    let bytes = std::vec::Vec::from(e.serialized_bytes());
    let parent = slot(&bc, &b4);
    let h = bc.verification_horizon();
    let drop = CreditDrop::<_, TEST_MAX_BLOCKS, 16, TEST_UTXO_BYTES>::new(
        &bc.blocks,
        &bc.storage,
        &bc.slot_faults,
        parent,
        h,
    );
    let view = BlockView::from_bytes(&bytes).ok().expect("parses");
    bc.vote_engine
        .undo_block(view, |node| drop.excluded(node), None, None)
        .expect("undoes");
    assert_eq!(bc.vote_engine.accumulated_vote_of(1), banked);
}

/// I-43 rule 4 end to end: once a fact block for `(1, 3)` is on the
/// branch, a second one for `(1, 3)` in the window is refused.
#[test]
fn a_second_fact_block_for_one_conflict_is_refused() {
    let (mut bc, _, a3, y) = twin_chain();
    let e = fact_on(&bc, &a3, &y);
    assert_eq!(receive(&mut bc, &e), ReceiveBlockOutcome::AcceptedSilently);
    let again = fact_on(&bc, &e, &y);
    assert_eq!(
        fact_reason(&mut bc, &again),
        Some(ValidationReason::TwinFactWindow)
    );
}

/// DEC-280 on a build whose node ids exceed 16 bits (`MAX_NODES = 70 000`,
/// the predicate's own parameter): a filter match is confirmed by reading the
/// fact block. The equivocator is node #1, so node 65 537 (low 16 bits 1)
/// matches the filter and is refused by the read; a failed read is a fault,
/// and `reads_hold` reports it before any engine step.
#[test]
fn a_wide_build_confirms_a_filter_match_by_reading_the_block() {
    let (mut bc, _, a3, y) = twin_chain();
    let e = fact_on(&bc, &a3, &y);
    assert_eq!(receive(&mut bc, &e), ReceiveBlockOutcome::AcceptedSilently);
    let e_idx = slot(&bc, &e);
    let mut parent = e_idx;
    for seq in 5..=6u32 {
        let mut entry = BlockEntry::new([seq as u8; 32], parent, seq);
        entry.set_payload_type(PAYLOAD_TYPE_TRANSACTION);
        let idx = bc.blocks.next_free_index().expect("free");
        bc.blocks.insert_at(idx, entry);
        parent = idx;
    }
    let wide = CreditDrop::<_, TEST_MAX_BLOCKS, 70_000, TEST_UTXO_BYTES>::new(
        &bc.blocks,
        &bc.storage,
        &bc.slot_faults,
        parent,
        Some(8),
    );
    assert!(wide.excluded(1), "the read confirms c = 1");
    assert!(
        !wide.excluded(65_537),
        "a 16-bit collision, refused by the read"
    );
    assert!(!wide.excluded(2));
    assert!(!wide.faulted());
    let narrow = CreditDrop::<_, TEST_MAX_BLOCKS, 16, TEST_UTXO_BYTES>::new(
        &bc.blocks,
        &bc.storage,
        &bc.slot_faults,
        parent,
        Some(8),
    );
    assert!(narrow.excluded(1), "the filter is the id");

    // A fact entry whose block cannot be read: the confirm read fails.
    let mut ghost = BlockEntry::new([0xEE; 32], parent, 7);
    ghost.set_payload(&e.view());
    let ghost_idx = bc.blocks.next_free_index().expect("free");
    bc.blocks.insert_at(ghost_idx, ghost);
    let faulty = CreditDrop::<_, TEST_MAX_BLOCKS, 70_000, TEST_UTXO_BYTES>::new(
        &bc.blocks,
        &bc.storage,
        &bc.slot_faults,
        ghost_idx,
        Some(8),
    );
    let five = alt(8, [0xEE; 32], 0, 0, 2, 31, false);
    assert!(
        !faulty.reads_hold(&five.view(), None),
        "the pre-check reports the fault"
    );
    assert!(faulty.faulted());
    let unread = CreditDrop::<_, TEST_MAX_BLOCKS, 70_000, TEST_UTXO_BYTES>::new(
        &bc.blocks,
        &bc.storage,
        &bc.slot_faults,
        ghost_idx,
        Some(8),
    );
    assert!(!unread.excluded(1), "a failed read answers not excluded");
    assert!(unread.faulted(), "and raises the fault");
    assert_eq!(
        bc.slot_faults.corrupt.get(),
        NONE_REF,
        "an absent slot is not noted"
    );

    // Story 9.9: the one read beside `read_slot` notes a corrupt slot too.
    let noted = SlotFaults::new();
    let storage = FaultyStorage {
        inner: w6_storage(),
        failing_read_slot: e_idx,
        corrupt: true,
        fail_saves: false,
    };
    let corrupt = CreditDrop::<_, TEST_MAX_BLOCKS, 70_000, TEST_UTXO_BYTES>::new(
        &bc.blocks,
        &storage,
        &noted,
        e_idx,
        Some(8),
    );
    assert!(!corrupt.excluded(1));
    assert_eq!(noted.corrupt.get(), e_idx);
}

// --- DEC-501 (a): the deviation form ---------------------------------------

/// `block` (a fact block) re-signed with `key` under a deviation header
/// naming `first_voted` with `recorded`: its payload unchanged.
pub(super) fn as_deviation(block: &Block, first_voted: u32, recorded: u32, key: u8) -> Block {
    let view = block.view();
    let signer = Crypto::new([key; PRIVATE_KEY_SIZE]).ok().expect("key");
    let mut builder = BlockBuilder::new().header(BlockHeader {
        version: 1,
        sequence: view.sequence(),
        creator: view.creator(),
        mined_amount: 0,
        payload_type: 0,
        consumed_votes: view.consumed_votes(),
        first_voted_node: first_voted,
        consumed_votes_from_first_voted_node: recorded,
        previous_hash: view.previous_hash().try_into().expect("32 bytes"),
        signature: [0u8; SIGNATURE_SIZE],
    });
    builder
        .twin_fact_payload_mut(view.payload().len())
        .ok()
        .expect("fits")
        .copy_from_slice(view.payload());
    builder.build_signed(&signer).ok().expect("signs")
}

/// The Story 6.4 chain run on to #12 by its tops on `g` (node #0) and `l`
/// (the local node #5), and node #5's deviation-form fact block `d` at
/// `q = 13 = s + H` proving node #3's twin `y` of `a5` (`c = 3`, `s = 5`),
/// its `first_voted_node` the top at #12 (node #4; #5 is not the top
/// there); `l` holds `d` as its head. Returns `g`, `l`, the run, `d` and the
/// top.
fn deviation_fact_world() -> (SupportChain, SupportChain, std::vec::Vec<Block>, Block, u32) {
    // The local node, not the top at #12 (node #4 is, on the support chain
    // whose registrations vote for node #1, DEC-190).
    const K: u32 = 5;
    let (mut g, mut l, [_, _, _, _, a4, a5]) = support_chain(K);
    let y = resign(
        &tx_block(5, a4.view().hash(), 0, votes_for(5, 2, 1, 9_999)),
        3,
        a5.view().consumed_votes(),
        key_of(3),
    );
    let mut run: std::vec::Vec<Block> = std::vec::Vec::new();
    for seq in 6..=12u32 {
        let top = g.vote_engine.top_creator().expect("top");
        let block = normal_after(&g, run.last().unwrap_or(&a5), top, 600 + u64::from(seq));
        for node in [&mut g, &mut l] {
            assert_eq!(receive(node, &block), ReceiveBlockOutcome::AcceptedSilently);
        }
        run.push(block);
    }
    let prev = run.last().expect("12");
    let top = g.vote_engine.top_creator().expect("top");
    assert_ne!(top, K, "precondition: a deviation");
    let snapshot = |n| vote_snapshot(g.vote_engine.accumulated_vote_of(n));
    let normal = fact_with(
        13,
        prev.view().hash(),
        K,
        key_of(K),
        snapshot(K),
        &y,
        snapshot(3),
    );
    let d = as_deviation(&normal, top, snapshot(top), key_of(K));
    assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&l), (13, d.view().hash()));
    (g, l, run, d, top)
}

/// P1, DEC-501 (a): a fact block in deviation form (node #5 under the top,
/// [`deviation_fact_world`]) is an ordinary deviation: its supporters back
/// it through the deviation's intake, its proposer builds the approval over
/// the deviation's subgroup, and a validator accepts that approval.
#[test]
fn a_penalty_only_fact_block_in_deviation_form_is_an_ordinary_deviation() {
    let (mut g, mut l, run, d, _) = deviation_fact_world();
    let proposer = d.view().creator();
    let d_idx = slot(&l, &d);
    assert!(
        l.open_approval(d_idx).is_ok(),
        "the deviation's accumulator opens"
    );
    let members = l.approval.members().to_vec();
    let r_eff = members.len() / 2 + 1;
    for &member in &members[..r_eff] {
        assert_eq!(
            intake(&mut l, &support_by(member, proposer, 13, d.view().hash())),
            ReceiveSupportOutcome::Accepted,
            "member {member}: the deviation's intake"
        );
    }
    let e = l.build_evidence_block(d_idx).expect("evidence");
    // A member, fed the same chain, supports `d` through the deviation's arm.
    let (_, mut v, _) = support_chain(members[0]);
    for block in &run {
        assert_eq!(
            receive(&mut v, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    set_grace_admits(true);
    let support = support_for(&mut v, &d);
    set_grace_admits(false);
    assert!(support.is_some(), "the deviation's support");
    for block in [&d, &e] {
        assert_eq!(
            receive(&mut g, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(head_of(&g), (14, e.view().hash()), "the approval passes");
}

/// Story 8.7 AC7 (F5, C3; DEC-183, M8) — a fact block in deviation form
/// gets the ordinary deviation's `u` stop: once a validated block of the top
/// `u` stands at `p` on `p − 1`, the accumulator's read half is dead, as for
/// any deviation (the twin retries' exemption went with them, DEC-503).
#[test]
fn a_deviation_form_fact_block_gets_the_ordinary_u_stop() {
    let (g, mut l, run, d, top) = deviation_fact_world();
    let d_idx = slot(&l, &d);
    assert!(l.open_approval(d_idx).is_ok());
    assert!(
        l.approval_live_reads_with(d_idx, Some(top)).is_ok(),
        "live before u's block"
    );
    let u_block = normal_after(&g, run.last().expect("12"), top, 777);
    assert!(matches!(
        receive(&mut l, &u_block),
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    assert_eq!(verified(&l, &u_block), Some(true), "validated");
    assert!(
        l.approval_live_reads_with(d_idx, Some(top)).is_err(),
        "u's block at p stops it"
    );
}
