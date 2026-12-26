//! `staged_validation.rs` — FR9 three-status / three-tier staged validation.
//!
//! Story 4.2 scope: the **FR9 status model** and the **Tier 1 intake gating**
//! check set. Tier 2 (Connected
//! promotion) and Tier 3 (Active promotion) are *declared* here — their
//! predicates are documented and the status-transition map is a concrete
//! function ([`is_legal_transition`]) — but their **drivers are tagged
//! forward**: no Connected/Active promotion is executed anywhere in Epic 4.
//! Tier 2 ancestry/lookup completion is realized by the FR3 processing pass
//! (Epic 5), the Ready head extension (Story 6.0), the Ready side-block Tier 2
//! (Story 6.1, `Blockchain::tier2_check` in `api/forward.rs` — it reads storage, so it
//! is not one of this module's stateless checks) and FR23 chain-switch (6.3);
//! Tier 3 derived-state replay by the same paths plus transaction/balance/UTXO
//! validation (Epic 7).
//!
//! **Statelessness.** Architecture §4.2 characterizes this module as
//! "stateless tier 1/2/3 checks." The check functions here hold that property
//! literally: they operate purely over passed-in references (block bytes, the
//! node-zero trust anchor, the durable-locked chain-config, and a `crypto`
//! handle) and own no mutable state. (Story 4.2 originally carried a
//! signature-verification cache as `Blockchain` state passed in by `&mut`; it
//! was removed by design — see [`verify_signature_bytes`].)
//!
//! **FR16 "store unless exact evidence."** Tier 1 rejects a block *only* on
//! evidence derivable from the block bytes alone (plus the durable-locked
//! chain-config). Anything that would need not-yet-available state — a
//! non-genesis block-creator's public key, a UTXO input's referenced-output
//! amount — is **not** exact evidence at Tier 1 and defers to Tier 2/3. This
//! is why the block-creator signature check is opportunistic (and ready-state
//! only, so absent from Epic 4's collecting focus) and why the complex-tx
//! `sum(inputs) ≥ sum(outputs)` check runs only when every input amount is
//! locally resolvable.

use moonblokz_chain_types::{
    ApprovalView, BlockView, ComplexTransactionView, PAYLOAD_TYPE_APPROVAL, PAYLOAD_TYPE_BALANCE,
    PAYLOAD_TYPE_CHAIN_CONFIG, PAYLOAD_TYPE_TRANSACTION, PAYLOAD_TYPE_TWIN_FACT, TransactionView,
    TwinFactView,
};
use moonblokz_configuration::ChainConfigError;
use moonblokz_crypto::{
    CryptoTrait, PUBLIC_KEY_SIZE, PublicKey, PublicKeyTrait, Signature, SignatureTrait,
};

use crate::api::ValidationReason;
use crate::snake_chain::SEQUENCE_CEILING;

/// The only block header `version` the MVP supports (FR9 Tier 1). chain-types
/// already rejects `version == 0` at parse; Tier 1 restricts to the supported
/// set, currently `{1}`.
pub(crate) const SUPPORTED_VERSION: u8 = 1;

/// Node #0's canonical id — the FR69 trust-anchor subject and the FR6 /
/// FR54 permanent self-vote exception's node.
const NODE_ZERO_ID: u32 = 0;

/// FR9 stored-status of a block in the retained block-tree. **`Invalid` is
/// deliberately not a variant** — it is a *terminal classification*, never a
/// stored status: a block entering Invalid is atomically removed from the
/// tree, so no `BlockEntry` ever holds it. Stored in `BlockEntry.flags`
/// bits 1-2 (see `blocks.rs`).
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockStatus {
    /// Bytes parse, `payload_type` is a known schema, every applicable Tier 1
    /// gating check passed. The only status assigned in Epic 4.
    Stored,
    /// A Stored block whose ancestry reaches the active chain and which passed
    /// Tier 2 — a side block in Ready, set by the Story 6.1 side-branch
    /// driver or at intake when its parent is Connected or Active
    /// (`Blockchain::tier2_check`, `api/forward.rs`).
    Connected,
    /// A block on the selected active chain, Tier 3-verified: promoted by the
    /// FR3 pass or a Ready head extension (from Stored), or by an FR23 chain
    /// switch's replay (from Connected); a switch demotes the abandoned branch
    /// back to Connected (Story 6.3).
    Active,
}

/// The FR9 status-transition map. Returns whether `from → to` is one of the
/// declared legal promotion/demotion edges. **A reference map, not an
/// enforcement point:** the drivers set statuses through the narrow
/// `BlockTable::set_status` — the FR3 processing pass and the Ready head
/// extension (`Stored → Active`), the side-branch driver (`Stored →
/// Connected`), and the FR23 chain switch (`Connected → Active`, `Active →
/// Connected`, Story 6.3); the tests hold the map to that set. The deletion edges
/// (`Stored/Connected/Active → terminal Invalid removal`) are not modeled as
/// status transitions — entering Invalid *is* removal from the tree, so it has
/// no target status; those paths are Tier 1 gating failure (this story), Tier
/// 2/3 gating failure, and FR5/FR8/FR17/FR19/FR57 (later epics).
#[allow(dead_code)] // a reference map exercised by tests (see above).
pub(crate) fn is_legal_transition(from: BlockStatus, to: BlockStatus) -> bool {
    use BlockStatus::{Active, Connected, Stored};
    matches!(
        (from, to),
        (Stored, Connected)  // Tier 2 promotion
            | (Connected, Active)  // Tier 3 promotion (chain-switch / forward-extension)
            | (Stored, Active)     // FR3 processing-pass one-step promotion
            | (Active, Connected) // FR23 chain-switch demotion to side-branch
    )
}

/// Exact-evidence-of-invalidity forms produced by [`tier1_gate`] (FR16 / FR9
/// Tier 1). Story 4.3 maps each to a `ReceiveBlockOutcome::Rejected(RejectReason)`
/// discriminant. This is the caller-visible "failing exact-evidence form" of
/// AC5.
#[allow(dead_code)] // some variants are produced only once later stories exercise their paths.
pub(crate) enum Tier1Failure {
    /// Header `version` outside the supported set.
    UnsupportedVersion,
    /// `payload_type` matches no known schema (∉ {1,2,3,4}).
    UnknownPayloadType,
    /// A managed payload does not parse coherently — the declared item count
    /// disagrees with the bytes actually present, a transaction/input/output
    /// is truncated, or bytes follow the payload's framed length. (The chain-types iterators stop silently on truncation;
    /// this is where the deferred Story 1.1/1.4 payload-coherence watch-item
    /// is enforced.)
    MalformedPayload,
    /// The block is larger than the **locked chain's** `block_size_limit` (AC8):
    /// exact evidence. A block above this build's capacity never reaches
    /// intake — `BlockView::from_bytes` refuses it — so it is a local refusal,
    /// never this (DEC-225).
    BlockTooLarge,
    /// `sequence == SEQUENCE_CEILING` (`u32::MAX`) — FR53 (ii): the reserved
    /// ceiling sentinel is exact evidence of invalidity and is rejected at
    /// intake regardless of linkage.
    SequenceCeiling,
    /// FR6: a `payload_type=1` block contains both ≥1 registration (`type=2`)
    /// and ≥1 complex (`type=3`) transaction.
    RegistrationComplexMutualExclusion,
    /// `block.sequence ≤ anchor_sequence` for a node-transfer, a registration
    /// (DEC-356) or a complex-tx balance input (FR9 Tier 1 intake
    /// monotonicity).
    AnchorSequenceNotBeforeBlock,
    /// An anchor below the window tail of the block's parent,
    /// `anchor < max(0, s − W)`, once `W` is durably locked (DEC-174, I-45).
    AnchorBelowWindow,
    /// A complex transaction's output amounts, or its declared input amounts
    /// (balance and UTXO), sum beyond `u64::MAX`.
    AmountOverflow,
    /// A complex transaction with no output (DEC-308, I-55), with or without
    /// inputs: one with inputs would only burn them into the fee, and an empty
    /// zero-input one is never a carry-forward, because no FR51 obligation
    /// arises unless an unspent output exceeds the custodian fee (DEC-330).
    ComplexWithoutOutput,
    /// FR51's shape, decided from the bytes in every phase (DEC-546,
    /// DEC-547): a zero-input complex transaction — the carry-forward — with a
    /// balance output or a non-zero `vote`, or a transaction block holding more
    /// than one (FR51 (vi)).
    CarryForwardMalformed,
    /// `block.sequence ≤ block_sequence` for a complex-tx UTXO input: the
    /// referenced output's block is not a strict ancestor (ADR-016 causality).
    UtxoInputNotBeforeBlock,
    /// FR9 Tier 1 header vote form (Story 6.2 D6, DEC-157): a normal block
    /// (`first_voted_node == creator`) with a non-zero
    /// `consumed_votes_from_first_voted_node`, or a deviation block whose
    /// `consumed_votes` exceeds it. Every valid block satisfies the form in
    /// every phase (the FR37 pre-credit snapshots and FR38, DEC-156).
    VoteHeaderForm,
    /// FR9 Tier 1 case (2) (Story 6.2 D6, DEC-157): in ready state, the block
    /// creator signature fails against a key that is the same on every branch
    /// that can connect (node #0, or a node seeded at or below `S_tail`).
    /// Produced in `Blockchain::tier1_admit_at`, which holds the key state.
    CreatorSignatureInvalid,
    /// FR6 no-self-vote: a transaction's `initializer` equals its `vote`
    /// (outside the permanent node-#0 and block-#0 exceptions).
    SelfVote,
    /// A complex transaction with inputs whose declared input amounts (balance
    /// and UTXO) sum to less than its output amounts.
    InputsLessThanOutputs,
    /// A complex transaction with two UTXO inputs naming the same output
    /// `(block_sequence, output_index)`: the second can never spend it, on any
    /// chain (Story 7.3 code review, RD3).
    DuplicateUtxoInput,
    /// A transaction block whose UTXO outputs, summed over all its complex
    /// transactions, exceed the enforceable `max_block_utxo_output` (I-07,
    /// DEC-132): the locked value, or the available-UTXO bitfield width before
    /// the durable lock.
    TooManyUtxoOutputs,
    /// A registration's `new_key_signature` does not verify over its
    /// `new_public_key` (or the key/signature bytes are malformed).
    InvalidNewKeySignature,
    /// FR69 (i): a registration with `new_node_id == 0` carries
    /// `new_public_key ≠ node_zero_public_key`.
    NodeZeroRegistrationKeyMismatch,
    /// FR69 (ii): a balance block NodeInfo entry with `owner == 0` carries
    /// `public_key ≠ node_zero_public_key`.
    NodeZeroBalanceKeyMismatch,
    /// FR69 (iii): a chain-config block's FR7 content-signature fails to
    /// verify against `node_zero_public_key`. Produced by
    /// [`tier1_chain_config_block`] on **every** chain-config block at intake
    /// (Story 5.9) — the check needs only the block bytes and the trust anchor,
    /// so it is state-free and runs irrespective of connected ancestry, FR50
    /// balance coverage, or the FR8 tentative-vs-durable state.
    ChainConfigContentSignatureInvalid,
    /// FR8/FR16: a chain-config block's FR7 content-signature verified, but the
    /// configuration module refused the **content** — malformed framing, an
    /// identifier this firmware does not allocate, a value-width or value-form
    /// error, or one of the three structural bound violations (Story 5.7, AC4).
    ///
    /// Exact evidence of invalidity, so the block does not enter durable storage
    /// and no tentative configuration remains loaded (FR8). Produced in
    /// `Blockchain::tier1_admit_at` rather than the state-free `tier1_gate`: only
    /// the configuration module parses content (FR56), and reaching it needs
    /// `&mut self` for the load.
    ///
    /// Raised for **every** chain-config block, not only the one that loads. A
    /// block arriving while a configuration is already held is not loaded — FR8
    /// forbids overriding the tentative — but its content is still evaluated
    /// through the module's pure acceptance pass, because FR8 says a bound
    /// violation "shall not enter durable storage" without qualification, and
    /// because storing it otherwise would make retention depend on arrival order.
    ChainConfigContentRejected(ChainConfigError),
    /// Story 5.1 single-genesis guard: a distinct `sequence == 0` block arrived
    /// while the active chain is already anchored (`active_chain_head_idx !=
    /// NONE_REF`). There is structurally exactly one genesis anchor, so a later
    /// distinct genesis is rejected as exact evidence (FR16) rather than admitted
    /// — admitting it would either reseat the anchor (the Story-4.4 defect) or
    /// create a perpetual-recovery `sequence == 0` Stored orphan. Produced in
    /// `Blockchain::tier1_admit_at` (it needs `active_chain_head_idx`, so it cannot
    /// live in the state-free `tier1_gate`). Authenticity is the next check in
    /// `tier1_admit_at`: the first block #0's creator signature against the trust
    /// anchor (DEC-270, Story 6.10).
    DuplicateGenesis,
    /// FR54 / DEC-269 (Story 6.10): a `sequence == 0` block that is not exactly
    /// the fixed block #0 description ([`is_genesis_zero_shape`]), or a
    /// registration of `new_node_id == 0` in a block at any other sequence —
    /// node #0 is registered only by block #0. Exact evidence in every phase.
    GenesisShape,
    /// FR16 / FR27 (Story 6.7 AC4, D4): a block whose parent is held — outside
    /// Ready, or a Stored parent in Ready — breaks a rule of the open deviation
    /// run below it (another creator, a non-override header, a misplaced
    /// evidence block, the run bound) or the FR48 clean slot once the
    /// configuration is locked (the slot rule also when the ancestry cannot be
    /// read). Produced in `tier1_admit_at` from the block and its ancestry, before
    /// the write.
    DeviationRun(ValidationReason),
}

// ---------------------------------------------------------------------------
// Signature verification (FR9 Tier 1)
// ---------------------------------------------------------------------------

/// Verify `signature_bytes` over `preimage` against `public_key_bytes` by
/// converting the wire bytes to the concrete crypto types and calling
/// `crypto.verify_signature`. Malformed signature or key bytes cannot form a
/// valid signature, so they resolve to `false` (exact evidence at the call
/// site). `verify_signature` is deterministic in `(message, signature,
/// public_key)`, so this call is itself replay-deterministic (FR63).
///
/// (Story 4.2 originally memoized this behind a signature-verification cache;
/// the cache was removed by design — block-tree `(sequence, hash)` dedup
/// already prevents duplicate-arrival re-verification before Tier 1 runs, and
/// the residual same-object Tier 1 → Tier 3 / chain-switch re-verification is
/// expected-rare given deterministic creator selection, so a ~3.6 KB
/// content-addressed cache did not earn its keep against the RAM budget.)
pub(crate) fn verify_signature_bytes<C: CryptoTrait>(
    crypto: &C,
    preimage: &[u8],
    signature_bytes: &[u8],
    public_key_bytes: &[u8],
) -> bool {
    match (
        Signature::new(signature_bytes),
        PublicKey::new(public_key_bytes),
    ) {
        (Ok(sig), Ok(pk)) => crypto.verify_signature(preimage, &sig, &pk),
        _ => false,
    }
}

/// Verifies a proof of possession for a public key given as raw bytes.
/// Malformed key or proof bytes fail closed (`false`), like
/// [`verify_signature_bytes`].
fn verify_possession_bytes<C: CryptoTrait>(
    crypto: &C,
    public_key_bytes: &[u8],
    proof_bytes: &[u8],
) -> bool {
    match (
        PublicKey::new(public_key_bytes),
        Signature::new(proof_bytes),
    ) {
        (Ok(pk), Ok(proof)) => crypto.verify_possession(&pk, &proof),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Tier 1 gating (FR9 Tier 1 / FR16, AC2/AC3/AC8)
// ---------------------------------------------------------------------------

/// Runs the full FR9 Tier 1 gating-check set over `block`, evaluable from the
/// block bytes alone plus the durable-locked chain-config (`block_size_limit`,
/// `max_utxo_outputs`; each falls back to a structural bound before the lock;
/// `w`, the window for DEC-174's anchor lower bound, is `None` before it).
/// Returns `Ok(())` when no exact evidence of invalidity exists (the block is
/// admissible at `Stored`), or the first exact-evidence [`Tier1Failure`].
///
/// Stateless over passed-in references — no argument is mutated.
#[allow(dead_code)] // consumed by `Blockchain::tier1_admit_at` (api/admission.rs).
pub(crate) fn tier1_gate<C: CryptoTrait>(
    block: &BlockView,
    node_zero_public_key: &[u8; PUBLIC_KEY_SIZE],
    block_size_limit: u32,
    max_utxo_outputs: u16,
    w: Option<u32>,
    crypto: &C,
) -> Result<(), Tier1Failure> {
    // Header-level checks (payload-independent).
    if block.version() != SUPPORTED_VERSION {
        return Err(Tier1Failure::UnsupportedVersion);
    }
    if block.sequence() == SEQUENCE_CEILING {
        return Err(Tier1Failure::SequenceCeiling); // FR53 (ii)
    }
    if block.len() > block_size_limit as usize {
        return Err(Tier1Failure::BlockTooLarge); // AC8 (durable-locked config)
    }
    // Header vote form (Story 6.2 D6, DEC-157): implied by the FR37 snapshots
    // and FR38 for every valid block, so it is exact evidence in every phase.
    let form_holds = if block.first_voted_node() == block.creator() {
        block.consumed_votes_from_first_voted_node() == 0
    } else {
        block.consumed_votes() <= block.consumed_votes_from_first_voted_node()
    };
    if !form_holds {
        return Err(Tier1Failure::VoteHeaderForm);
    }

    // FR54 (DEC-269): the bootstrap exceptions need sequence **and** content.
    // Block #0's content is fixed and readable from its bytes plus the trust
    // anchor, so a sequence-0 block that is not exactly that description is
    // refused here, in every phase, before anything is written. Every block in
    // the tree therefore satisfies `sequence == 0 ⇒ genesis shape`, and the
    // waivers below and the per-block step's genesis branches stay keyed on the
    // sequence alone. Block #1's content half (the configuration the chain
    // commits to) is candidate-relative and is judged by the per-block step.
    let is_genesis_block_zero = block.sequence() == 0;
    if is_genesis_block_zero && !is_genesis_zero_shape(block) {
        return Err(Tier1Failure::GenesisShape);
    }

    match block.payload_type() {
        PAYLOAD_TYPE_TRANSACTION => {
            tier1_transaction_block(block, node_zero_public_key, max_utxo_outputs, w, crypto)?;
        }
        PAYLOAD_TYPE_BALANCE => tier1_balance_block(block, node_zero_public_key)?,
        PAYLOAD_TYPE_CHAIN_CONFIG => tier1_chain_config_block(block, node_zero_public_key, crypto)?,
        PAYLOAD_TYPE_APPROVAL => tier1_approval_block(block)?,
        PAYLOAD_TYPE_TWIN_FACT => tier1_twin_fact_block(block)?,
        _ => return Err(Tier1Failure::UnknownPayloadType),
    }

    // No bytes after the payload's framed length, for every type (FR27 "no
    // trailing bytes", Story 6.6): the hash and the signature cover the whole
    // wire bytes, while FR59's restart recovers the block from its padded
    // slot by that framing (`content_length`). A block with trailing bytes
    // would be accepted live and lost at restart, its trimmed bytes no longer
    // verifying, which would cut a restarted node's chain below it.
    if block.content_length() != Some(block.len()) {
        return Err(Tier1Failure::MalformedPayload);
    }

    Ok(())
}

/// FR27 Tier 1 for approval evidence (DEC-195, Story 6.7 AC3): no signer bit
/// at a rank `≥ m`. The rest of FR27's Tier-1 structure is the framing that
/// [`tier1_gate`] applies to every type (`content_length() == Some(len())`):
/// the lengths, `m ≤ 2·MAX_AGGREGATED_SIGNATURES − 1`, `1 ≤ n ≤
/// MAX_AGGREGATED_SIGNATURES`, a Schnorr aggregate's `count == n`, the
/// `late_count` against the remaining length, and no trailing byte. A payload
/// that does not frame is left to that check. The bit rule lives here, not in
/// the framing, so FR59's restart (which does not re-run Tier 1) stays
/// padding-tolerant (D52).
fn tier1_approval_block(block: &BlockView) -> Result<(), Tier1Failure> {
    let Some(view) = ApprovalView::from_payload(block.payload()) else {
        return Ok(());
    };
    let used = usize::from(view.m()) % 8;
    match view.bitmap().last() {
        Some(last) if used != 0 && last >> used != 0 => Err(Tier1Failure::MalformedPayload),
        _ => Ok(()),
    }
}

/// FR71 Tier 1 for a twin fact block (Story 6.13 AC2, DEC-278, DEC-504):
/// the proof header names a defined payload type (1..=5, a fact block
/// included, DEC-483) and a sequence `≥ 1` below the fact block's own. The
/// fixed length is the framing [`tier1_gate`] applies to every type; a
/// payload that does not frame is left to that check. Every state-dependent
/// rule (I-43) is Tier 3's.
fn tier1_twin_fact_block(block: &BlockView) -> Result<(), Tier1Failure> {
    let Some(proof) = TwinFactView::from_payload(block.payload()) else {
        return Ok(());
    };
    let s = proof.sequence();
    // The proof names a block of a defined type, a fact block included
    // (DEC-483, widening the 6.13 review's 1..=4): a creator's two fact
    // blocks at one position are a conflict `(o, p, P')` of their own,
    // recorded and penalised like any other.
    if !(PAYLOAD_TYPE_TRANSACTION..=PAYLOAD_TYPE_TWIN_FACT).contains(&proof.proof_payload_type())
        || s == 0
        || s >= block.sequence()
    {
        Err(Tier1Failure::MalformedPayload)
    } else {
        Ok(())
    }
}

fn tier1_transaction_block<C: CryptoTrait>(
    block: &BlockView,
    node_zero_public_key: &[u8; PUBLIC_KEY_SIZE],
    max_utxo_outputs: u16,
    w: Option<u32>,
    crypto: &C,
) -> Result<(), Tier1Failure> {
    let payload = block.transactions().ok_or(Tier1Failure::MalformedPayload)?;
    let declared = payload.count() as usize;
    let block_sequence = block.sequence();

    let mut seen = 0usize;
    let mut has_registration = false;
    let mut has_complex = false;
    let mut carry_forwards = 0usize;
    let mut utxo_outputs = 0u32;

    for tx in payload.iter() {
        seen += 1;
        has_registration |= tx.as_registration().is_some();
        has_complex |= tx.as_complex().is_some();
        carry_forwards += usize::from(tx.as_complex().is_some_and(|cx| cx.input_count() == 0));
        utxo_outputs += tier1_transaction(&tx, block_sequence, w, node_zero_public_key, crypto)?;
    }

    // Payload coherence: the transaction iterator stops silently on a
    // truncated/malformed tail, so a short iteration means the declared count
    // over-reports the bytes actually present.
    if seen != declared {
        return Err(Tier1Failure::MalformedPayload);
    }

    // FR6 registration/complex mutual-exclusivity — evaluable from block bytes
    // alone; applies in every lifecycle state.
    if has_registration && has_complex {
        return Err(Tier1Failure::RegistrationComplexMutualExclusion);
    }

    // FR51 (vi) (DEC-520, DEC-546): one dropping block, one carry-forward.
    if carry_forwards > 1 {
        return Err(Tier1Failure::CarryForwardMalformed);
    }

    // I-07: the cap counts the block's whole UTXO-output stream, so no output
    // can fall outside the available-UTXO bitfield (DEC-132).
    if utxo_outputs > u32::from(max_utxo_outputs) {
        return Err(Tier1Failure::TooManyUtxoOutputs);
    }

    Ok(())
}

/// FR9 Tier 1 over one transaction in a block of sequence `block_sequence`
/// (Story 7.3 AC3): the one per-transaction rule set that the block gate and
/// FR14 intake share — intake calls it with `block_sequence = h + 1`. Returns
/// the transaction's UTXO-output count for the block-wide cap. `w` is the
/// enforceable window (`None` before the durable lock).
pub(crate) fn tier1_transaction<C: CryptoTrait>(
    tx: &TransactionView,
    block_sequence: u32,
    w: Option<u32>,
    node_zero_public_key: &[u8; PUBLIC_KEY_SIZE],
    crypto: &C,
) -> Result<u32, Tier1Failure> {
    let is_genesis_block_zero = block_sequence == 0;
    let vote = tx.vote();
    if let Some(nt) = tx.as_node_transfer() {
        check_anchor(nt.anchor_sequence(), block_sequence, w)?;
        check_no_self_vote(nt.initializer(), vote, is_genesis_block_zero)?;
        Ok(0)
    } else if let Some(reg) = tx.as_registration() {
        // DEC-356: a registration carries the transfer's window anchor.
        check_anchor(reg.anchor_sequence(), block_sequence, w)?;
        // DEC-269: node #0 is registered only by block #0 (FR54 (h), and
        // FR6's `watermark + 1` makes id 0 unreachable afterwards).
        if reg.new_node_id() == NODE_ZERO_ID && !is_genesis_block_zero {
            return Err(Tier1Failure::GenesisShape);
        }
        check_no_self_vote(reg.initializer(), vote, is_genesis_block_zero)?;
        // FR69 (i): node-#0 registration must carry the trust-anchor key.
        if reg.new_node_id() == NODE_ZERO_ID && reg.new_public_key() != &node_zero_public_key[..] {
            return Err(Tier1Failure::NodeZeroRegistrationKeyMismatch);
        }
        // new_key_signature is the new key's proof of possession (DEC-248):
        // a signature over its own public key in the proof domain. An ordinary
        // signature over the key bytes does not pass (the Schnorr domain is
        // the message prefix `MoonBlokz/pop`, BLS has its own DST).
        if !verify_possession_bytes(crypto, reg.new_public_key(), reg.new_key_signature()) {
            return Err(Tier1Failure::InvalidNewKeySignature);
        }
        Ok(0)
    } else if let Some(cx) = tx.as_complex() {
        tier1_complex_tx(&cx, vote, block_sequence, w)
    } else {
        // Unknown transaction discriminator: the iterator yielded a view
        // whose type is none of {node-transfer, registration, complex}.
        Err(Tier1Failure::MalformedPayload)
    }
}

/// The window anchor of a transfer, a registration (DEC-356) or a balance
/// input in a block of sequence `block_sequence`: strictly below the block
/// (FR9 Tier 1 intake monotonicity) and, once the window `W` is enforceable,
/// at or above the window tail of the block's parent, `max(0, s − W)`
/// (DEC-174, I-45), so the FR6 duplicate check over the window is complete.
/// Block #0 is exempt (FR54 (c)).
fn check_anchor(anchor: u32, block_sequence: u32, w: Option<u32>) -> Result<(), Tier1Failure> {
    if block_sequence == 0 {
        return Ok(());
    }
    if block_sequence <= anchor {
        return Err(Tier1Failure::AnchorSequenceNotBeforeBlock);
    }
    if w.is_some_and(|w| anchor < block_sequence.saturating_sub(w)) {
        return Err(Tier1Failure::AnchorBelowWindow);
    }
    Ok(())
}

/// DEC-308 (I-55): a complex transaction needs at least one output — the one
/// predicate Tier 1 and Story 7.3's FR14 intake share. Exact once the output
/// count is coherent with the bytes, which `TransactionView::from_bytes` and
/// Tier 1's output pass both guarantee.
pub(crate) fn complex_has_output(cx: &ComplexTransactionView) -> bool {
    cx.output_count() != 0
}

/// Tier 1 over one complex transaction; returns its UTXO-output count for the
/// block-wide cap.
fn tier1_complex_tx(
    cx: &ComplexTransactionView,
    vote: u32,
    block_sequence: u32,
    w: Option<u32>,
) -> Result<u32, Tier1Failure> {
    let is_genesis_block_zero = block_sequence == 0;
    let mut input_seen = 0u32;
    let mut declared_input_sum: u128 = 0;

    for (i, input) in cx.inputs().enumerate() {
        input_seen += 1;
        if let Some(bal) = input.as_balance() {
            check_anchor(bal.anchor_sequence(), block_sequence, w)?;
            check_no_self_vote(bal.initializer(), vote, is_genesis_block_zero)?;
            declared_input_sum = declared_input_sum.saturating_add(bal.amount() as u128);
        } else if let Some(utxo) = input.as_utxo() {
            // Causality is decidable from bytes, so Tier 1 owns it; the
            // processing-pass resolver only guards it.
            if block_sequence <= utxo.block_sequence() {
                return Err(Tier1Failure::UtxoInputNotBeforeBlock);
            }
            // Distinct outputs: decidable from the bytes, so Tier 1's.
            if cx
                .inputs()
                .take(i)
                .filter_map(|e| e.as_utxo())
                .any(|earlier| {
                    earlier.block_sequence() == utxo.block_sequence()
                        && earlier.output_index() == utxo.output_index()
                })
            {
                return Err(Tier1Failure::DuplicateUtxoInput);
            }
            // The declared amount (DEC-131); the FR6 pass checks it against
            // the referenced output.
            declared_input_sum = declared_input_sum.saturating_add(utxo.amount() as u128);
        } else {
            return Err(Tier1Failure::MalformedPayload);
        }
    }
    if input_seen != cx.input_count() as u32 {
        return Err(Tier1Failure::MalformedPayload);
    }

    // Output pass (always, for coherence; amounts used only for the sum rule).
    let mut output_seen = 0u32;
    let mut utxo_outputs = 0u32;
    let mut output_sum: u128 = 0;
    for output in cx.outputs() {
        output_seen += 1;
        if let Some(u) = output.as_utxo() {
            utxo_outputs += 1;
            output_sum = output_sum.saturating_add(u.amount() as u128);
        } else if let Some(b) = output.as_balance() {
            // DEC-546: a carry-forward reproduces unspent UTXO outputs only.
            if input_seen == 0 {
                return Err(Tier1Failure::CarryForwardMalformed);
            }
            output_sum = output_sum.saturating_add(b.amount() as u128);
        } else {
            return Err(Tier1Failure::MalformedPayload);
        }
    }
    if output_seen != cx.output_count() as u32 {
        return Err(Tier1Failure::MalformedPayload);
    }
    // Both sums are decidable from the bytes, so their `u64` bound is Tier 1's
    // (DEC-011); the FR6 pass relies on it.
    if output_sum > u128::from(u64::MAX) || declared_input_sum > u128::from(u64::MAX) {
        return Err(Tier1Failure::AmountOverflow);
    }
    if !complex_has_output(cx) {
        return Err(Tier1Failure::ComplexWithoutOutput);
    }

    // Zero-input complex tx (UTXO carry-forward, FR51) is exempt from the
    // structural sum rule entirely. Its vote credits nothing, so it is fixed
    // to node #0 (DEC-547): the carry-forward is a function of the dropping
    // block and the fee alone, with no grinding surface on the block hash.
    if input_seen == 0 {
        if vote != NODE_ZERO_ID {
            return Err(Tier1Failure::CarryForwardMalformed);
        }
        return Ok(utxo_outputs);
    }
    // Every input declares its amount (a UTXO input since DEC-131), so the
    // `sum(inputs) ≥ sum(outputs)` rule is decidable from the bytes and is Tier
    // 1's alone (DEC-011); the FR6 pass checks only that each declared UTXO
    // amount is the referenced output's.
    if declared_input_sum < output_sum {
        return Err(Tier1Failure::InputsLessThanOutputs);
    }

    Ok(utxo_outputs)
}

fn tier1_balance_block(
    block: &BlockView,
    node_zero_public_key: &[u8; PUBLIC_KEY_SIZE],
) -> Result<(), Tier1Failure> {
    let payload = block.balances().ok_or(Tier1Failure::MalformedPayload)?;
    let declared = payload.count() as usize;

    let mut seen = 0usize;
    for info in payload.iter() {
        seen += 1;
        // FR69 (ii): any NodeInfo entry for node #0 must carry the trust anchor.
        if info.owner() == NODE_ZERO_ID && info.public_key() != &node_zero_public_key[..] {
            return Err(Tier1Failure::NodeZeroBalanceKeyMismatch);
        }
        // DEC-541: an all-zero key is no key under any scheme (no proof of
        // possession exists for it) and is `NodeInfoState`'s "no key" mark: a
        // floor entry carrying it would seed a node without a key, which every
        // key reader takes for an unseeded one.
        if info.public_key().iter().all(|&byte| byte == 0) {
            return Err(Tier1Failure::MalformedPayload);
        }
    }
    if seen != declared {
        return Err(Tier1Failure::MalformedPayload);
    }
    Ok(())
}

/// FR69 (iii) / FR7 chain-config content-signature verification — **DEFERRED**.
///
/// FR7 / FR69 (iii) chain-config content-signature gate (Story 5.9).
///
/// Verifies the envelope's content signature over the **content region** against
/// `node_zero_public_key`, the FR69 trust anchor. Two properties make this the
/// whole of FR7's "canonical bytes" requirement:
///
/// - The preimage is the envelope view's `content()` — the *unmodified
///   wire bytes* of the region, never a re-serialization. So the bytes verified
///   here are byte-for-byte the bytes node #0 signed, and FR7's replay
///   byte-identity (FR49) holds trivially rather than by a canonicalization rule
///   this crate would have to implement and keep in step.
/// - The framing walk in `from_payload` already rejects trailing or missing
///   bytes (`content_end + SIGNATURE_SIZE != payload.len()`), so the
///   content/signature split is unambiguous: there is exactly one way to read
///   this payload, hence exactly one preimage.
///
/// **Malformed before invalid.** A payload whose envelope does not frame carries
/// no content region to verify, so it is [`Tier1Failure::MalformedPayload`] and
/// is answered *before* the signature check — evidence about the block's shape
/// is more specific than evidence about its authenticity, and a `None` view has
/// no signature to test in the first place.
///
/// The FR6 block-creator signature requirement is independent of this check and
/// unchanged: a chain-config block carries node #0's signature over the content
/// *and* its creator's signature over the block.
pub(crate) fn tier1_chain_config_block<C: CryptoTrait>(
    block: &BlockView,
    node_zero_public_key: &[u8; PUBLIC_KEY_SIZE],
    crypto: &C,
) -> Result<(), Tier1Failure> {
    let view = block.chain_config().ok_or(Tier1Failure::MalformedPayload)?;
    if !verify_signature_bytes(
        crypto,
        view.content(),
        view.content_signature(),
        node_zero_public_key,
    ) {
        return Err(Tier1Failure::ChainConfigContentSignatureInvalid);
    }
    Ok(())
}

/// FR54's fixed block #0 description (DEC-269), from the block bytes alone:
/// all-zeros `previous_hash`, creator 0, zero `mined_amount` and vote-header
/// fields, a transaction payload of exactly the node #0 registration (vote,
/// anchor (DEC-356), initializer, `new_node_id`, price and fee 0) then the node #0 self-transfer
/// (vote, anchor, initializer, receiver, fee and comment 0, any amount). The
/// registration's key is the trust anchor and its proof of possession holds —
/// both checked by [`tier1_transaction_block`] (FR69 (i), DEC-248). This is the
/// layout `api::genesis::genesis_block_zero` builds. Called after the header
/// vote form, which already forces `consumed_votes_from_first_voted_node` to 0
/// once `first_voted_node == creator`; a transaction count that disagrees with
/// the two transactions read here is `MalformedPayload` in the same gate.
fn is_genesis_zero_shape(block: &BlockView) -> bool {
    let header_holds = block.previous_hash().iter().all(|byte| *byte == 0)
        && block.creator() == NODE_ZERO_ID
        && block.mined_amount() == 0
        && block.first_voted_node() == NODE_ZERO_ID
        && block.consumed_votes() == 0
        && block.payload_type() == PAYLOAD_TYPE_TRANSACTION;
    let Some(payload) = block.transactions().filter(|_| header_holds) else {
        return false;
    };
    let mut txs = payload.iter();
    let (Some(first), Some(second), None) = (txs.next(), txs.next(), txs.next()) else {
        return false;
    };
    let registration_holds = first.vote() == NODE_ZERO_ID
        && first.as_registration().is_some_and(|reg| {
            reg.anchor_sequence() == 0
                && reg.initializer() == NODE_ZERO_ID
                && reg.new_node_id() == NODE_ZERO_ID
                && reg.registration_price() == 0
                && reg.fee() == 0
        });
    let transfer_holds = second.vote() == NODE_ZERO_ID
        && second.as_node_transfer().is_some_and(|nt| {
            nt.anchor_sequence() == 0
                && nt.initializer() == NODE_ZERO_ID
                && nt.receiver() == NODE_ZERO_ID
                && nt.fee() == 0
                && nt.comment() == 0
        });
    registration_holds && transfer_holds
}

/// FR6 no-self-vote, its structural (Tier 1) half: a transaction's
/// `initializer` must not equal its `vote`, with two exceptions. (1) Block #0
/// is fully waived (FR54 exception (i)). (2) Node #0 voting for itself
/// (`initializer == 0`, `vote == 0`) passes here: it is valid only while node
/// #0 is the only registered node (DEC-190, I-13), which depends on the
/// pre-state, so the per-block step judges it (Story 7.3) — the exception that
/// keeps the first block after genesis buildable.
fn check_no_self_vote(
    initializer: u32,
    vote: u32,
    is_genesis_block_zero: bool,
) -> Result<(), Tier1Failure> {
    if is_genesis_block_zero {
        return Ok(());
    }
    if initializer == NODE_ZERO_ID && vote == NODE_ZERO_ID {
        return Ok(());
    }
    if initializer == vote {
        return Err(Tier1Failure::SelfVote);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use moonblokz_chain_types::{
        Block, BlockBuilder, BlockHeader, ComplexTransaction, HEADER_SIZE, MAX_BLOCK_SIZE,
        MAX_PAYLOAD_SIZE, NodeInfo, NodeTransfer, PAYLOAD_TYPE_BALANCE, PAYLOAD_TYPE_TRANSACTION,
        Registration,
    };
    use moonblokz_crypto::{Crypto, PRIVATE_KEY_SIZE, SIGNATURE_SIZE};

    /// Block-size limit used by the "normal" Tier 1 tests (the chain-config
    /// stub's `block_size_limit()`).
    const NORMAL_LIMIT: u32 = 2015;
    const UTXO_LIMIT: u16 = 256;
    const DUMMY_SIG: [u8; SIGNATURE_SIZE] = [0u8; SIGNATURE_SIZE];

    fn crypto(seed: u8) -> Crypto {
        Crypto::new([seed; PRIVATE_KEY_SIZE])
            .ok()
            .expect("valid test private key")
    }

    fn pubkey_bytes(c: &Crypto) -> [u8; PUBLIC_KEY_SIZE] {
        *c.public_key().serialize()
    }

    fn header(sequence: u32, payload_type: u8) -> BlockHeader {
        BlockHeader {
            version: 1,
            sequence,
            creator: 0,
            mined_amount: 0,
            payload_type,
            consumed_votes: 0,
            first_voted_node: 0,
            consumed_votes_from_first_voted_node: 0,
            previous_hash: [0u8; 32],
            signature: [0u8; SIGNATURE_SIZE],
        }
    }

    fn node_transfer_block(
        seq: u32,
        vote: u32,
        anchor: u32,
        initializer: u32,
        signer: &Crypto,
    ) -> Block {
        let nt = NodeTransfer::new_signed(vote, anchor, initializer, 9, 100, 1, 0, signer);
        let mut builder = BlockBuilder::new().header(header(seq, PAYLOAD_TYPE_TRANSACTION));
        builder
            .add_node_transfer(&nt)
            .ok()
            .expect("add node transfer");
        builder.build_signed(signer).ok().expect("build signed")
    }

    /// Raw header-only block bytes for header-level malformation tests
    /// (`BlockView::from_bytes` only checks `len ∈ [122, MAX_BLOCK_SIZE]` and `version != 0`).
    fn raw_block(version: u8, sequence: u32, payload_type: u8) -> [u8; HEADER_SIZE] {
        let mut b = [0u8; HEADER_SIZE];
        b[0] = version;
        b[1..5].copy_from_slice(&sequence.to_le_bytes());
        b[13] = payload_type;
        b
    }

    // --- AC7: transition map -------------------------------------------------

    #[test]
    fn transition_map_declares_legal_edges() {
        use BlockStatus::{Active, Connected, Stored};
        assert!(is_legal_transition(Stored, Connected));
        assert!(is_legal_transition(Connected, Active));
        assert!(is_legal_transition(Stored, Active));
        assert!(is_legal_transition(Active, Connected));
        // No self-edges and no illegal reversals.
        assert!(!is_legal_transition(Stored, Stored));
        assert!(!is_legal_transition(Active, Stored));
        assert!(!is_legal_transition(Connected, Stored));
    }

    // --- AC2: header-level Tier 1 checks (raw bytes) ------------------------

    #[test]
    fn tier1_rejects_unsupported_version() {
        let bytes = raw_block(2, 5, PAYLOAD_TYPE_APPROVAL);
        let block = BlockView::from_bytes(&bytes).ok().expect("parses");
        let c = crypto(1);
        assert_eq!(
            tier1_gate(
                &block,
                &pubkey_bytes(&c),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::UnsupportedVersion)
        );
    }

    #[test]
    fn tier1_rejects_unknown_payload_type() {
        let bytes = raw_block(1, 5, 9);
        let block = BlockView::from_bytes(&bytes).ok().expect("parses");
        let c = crypto(1);
        assert_eq!(
            tier1_gate(
                &block,
                &pubkey_bytes(&c),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::UnknownPayloadType)
        );
    }

    #[test]
    fn tier1_rejects_sequence_ceiling() {
        // FR53 (ii): sequence == u32::MAX is exact evidence.
        let bytes = raw_block(1, u32::MAX, PAYLOAD_TYPE_APPROVAL);
        let block = BlockView::from_bytes(&bytes).ok().expect("parses");
        let c = crypto(1);
        assert_eq!(
            tier1_gate(
                &block,
                &pubkey_bytes(&c),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::SequenceCeiling)
        );
    }

    #[test]
    fn tier1_rejects_oversized_block_against_config_limit() {
        // AC8: the block-size limit is the durable-locked chain-config value.
        let bytes = raw_block(1, 5, PAYLOAD_TYPE_APPROVAL); // len == HEADER_SIZE == 122
        let block = BlockView::from_bytes(&bytes).ok().expect("parses");
        let c = crypto(1);
        assert_eq!(
            tier1_gate(
                &block,
                &pubkey_bytes(&c),
                100, /* < 122 */
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::BlockTooLarge)
        );
    }

    // --- Story 6.7 AC3: the approval evidence's FR27 Tier-1 structure ------

    /// A real evidence block: subgroup `m`, signers at `ranks` (a real
    /// aggregate in the order given), `late` late entries. Returned as wire
    /// bytes so a test can mutate one field; Tier 1 does not verify the creator
    /// signature, so a mutated copy still reaches the field checks.
    fn evidence_bytes(m: u8, ranks: &[usize], late: u16) -> ([u8; MAX_BLOCK_SIZE], usize) {
        use moonblokz_chain_types::{
            APPROVAL_LATE_ENTRY_SIZE, APPROVAL_PREFIX_SIZE, approval_fixed_size,
        };
        use moonblokz_crypto::{
            AggregatedSignatureTrait, MAX_AGGREGATED_SIGNATURES, MultiSignature,
        };
        let message = b"evidence-tier1";
        let signers: [Crypto; MAX_AGGREGATED_SIGNATURES] =
            core::array::from_fn(|i| crypto(i as u8 + 1));
        let sigs: [MultiSignature; MAX_AGGREGATED_SIGNATURES] =
            core::array::from_fn(|i| signers[i].multi_sign(message));
        let keys: [[u8; PUBLIC_KEY_SIZE]; MAX_AGGREGATED_SIGNATURES] =
            core::array::from_fn(|i| pubkey_bytes(&signers[i]));
        let sig_refs: [&MultiSignature; MAX_AGGREGATED_SIGNATURES] =
            core::array::from_fn(|i| &sigs[i]);
        let key_refs: [&[u8; PUBLIC_KEY_SIZE]; MAX_AGGREGATED_SIGNATURES] =
            core::array::from_fn(|i| &keys[i]);
        let n = ranks.len();
        let aggregate = crypto(1)
            .aggregate_signatures(&sig_refs[..n], &key_refs[..n], message)
            .ok()
            .expect("aggregates");
        let mut builder = BlockBuilder::new().header(header(9, 0));
        let fixed = approval_fixed_size(usize::from(m), n);
        let len = fixed + APPROVAL_LATE_ENTRY_SIZE * usize::from(late);
        let out = builder.approval_payload_mut(len).ok().expect("type 0");
        out.fill(0);
        out[8..12].copy_from_slice(&7u32.to_le_bytes());
        out[12] = m;
        for rank in ranks {
            out[APPROVAL_PREFIX_SIZE + rank / 8] |= 1 << (rank % 8);
        }
        let at = APPROVAL_PREFIX_SIZE + usize::from(m).div_ceil(8);
        aggregate
            .serialize(&mut out[at..])
            .ok()
            .expect("serializes");
        out[fixed - 2..fixed].copy_from_slice(&late.to_le_bytes());
        let block = builder.build_signed(&crypto(1)).ok().expect("signs");
        let mut bytes = [0u8; MAX_BLOCK_SIZE];
        bytes[..block.len()].copy_from_slice(block.serialized_bytes());
        (bytes, block.len())
    }

    fn tier1_of(bytes: &[u8]) -> Result<(), Tier1Failure> {
        let block = BlockView::from_bytes(bytes).ok().expect("parses");
        let c = crypto(1);
        tier1_gate(
            &block,
            &pubkey_bytes(&c),
            NORMAL_LIMIT,
            UTXO_LIMIT,
            None,
            &c,
        )
    }

    #[test]
    fn tier1_admits_a_well_formed_evidence() {
        let (bytes, len) = evidence_bytes(9, &[0, 3, 8], 2);
        assert_eq!(tier1_of(&bytes[..len]), Ok(()));
    }

    /// A signer bit at a rank `≥ m` is exact evidence. The fixture keeps the
    /// aggregate's `count` equal to the bitmap's population, so the framing
    /// holds and only the bit rule refuses it.
    #[test]
    fn tier1_refuses_a_signer_bit_beyond_m() {
        let (bytes, len) = evidence_bytes(5, &[0, 2, 6], 0);
        assert_eq!(tier1_of(&bytes[..len]), Err(Tier1Failure::MalformedPayload));
        // The highest legal rank, `m − 1`, passes.
        let (bytes, len) = evidence_bytes(5, &[0, 2, 4], 0);
        assert_eq!(tier1_of(&bytes[..len]), Ok(()));
        // A full byte (`m = 8`) has no bit beyond `m`.
        let (bytes, len) = evidence_bytes(8, &[0, 7], 0);
        assert_eq!(tier1_of(&bytes[..len]), Ok(()));
    }

    /// The rest of FR27's Tier-1 list is the shared framing; each case mutates
    /// one field of a passing evidence block.
    #[test]
    fn tier1_refuses_each_evidence_framing_fault() {
        use moonblokz_chain_types::{
            APPROVAL_M_OFFSET, APPROVAL_MAX_SUBGROUP, approval_fixed_size,
        };
        let (good, len) = evidence_bytes(9, &[0, 3, 8], 2);
        let p = HEADER_SIZE;
        let fixed = approval_fixed_size(9, 3);
        let mutate = |f: &dyn Fn(&mut [u8]), len: usize| {
            let mut bytes = good;
            f(&mut bytes);
            tier1_of(&bytes[..len])
        };
        let malformed = Err(Tier1Failure::MalformedPayload);
        // `m` above `2·MAX_AGGREGATED_SIGNATURES − 1`.
        assert_eq!(
            mutate(
                &|b| b[p + APPROVAL_M_OFFSET] = APPROVAL_MAX_SUBGROUP as u8 + 1,
                len
            ),
            malformed
        );
        // No signer at all.
        assert_eq!(mutate(&|b| b[p + 13..p + 15].fill(0), len), malformed);
        // `late_count` one above and one below the entries present.
        assert_eq!(mutate(&|b| b[p + fixed - 2] = 3, len), malformed);
        assert_eq!(mutate(&|b| b[p + fixed - 2] = 1, len), malformed);
        // A byte after the framed payload.
        assert_eq!(mutate(&|_| {}, len + 1), malformed);
    }

    /// The aggregate's `count` against the bitmap: framing checks it under
    /// Schnorr (a Tier-1 fault); under BLS Tier 1 passes it and Tier 3's
    /// verification refuses it (`count ≠ keys`).
    #[test]
    fn the_aggregate_count_is_tier1_under_schnorr_only() {
        let (good, len) = evidence_bytes(9, &[0, 3, 8], 0);
        let mut bytes = good;
        // Add a signer bit without touching the aggregate.
        bytes[HEADER_SIZE + 13] |= 1 << 1;
        let verdict = tier1_of(&bytes[..len]);
        #[cfg(feature = "schnorr")]
        assert_eq!(verdict, Err(Tier1Failure::MalformedPayload));
        #[cfg(not(feature = "schnorr"))]
        assert_eq!(verdict, Ok(()));
    }

    // --- AC1 (FR7 / FR69 (iii)): chain-config content signature -------------

    /// The empty override set as a **content region**: `config_value_count = 0`,
    /// so every parameter resolves to its code-baked default.
    const EMPTY_CONFIG_CONTENT: [u8; 2] = [0, 0];

    /// Frames `content` as a chain-config block payload — the content region
    /// followed by `signer`'s signature over exactly those bytes — and builds a
    /// `payload_type=3` block around it.
    fn chain_config_block(seq: u32, content: &[u8], signer: &Crypto) -> Block {
        let mut payload = [0u8; MAX_PAYLOAD_SIZE];
        let end = content.len() + SIGNATURE_SIZE;
        payload[..content.len()].copy_from_slice(content);
        payload[content.len()..end].copy_from_slice(signer.sign(content).serialize());
        let mut b = BlockBuilder::new().header(header(seq, PAYLOAD_TYPE_CHAIN_CONFIG));
        b.set_chain_config_payload(&payload[..end])
            .ok()
            .expect("payload fits");
        b.build_signed(signer)
            .ok()
            .expect("chain-config block builds")
    }

    #[test]
    fn tier1_accepts_node_zero_signed_chain_config() {
        let c = crypto(1);
        let block = chain_config_block(5, &EMPTY_CONFIG_CONTENT, &c);
        let view = BlockView::from_bytes(block.serialized_bytes())
            .ok()
            .expect("parses");
        assert_eq!(
            tier1_gate(&view, &pubkey_bytes(&c), NORMAL_LIMIT, UTXO_LIMIT, None, &c),
            Ok(())
        );
    }

    #[test]
    fn tier1_rejects_chain_config_signed_by_another_key() {
        // FR7: the content signature must verify against the FR69 trust anchor,
        // node #0's key — not merely against *some* key.
        let node_zero = crypto(1);
        let impostor = crypto(2);
        let block = chain_config_block(5, &EMPTY_CONFIG_CONTENT, &impostor);
        let view = BlockView::from_bytes(block.serialized_bytes())
            .ok()
            .expect("parses");
        assert_eq!(
            tier1_gate(
                &view,
                &pubkey_bytes(&node_zero),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &node_zero
            ),
            Err(Tier1Failure::ChainConfigContentSignatureInvalid)
        );
    }

    #[test]
    fn tier1_rejects_chain_config_with_tampered_content() {
        // The signature is over the content region, so a single flipped content
        // byte invalidates it — this is what makes FR7's "canonical bytes"
        // requirement hold without a canonicalization rule: the verified preimage
        // *is* the wire bytes.
        let c = crypto(1);
        let block = chain_config_block(5, &EMPTY_CONFIG_CONTENT, &c);
        let mut bytes = [0u8; HEADER_SIZE + 2 + SIGNATURE_SIZE];
        let original = block.serialized_bytes();
        bytes[..original.len()].copy_from_slice(original);
        // Declare one entry where the signed content declared none. The envelope
        // then frames differently, so this lands as malformed rather than as a
        // signature failure — both are exact evidence, and the shape evidence is
        // the more specific of the two.
        bytes[HEADER_SIZE] = 1;
        let view = BlockView::from_bytes(&bytes).ok().expect("parses");
        assert_eq!(
            tier1_gate(&view, &pubkey_bytes(&c), NORMAL_LIMIT, UTXO_LIMIT, None, &c),
            Err(Tier1Failure::MalformedPayload)
        );
    }

    #[test]
    fn tier1_rejects_chain_config_with_unframeable_payload() {
        // A `payload_type=3` block with no envelope at all (header only): no
        // content region exists to verify, so this is `MalformedPayload` — the
        // check the story requires *before* the signature check.
        let bytes = raw_block(1, 5, PAYLOAD_TYPE_CHAIN_CONFIG);
        let block = BlockView::from_bytes(&bytes).ok().expect("parses");
        let c = crypto(1);
        assert_eq!(
            tier1_gate(
                &block,
                &pubkey_bytes(&c),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::MalformedPayload)
        );
    }

    #[test]
    fn tier1_chain_config_signature_is_checked_regardless_of_sequence() {
        // FR7: the gate runs on **every** chain-config block, irrespective of
        // ancestry, FR50 balance coverage, or the FR8 commitment state. Tier 1
        // sees none of those, which is precisely why the check is unconditional —
        // including on a block claiming `sequence == 1`, the genesis config slot.
        let node_zero = crypto(1);
        let impostor = crypto(2);
        for seq in [1u32, 7, 4_000] {
            let block = chain_config_block(seq, &EMPTY_CONFIG_CONTENT, &impostor);
            let view = BlockView::from_bytes(block.serialized_bytes())
                .ok()
                .expect("parses");
            assert_eq!(
                tier1_gate(
                    &view,
                    &pubkey_bytes(&node_zero),
                    NORMAL_LIMIT,
                    UTXO_LIMIT,
                    None,
                    &node_zero
                ),
                Err(Tier1Failure::ChainConfigContentSignatureInvalid),
                "sequence {seq} must not exempt the FR7 gate"
            );
        }
    }

    // --- AC2/AC3: transaction-payload checks --------------------------------

    /// Story 6.6 (FR27 "no trailing bytes", every type): a passing block with
    /// one byte appended after its framed payload is malformed, and so is an
    /// approval block whose payload does not frame (the empty one).
    #[test]
    fn tier1_rejects_bytes_after_the_framed_payload() {
        let a = crypto(1);
        let pk_a = pubkey_bytes(&a);
        let cases = [
            (
                node_transfer_block(5, 3, 4, 7, &a),
                pubkey_bytes(&crypto(2)),
            ),
            (balance_block(5, 0, &pk_a, &a), pk_a),
            (chain_config_block(5, &EMPTY_CONFIG_CONTENT, &a), pk_a),
        ];
        for (block, anchor) in &cases {
            let gate =
                |view: &BlockView| tier1_gate(view, anchor, NORMAL_LIMIT, UTXO_LIMIT, None, &a);
            assert_eq!(gate(&block.view()), Ok(()), "the passing fixture");
            let n = block.len();
            let mut bytes = [0u8; moonblokz_chain_types::MAX_BLOCK_SIZE];
            bytes[..n].copy_from_slice(block.serialized_bytes());
            bytes[n] = 0xAB;
            let longer = BlockView::from_bytes(&bytes[..n + 1]).ok().expect("parses");
            assert_eq!(gate(&longer), Err(Tier1Failure::MalformedPayload));
        }
        let bytes = raw_block(1, 5, PAYLOAD_TYPE_APPROVAL);
        let empty = BlockView::from_bytes(&bytes).ok().expect("parses");
        assert_eq!(
            tier1_gate(&empty, &pk_a, NORMAL_LIMIT, UTXO_LIMIT, None, &a),
            Err(Tier1Failure::MalformedPayload)
        );
    }

    #[test]
    fn tier1_accepts_wellformed_node_transfer() {
        let c = crypto(1);
        let block = node_transfer_block(
            5, 3, /*vote*/
            4, /*anchor*/
            7, /*initializer*/
            &c,
        );
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&crypto(2)),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Ok(())
        );
    }

    #[test]
    fn tier1_rejects_self_vote() {
        let c = crypto(1);
        // initializer == vote == 7 (both non-zero) → self-vote.
        let block = node_transfer_block(5, 7, 4, 7, &c);
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&crypto(2)),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::SelfVote)
        );
    }

    #[test]
    fn tier1_permits_node_zero_self_vote() {
        // Permanent node-#0 exception: initializer 0, vote 0 is always allowed.
        let c = crypto(1);
        let block = node_transfer_block(5, 0, 4, 0, &c);
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&crypto(2)),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Ok(())
        );
    }

    #[test]
    fn tier1_block_zero_waives_self_vote_and_anchor() {
        // FR54 exception (i)+(c): block #0 waives the anchor monotonicity rule
        // (its self-transfer has anchor_sequence 0 == sequence 0) and the
        // no-self-vote rule — for the fixed block #0 only (DEC-269).
        let c = crypto(1);
        let block = mutated_genesis_zero_block(&c, 1_000, GenesisMutation::None);
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&c),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Ok(())
        );
        // The same waivers do not follow from the sequence alone: a sequence-0
        // block that is not the fixed description is exact evidence.
        let forged = node_transfer_block(0, 7, 0, 7, &c);
        assert_eq!(
            tier1_gate(
                &forged.view(),
                &pubkey_bytes(&c),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::GenesisShape)
        );
    }

    /// One field of the canonical block #0 changed, for the DEC-269 shape tests.
    #[derive(Clone, Copy, Debug)]
    enum GenesisMutation {
        None,
        PreviousHash,
        Creator,
        MinedAmount,
        FirstVotedNode,
        ConsumedVotes,
        RegistrationOnly,
        ExtraTransfer,
        Swapped,
        RegInitializer,
        RegAnchor,
        RegNodeId,
        RegVote,
        RegPrice,
        RegFee,
        TransferInitializer,
        TransferReceiver,
        TransferVote,
        TransferAnchor,
        TransferFee,
        TransferComment,
    }

    /// The fixed block #0 (`api::genesis::genesis_block_zero`'s layout),
    /// signed by `signer`, whose key is also the registered one, with `m`
    /// applied. Re-signed after the change, so a refusal is the shape's.
    fn mutated_genesis_zero_block(signer: &Crypto, amount: u64, m: GenesisMutation) -> Block {
        use GenesisMutation as M;
        let pk = pubkey_bytes(signer);
        let pick = |hit: bool, value: u32| if hit { value } else { 0 };
        let reg = Registration::new_signed(
            pick(matches!(m, M::RegVote), 3),
            pick(matches!(m, M::RegAnchor), 1),
            pick(matches!(m, M::RegInitializer), 1),
            pick(matches!(m, M::RegNodeId), 1),
            u64::from(pick(matches!(m, M::RegPrice), 5)),
            u64::from(pick(matches!(m, M::RegFee), 1)),
            &pk,
            signer,
        );
        let transfer = NodeTransfer::new_signed(
            pick(matches!(m, M::TransferVote), 3),
            pick(matches!(m, M::TransferAnchor), 1),
            pick(matches!(m, M::TransferInitializer), 1),
            pick(matches!(m, M::TransferReceiver), 1),
            amount,
            pick(matches!(m, M::TransferFee), 1),
            u64::from(pick(matches!(m, M::TransferComment), 1)),
            signer,
        );
        let mut h = header(0, PAYLOAD_TYPE_TRANSACTION);
        h.previous_hash[31] = u8::from(matches!(m, M::PreviousHash));
        h.creator = pick(matches!(m, M::Creator), 1);
        h.mined_amount = pick(matches!(m, M::MinedAmount), 1);
        h.first_voted_node = pick(matches!(m, M::FirstVotedNode), 1);
        // With `first_voted_node == creator` the Tier 1 vote form (DEC-157)
        // leaves `consumed_votes` free, so this field changes alone.
        h.consumed_votes = pick(matches!(m, M::ConsumedVotes), 1);
        let mut b = BlockBuilder::new().header(h);
        let add_reg = |b: &mut BlockBuilder| {
            b.add_registration(&reg).ok().expect("add registration");
        };
        let add_transfer = |b: &mut BlockBuilder| {
            b.add_node_transfer(&transfer).ok().expect("add transfer");
        };
        match m {
            M::Swapped => {
                add_transfer(&mut b);
                add_reg(&mut b);
            }
            M::RegistrationOnly => add_reg(&mut b),
            M::ExtraTransfer => {
                add_reg(&mut b);
                add_transfer(&mut b);
                add_transfer(&mut b);
            }
            _ => {
                add_reg(&mut b);
                add_transfer(&mut b);
            }
        }
        b.build_signed(signer).ok().expect("build signed")
    }

    #[test]
    fn tier1_genesis_zero_shape_accepts_any_amount() {
        // DEC-269: the amount defines the chain's initial currency; it is not
        // compared with anything.
        let c = crypto(1);
        for amount in [0, 1, u64::MAX] {
            let block = mutated_genesis_zero_block(&c, amount, GenesisMutation::None);
            assert_eq!(
                tier1_gate(
                    &block.view(),
                    &pubkey_bytes(&c),
                    NORMAL_LIMIT,
                    UTXO_LIMIT,
                    None,
                    &c
                ),
                Ok(()),
                "amount {amount}"
            );
        }
    }

    #[test]
    fn tier1_rejects_every_genesis_zero_shape_deviation() {
        // DEC-269: each field of the fixed description, changed alone.
        use GenesisMutation as M;
        let c = crypto(1);
        for m in [
            M::PreviousHash,
            M::Creator,
            M::MinedAmount,
            M::FirstVotedNode,
            M::ConsumedVotes,
            M::RegistrationOnly,
            M::ExtraTransfer,
            M::Swapped,
            M::RegInitializer,
            M::RegAnchor,
            M::RegNodeId,
            M::RegVote,
            M::RegPrice,
            M::RegFee,
            M::TransferInitializer,
            M::TransferReceiver,
            M::TransferVote,
            M::TransferAnchor,
            M::TransferFee,
            M::TransferComment,
        ] {
            let block = mutated_genesis_zero_block(&c, 1_000, m);
            assert_eq!(
                tier1_gate(
                    &block.view(),
                    &pubkey_bytes(&c),
                    NORMAL_LIMIT,
                    UTXO_LIMIT,
                    None,
                    &c
                ),
                Err(Tier1Failure::GenesisShape),
                "{m:?}"
            );
        }
    }

    #[test]
    fn tier1_rejects_a_sequence_zero_block_of_another_payload_type() {
        // DEC-269: block #0 is a transaction block; a node-#0-signed chain-config
        // block at sequence 0 is not the fixed description.
        let c = crypto(1);
        let block = chain_config_block(0, &[1, 2, 3], &c);
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&c),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::GenesisShape)
        );
    }

    #[test]
    fn tier1_rejects_a_node_zero_registration_outside_block_zero() {
        // DEC-269 converse binding: node #0 is registered only by block #0, so
        // the anchor-keyed registration of id 0 at sequence 5 is exact evidence;
        // the same registration of id 1 is not.
        let a = crypto(1);
        let pk_a = pubkey_bytes(&a);
        let block = registration_block(5, 0, &pk_a, &a);
        assert_eq!(
            tier1_gate(&block.view(), &pk_a, NORMAL_LIMIT, UTXO_LIMIT, None, &a),
            Err(Tier1Failure::GenesisShape)
        );
        let block = registration_block(5, 1, &pk_a, &a);
        assert_eq!(
            tier1_gate(&block.view(), &pk_a, NORMAL_LIMIT, UTXO_LIMIT, None, &a),
            Ok(())
        );
    }

    #[test]
    fn tier1_rejects_anchor_sequence_not_before_block() {
        let c = crypto(1);
        // anchor 10 ≥ block sequence 5.
        let block = node_transfer_block(5, 3, 10, 7, &c);
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&crypto(2)),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::AnchorSequenceNotBeforeBlock)
        );
    }

    /// Story 7.3 AC4 / AC16 (DEC-174, DEC-356): once `W` is enforceable, a
    /// transfer, a registration and a balance input are each anchored at or
    /// above `max(0, s − W)`. At `s = 20`, `W = 8` the bound is 12: 12 passes,
    /// 11 is refused; before the lock (`w = None`) there is no lower bound;
    /// below `W` the bound is 0.
    #[test]
    fn tier1_anchor_lower_bound_is_the_parents_window_tail() {
        let c = crypto(1);
        let pk = pubkey_bytes(&crypto(2));
        let new_key = crypto(9);
        let gate =
            |block: &Block, w| tier1_gate(&block.view(), &pk, NORMAL_LIMIT, UTXO_LIMIT, w, &c);
        let blocks_at = |seq: u32, anchor: u32| {
            [
                node_transfer_block(seq, 3, anchor, 7, &c),
                registration_block_anchored(seq, anchor, 9, &pubkey_bytes(&new_key), &new_key),
                complex_block(seq, 3, &c, |cx| {
                    cx.add_balance_input(anchor, 8, 50, 0, &DUMMY_SIG)
                        .ok()
                        .unwrap();
                    cx.add_balance_output(9, 40).ok().unwrap();
                }),
            ]
        };
        for block in blocks_at(20, 12) {
            assert_eq!(gate(&block, Some(8)), Ok(()));
        }
        for block in blocks_at(20, 11) {
            assert_eq!(gate(&block, Some(8)), Err(Tier1Failure::AnchorBelowWindow));
            assert_eq!(gate(&block, None), Ok(()), "no lower bound before the lock");
        }
        for block in blocks_at(5, 0) {
            assert_eq!(gate(&block, Some(8)), Ok(()), "below W the bound is 0");
        }
    }

    /// DEC-356: a registration's anchor lies strictly below its block, as a
    /// transfer's does.
    #[test]
    fn tier1_rejects_a_registration_anchored_at_its_block() {
        let new_key = crypto(9);
        let block = registration_block_anchored(5, 5, 9, &pubkey_bytes(&new_key), &new_key);
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&crypto(2)),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &new_key
            ),
            Err(Tier1Failure::AnchorSequenceNotBeforeBlock)
        );
    }

    #[test]
    fn tier1_rejects_registration_self_vote() {
        // A registration whose initializer (5) votes for itself (vote == 5) — the
        // no-self-vote invariant is intrinsic and owned by Tier 1 for every tx
        // shape, registrations included.
        let c = crypto(1);
        let reg = Registration::new_signed(
            5, /*vote*/
            4, /*anchor*/
            5, /*initializer*/
            6,
            0,
            0,
            &[0xC1; PUBLIC_KEY_SIZE],
            &c,
        );
        let mut builder = BlockBuilder::new().header(header(5, PAYLOAD_TYPE_TRANSACTION));
        builder
            .add_registration(&reg)
            .ok()
            .expect("add registration");
        let block = builder.build_signed(&c).ok().expect("build signed");
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&crypto(2)),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::SelfVote)
        );
    }

    fn registration_block(
        seq: u32,
        new_node_id: u32,
        new_pk: &[u8; PUBLIC_KEY_SIZE],
        signer: &Crypto,
    ) -> Block {
        registration_block_anchored(seq, seq.saturating_sub(1), new_node_id, new_pk, signer)
    }

    fn registration_block_anchored(
        seq: u32,
        anchor: u32,
        new_node_id: u32,
        new_pk: &[u8; PUBLIC_KEY_SIZE],
        signer: &Crypto,
    ) -> Block {
        let reg = Registration::new_signed(
            3, /*vote*/
            anchor,
            5, /*initializer*/
            new_node_id,
            0,
            0,
            new_pk,
            signer,
        );
        let mut builder = BlockBuilder::new().header(header(seq, PAYLOAD_TYPE_TRANSACTION));
        builder
            .add_registration(&reg)
            .ok()
            .expect("add registration");
        builder.build_signed(signer).ok().expect("build signed")
    }

    #[test]
    fn tier1_accepts_valid_registration() {
        let a = crypto(1);
        let pk_a = pubkey_bytes(&a);
        // A registration of node 6 with a key whose proof of possession holds.
        let block = registration_block(5, 6, &pk_a, &a);
        assert_eq!(
            tier1_gate(&block.view(), &pk_a, NORMAL_LIMIT, UTXO_LIMIT, None, &a),
            Ok(())
        );
    }

    #[test]
    fn tier1_rejects_node_zero_registration_key_mismatch() {
        // FR69 (i): new_node_id == 0 but new_public_key != node_zero_public_key.
        // Node #0 registers only in block #0 (DEC-269), so the check is reached
        // in a block #0 of the fixed shape that registers another key.
        let a = crypto(1);
        let b = crypto(2);
        let block = mutated_genesis_zero_block(&a, 1_000, GenesisMutation::None);
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&b),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &a
            ),
            Err(Tier1Failure::NodeZeroRegistrationKeyMismatch)
        );
    }

    #[test]
    fn tier1_rejects_invalid_new_key_signature() {
        // new_public_key = B's key, but the registration is signed by A, so
        // new_key_signature (A over B's pubkey) does not verify against B.
        // new_node_id = 9 (non-zero) so FR69 (i) is skipped and we reach the sig check.
        let a = crypto(1);
        let b = crypto(2);
        let block = registration_block(5, 9, &pubkey_bytes(&b), &a);
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&crypto(3)),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &a
            ),
            Err(Tier1Failure::InvalidNewKeySignature)
        );
    }

    #[test]
    fn tier1_rejects_ordinary_signature_as_proof_of_possession() {
        // The new key's own ordinary signature over its key bytes is not a proof
        // of possession: the proof lives in its own domain (DEC-248).
        let a = crypto(1);
        let pk_a = pubkey_bytes(&a);
        let mut ordinary = [0u8; SIGNATURE_SIZE];
        ordinary.copy_from_slice(&a.sign(&pk_a).serialize()[..SIGNATURE_SIZE]);
        let zero = [0u8; SIGNATURE_SIZE];
        let unsigned = Registration::new(3, 4, 5, 9, 0, 0, &pk_a, &ordinary, &zero);
        let mut tx_sig = [0u8; SIGNATURE_SIZE];
        tx_sig.copy_from_slice(&a.sign(unsigned.as_bytes()).serialize()[..SIGNATURE_SIZE]);
        let reg = Registration::new(3, 4, 5, 9, 0, 0, &pk_a, &ordinary, &tx_sig);
        let mut builder = BlockBuilder::new().header(header(5, PAYLOAD_TYPE_TRANSACTION));
        builder
            .add_registration(&reg)
            .ok()
            .expect("add registration");
        let block = builder.build_signed(&a).ok().expect("build signed");
        assert_eq!(
            tier1_gate(&block.view(), &pk_a, NORMAL_LIMIT, UTXO_LIMIT, None, &a),
            Err(Tier1Failure::InvalidNewKeySignature)
        );
    }

    #[test]
    fn tier1_rejects_registration_complex_mutual_exclusion() {
        let a = crypto(1);
        let pk_a = pubkey_bytes(&a);
        let reg = Registration::new_signed(3, 4, 5, 9, 0, 0, &pk_a, &a);
        let mut cx = ComplexTransaction::new(3 /*vote*/);
        cx.add_balance_input(4 /*anchor*/, 8 /*initializer*/, 50, 0, &DUMMY_SIG)
            .ok()
            .unwrap();
        cx.add_balance_output(9, 40).ok().unwrap();
        let mut builder = BlockBuilder::new().header(header(5, PAYLOAD_TYPE_TRANSACTION));
        builder.add_registration(&reg).ok().expect("add reg");
        builder
            .add_complex_transaction(&cx)
            .ok()
            .expect("add complex");
        let block = builder.build_signed(&a).ok().expect("build");
        assert_eq!(
            tier1_gate(&block.view(), &pk_a, NORMAL_LIMIT, UTXO_LIMIT, None, &a),
            Err(Tier1Failure::RegistrationComplexMutualExclusion)
        );
    }

    fn complex_block<F: FnOnce(&mut ComplexTransaction)>(
        seq: u32,
        vote: u32,
        signer: &Crypto,
        build: F,
    ) -> Block {
        let mut cx = ComplexTransaction::new(vote);
        build(&mut cx);
        let mut builder = BlockBuilder::new().header(header(seq, PAYLOAD_TYPE_TRANSACTION));
        builder
            .add_complex_transaction(&cx)
            .ok()
            .expect("add complex");
        builder.build_signed(signer).ok().expect("build signed")
    }

    /// Story 6.11 AC5 / AC6.6 — the UTXO-output cap counts the whole block:
    /// a carry-forward and a spending transaction of two UTXO outputs each
    /// pass a cap of 4 and fail a cap of 3, though neither transaction alone
    /// exceeds it. (One zero-input transaction per block since DEC-546.)
    #[test]
    fn tier1_caps_utxo_outputs_across_the_whole_block() {
        let c = crypto(1);
        let mut carry = ComplexTransaction::new(0);
        let mut spend = ComplexTransaction::new(3);
        spend.add_utxo_input(4, 0, 30, &DUMMY_SIG).ok().unwrap();
        for cx in [&mut carry, &mut spend] {
            cx.add_utxo_output(&[1u8; PUBLIC_KEY_SIZE], 10)
                .ok()
                .unwrap();
            cx.add_utxo_output(&[2u8; PUBLIC_KEY_SIZE], 20)
                .ok()
                .unwrap();
        }
        let mut builder = BlockBuilder::new().header(header(5, PAYLOAD_TYPE_TRANSACTION));
        builder.add_complex_transaction(&carry).ok().unwrap();
        builder.add_complex_transaction(&spend).ok().unwrap();
        let block = builder.build_signed(&c).ok().unwrap();
        let pk = pubkey_bytes(&crypto(2));
        assert_eq!(
            tier1_gate(&block.view(), &pk, NORMAL_LIMIT, 4, None, &c),
            Ok(())
        );
        assert_eq!(
            tier1_gate(&block.view(), &pk, NORMAL_LIMIT, 3, None, &c),
            Err(Tier1Failure::TooManyUtxoOutputs)
        );
    }

    #[test]
    fn tier1_rejects_complex_inputs_less_than_outputs() {
        let c = crypto(1);
        // all-balance-input complex tx (resolvable) with inputs 30 < outputs 50.
        let block = complex_block(5, 3, &c, |cx| {
            cx.add_balance_input(4, 8, 30, 0, &DUMMY_SIG).ok().unwrap();
            cx.add_balance_output(9, 50).ok().unwrap();
        });
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&crypto(2)),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::InputsLessThanOutputs)
        );
    }

    #[test]
    fn tier1_counts_declared_utxo_input_amounts() {
        // DEC-131: a UTXO input declares its amount, so the sum rule is decided
        // here for every complex transaction with inputs.
        let c = crypto(1);
        for (declared, expected) in [(49, Err(Tier1Failure::InputsLessThanOutputs)), (50, Ok(()))] {
            let block = complex_block(5, 3, &c, |cx| {
                cx.add_utxo_input(4, 0, declared, &DUMMY_SIG).ok().unwrap();
                cx.add_balance_output(9, 50).ok().unwrap();
            });
            assert_eq!(
                tier1_gate(
                    &block.view(),
                    &pubkey_bytes(&crypto(2)),
                    NORMAL_LIMIT,
                    UTXO_LIMIT,
                    None,
                    &c
                ),
                expected,
                "declared {declared}"
            );
        }
    }

    #[test]
    fn tier1_rejects_amount_overflow() {
        let c = crypto(1);
        // An input, so the balance outputs are a spend's, not a carry-forward's
        // (DEC-546); the output sum overflows before the sum rule is read.
        let outputs = complex_block(5, 3, &c, |cx| {
            cx.add_utxo_input(4, 0, 1, &DUMMY_SIG).ok().unwrap();
            cx.add_balance_output(9, u64::MAX).ok().unwrap();
            cx.add_balance_output(9, 1).ok().unwrap();
        });
        let inputs = complex_block(5, 3, &c, |cx| {
            cx.add_balance_input(4, 8, u64::MAX, 0, &DUMMY_SIG)
                .ok()
                .unwrap();
            cx.add_balance_input(4, 8, 1, 0, &DUMMY_SIG).ok().unwrap();
            cx.add_balance_output(9, 1).ok().unwrap();
        });
        let utxo_inputs = complex_block(5, 3, &c, |cx| {
            cx.add_utxo_input(4, 0, u64::MAX, &DUMMY_SIG).ok().unwrap();
            cx.add_utxo_input(4, 1, 1, &DUMMY_SIG).ok().unwrap();
            cx.add_balance_output(9, 1).ok().unwrap();
        });
        for block in [outputs, inputs, utxo_inputs] {
            assert_eq!(
                tier1_gate(
                    &block.view(),
                    &pubkey_bytes(&crypto(2)),
                    NORMAL_LIMIT,
                    UTXO_LIMIT,
                    None,
                    &c
                ),
                Err(Tier1Failure::AmountOverflow)
            );
        }
    }

    /// DEC-308 (I-55): a complex transaction without an output is refused at
    /// Tier 1 — with inputs, and the 7-byte empty one with none — after the
    /// sum bound, so an overflowing transaction still reports the overflow.
    #[test]
    fn tier1_rejects_a_complex_transaction_without_output() {
        let c = crypto(1);
        let with_inputs = complex_block(5, 3, &c, |cx| {
            cx.add_balance_input(4, 8, 30, 0, &DUMMY_SIG).ok().unwrap();
            cx.add_utxo_input(4, 0, 20, &DUMMY_SIG).ok().unwrap();
        });
        let empty = complex_block(5, 3, &c, |_| {});
        for block in [with_inputs, empty] {
            assert_eq!(
                tier1_gate(
                    &block.view(),
                    &pubkey_bytes(&crypto(2)),
                    NORMAL_LIMIT,
                    UTXO_LIMIT,
                    None,
                    &c
                ),
                Err(Tier1Failure::ComplexWithoutOutput)
            );
        }
        let overflowing = complex_block(5, 3, &c, |cx| {
            cx.add_balance_input(4, 8, u64::MAX, 0, &DUMMY_SIG)
                .ok()
                .unwrap();
            cx.add_balance_input(4, 8, 1, 0, &DUMMY_SIG).ok().unwrap();
        });
        assert_eq!(
            tier1_gate(
                &overflowing.view(),
                &pubkey_bytes(&crypto(2)),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::AmountOverflow)
        );
        // One output is enough, a zero-amount balance output included.
        let one_output = complex_block(5, 3, &c, |cx| {
            cx.add_balance_input(4, 8, 30, 0, &DUMMY_SIG).ok().unwrap();
            cx.add_balance_output(9, 0).ok().unwrap();
        });
        assert_eq!(
            tier1_gate(
                &one_output.view(),
                &pubkey_bytes(&crypto(2)),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Ok(())
        );
    }

    #[test]
    fn tier1_rejects_utxo_input_not_before_block() {
        // ADR-016 causality: the referenced block must be a strict ancestor, so
        // `block_sequence ≥ block.sequence` is exact evidence from bytes alone.
        let c = crypto(1);
        for referenced in [5, 6, u32::MAX] {
            let block = complex_block(5, 3, &c, |cx| {
                cx.add_utxo_input(referenced, 0, 50, &DUMMY_SIG)
                    .ok()
                    .unwrap();
                cx.add_balance_output(9, 50).ok().unwrap();
            });
            assert_eq!(
                tier1_gate(
                    &block.view(),
                    &pubkey_bytes(&crypto(2)),
                    NORMAL_LIMIT,
                    UTXO_LIMIT,
                    None,
                    &c
                ),
                Err(Tier1Failure::UtxoInputNotBeforeBlock),
                "block_sequence {referenced} at block 5"
            );
        }
    }

    #[test]
    fn tier1_rejects_complex_balance_input_self_vote() {
        let c = crypto(1);
        // balance input initializer 8 == vote 8 → self-vote.
        let block = complex_block(5, 8, &c, |cx| {
            cx.add_balance_input(4, 8, 50, 0, &DUMMY_SIG).ok().unwrap();
            cx.add_balance_output(9, 40).ok().unwrap();
        });
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&crypto(2)),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &c
            ),
            Err(Tier1Failure::SelfVote)
        );
    }

    // --- AC3: balance-block trust-anchor check (FR69 ii) --------------------

    fn balance_block(
        seq: u32,
        owner: u32,
        pubkey: &[u8; PUBLIC_KEY_SIZE],
        signer: &Crypto,
    ) -> Block {
        let info = NodeInfo::new(owner, 100, 0, pubkey);
        let mut builder = BlockBuilder::new().header(header(seq, PAYLOAD_TYPE_BALANCE));
        builder.add_node_info(&info).ok().expect("add node info");
        builder.build_signed(signer).ok().expect("build signed")
    }

    #[test]
    fn tier1_accepts_balance_block_with_correct_node_zero_key() {
        let a = crypto(1);
        let pk_a = pubkey_bytes(&a);
        let block = balance_block(5, 0, &pk_a, &a);
        assert_eq!(
            tier1_gate(&block.view(), &pk_a, NORMAL_LIMIT, UTXO_LIMIT, None, &a),
            Ok(())
        );
    }

    #[test]
    fn tier1_rejects_balance_block_node_zero_key_mismatch() {
        // FR69 (ii): NodeInfo owner == 0 with public_key != node_zero_public_key.
        let a = crypto(1);
        let b = crypto(2);
        let block = balance_block(5, 0, &pubkey_bytes(&a), &a);
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&b),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &a
            ),
            Err(Tier1Failure::NodeZeroBalanceKeyMismatch)
        );
    }

    /// DEC-541 — a balance entry whose public key is all zero is malformed:
    /// it is `NodeInfoState`'s "no key" mark, so a floor entry carrying it
    /// would seed a node without a key.
    #[test]
    fn tier1_rejects_a_balance_entry_with_an_all_zero_key() {
        let a = crypto(1);
        let block = balance_block(5, 3, &[0u8; PUBLIC_KEY_SIZE], &a);
        assert_eq!(
            tier1_gate(
                &block.view(),
                &pubkey_bytes(&a),
                NORMAL_LIMIT,
                UTXO_LIMIT,
                None,
                &a
            ),
            Err(Tier1Failure::MalformedPayload)
        );
    }
}
