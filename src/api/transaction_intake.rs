//! FR14 ready-state transaction intake (Story 7.3; DEC-350..355): one
//! deterministic outcome per submitted transaction, derived from the active
//! chain at the head, and the FR31 admission of an Accepted or Deferred one.
//!
//! The classification is the shared per-block step evaluated for a block at
//! `h + 1` (DEC-350): the per-transaction Tier 1, the mempool key search, the
//! window duplicate scan, then [`Blockchain::apply_transaction`] run in place
//! on the head's post-state and undone by its exact inverse. One table maps
//! the step's reasons to the outcome, so intake and validation never drift.

use super::duplicate::{inclusion_floor, is_balance_only, same_key};
use super::step::transaction_fee;
use super::*;
use crate::staged_validation::tier1_transaction;
use LocalRejectReason as R;
use LocalTransactionOutcome as Outcome;

/// DEC-223: whether a transaction of `len` bytes cannot fit into a block of
/// the chain's `block_size_limit` — the header and the transaction-count
/// prefix take the rest. Such a transaction is Rejected at intake, never
/// admitted: the bound is the chain's, so every node judges it alike.
pub(super) fn exceeds_block_room(len: usize, block_size_limit: u32) -> bool {
    len > (block_size_limit as usize).saturating_sub(HEADER_SIZE + 2)
}

/// Why a transaction got its answer, for the records (FR64).
pub(crate) enum TxCause {
    NotReady,
    MissingHead,
    SequenceCeiling,
    TooLarge,
    CarryForward,
    BeyondHorizon,
    Rule(Tier1Failure),
    TooManyOutputs,
    HeldAlready,
    OnChain,
    ScanUnread,
    FutureReference,
    Step(ProcessingError),
    NoRoom,
}

/// The cause as a record writes it.
pub(super) fn cause_of(cause: Option<&TxCause>) -> logging::OrNone<Cause> {
    logging::OrNone(cause.map(logging::why))
}

/// The outcome's word; on the radio an unavailable output is held (DEC-353).
fn result_of(outcome: &Outcome, radio: bool) -> &'static str {
    match outcome {
        Outcome::Created => "accepted",
        Outcome::Held(_) => "deferred",
        Outcome::Rejected(R::OutputUnavailable) if radio => "deferred",
        Outcome::Rejected(R::NotReady) => "not-ready",
        Outcome::Rejected(R::AlreadyConfirmed) => "already-confirmed",
        Outcome::Rejected(R::DuplicateInMempool) => "duplicate",
        Outcome::Rejected(R::Invalid | R::MempoolFull | R::OutputUnavailable) => "rejected",
    }
}

/// Where a step failure at intake stood: what [`outcome_of`] reads beyond
/// the reason.
struct FailureContext {
    /// The pre-state watermark (a failing registration moves nothing).
    max_known: u32,
    /// The `block_sequence` of the UTXO input the failure names.
    failed_utxo_ref: u32,
    /// The judged block, `h + 1`.
    s: u32,
    /// The lowest sequence a switch can replace, `h − H + 1` (FR58's bound on
    /// the divergence point; the head's own sequence plus one without `H`).
    switchable_from: u32,
}

/// The FR14 judgment of a transaction against the head (DEC-350): the outcome
/// and what the caller stores with an admitted entry.
pub(super) struct Judgment {
    pub(super) outcome: Outcome,
    /// The dry-run verified every signature of the transaction (DEC-374).
    pub(super) signatures_verified: bool,
    /// The window duplicate scan could not read (DEC-350, DEC-373).
    pub(super) scan_fault: bool,
    pub(super) cause: Option<TxCause>,
}

impl Judgment {
    fn settled((outcome, cause): (Outcome, TxCause)) -> Self {
        Self {
            outcome,
            signatures_verified: false,
            scan_fault: false,
            cause: Some(cause),
        }
    }
}

/// The FR14 outcome of a step failure at intake (DEC-350's table), as FR55
/// tells it (DEC-620). `Held(Waiting)` where the chain's progress can cure it:
/// an unknown or unseeded node, a vote target not yet registered, a balance
/// short of the debit, a registration for a later slot, a UTXO reference at or
/// above `h + 1` (RD1). `OutputUnavailable`, Deferred on the radio, where only
/// a switch can: a spent or missing output, and a UTXO input whose amount or
/// address signature disagrees with a referenced block a switch can still
/// replace (RD4.3). `Invalid` for every other reason; a registered key is
/// Already-confirmed (DEC-352).
fn outcome_of(reason: &ValidationReason, tx: &TransactionView<'_>, at: &FailureContext) -> Outcome {
    use ValidationReason as V;
    let waiting = Outcome::Held(HeldReason::Waiting);
    match reason {
        V::NodeIdOutOfRange | V::UnseededActor | V::VoteTargetUnknown | V::InsufficientBalance => {
            waiting
        }
        V::RegistrationWatermark => match tx.as_registration() {
            Some(reg) if reg.new_node_id() > at.max_known.saturating_add(1) => waiting,
            _ => Outcome::Rejected(R::Invalid),
        },
        V::UtxoUnresolvable if at.failed_utxo_ref >= at.s => waiting,
        V::UtxoUnavailable => Outcome::Rejected(R::OutputUnavailable),
        V::UtxoAmountMismatch | V::UtxoSignatureInvalid
            if at.failed_utxo_ref >= at.switchable_from =>
        {
            Outcome::Rejected(R::OutputUnavailable)
        }
        V::DuplicatePublicKey => Outcome::Rejected(R::AlreadyConfirmed),
        _ => Outcome::Rejected(R::Invalid),
    }
}

impl<
    Crypto: CryptoTrait,
    Storage: StorageTrait,
    Config: ChainConfigTrait,
    const MAX_NODES: usize,
    const SNAKE_CHAIN_LENGTH_MAX: u32,
    const MAX_BLOCKS: usize,
    const MAX_BRANCH_COUNT: usize,
    const AVAILABLE_UTXO_BYTES: usize,
    const MEMPOOL_COMPACT_BYTES: usize,
    const MEMPOOL_MAX_ENTRIES: usize,
>
    Blockchain<
        Crypto,
        Storage,
        Config,
        MAX_NODES,
        SNAKE_CHAIN_LENGTH_MAX,
        MAX_BLOCKS,
        MAX_BRANCH_COUNT,
        AVAILABLE_UTXO_BYTES,
        MEMPOOL_COMPACT_BYTES,
        MEMPOOL_MAX_ENTRIES,
    >
{
    /// FR14 in Ready (Story 7.3 AC9): classifies `tx` and adds an Accepted or
    /// Deferred one to the mempool with its fee and marker (FR31). One naming an
    /// unavailable output is Deferred on the radio (DEC-353) and refused at the
    /// local entrance (DEC-620); `radio` tells them apart.
    fn classify_and_admit(
        &mut self,
        tx: TransactionView<'_>,
        radio: bool,
    ) -> (Outcome, Option<TxCause>) {
        let judgment = self.classify_transaction(&tx);
        let is_deferred = match judgment.outcome {
            Outcome::Created => false,
            Outcome::Held(_) => true,
            Outcome::Rejected(R::OutputUnavailable) if radio => true,
            settled => return (settled, judgment.cause),
        };
        let fee = transaction_fee(&tx, false);
        // DEC-374: the entry is verified when the dry-run verified every
        // signature, scan-pending when the scan could not read. The key search
        // ran in the classification, so no duplicate reaches the add.
        match self.mempool.try_add(
            tx,
            fee,
            is_deferred,
            judgment.signatures_verified,
            judgment.scan_fault,
        ) {
            AddResult::Admitted => (judgment.outcome, judgment.cause),
            AddResult::Rejected => (Outcome::Rejected(R::MempoolFull), Some(TxCause::NoRoom)),
        }
    }

    /// The root both transaction entrances share (FR14, FR55): the Ready gate,
    /// the classification and the admission. The answer is the local one, of
    /// which the radio's says less.
    ///
    /// The end of the call can release a corrupt block of the active chain and
    /// leave Ready, which empties the mempool (DEC-584, DEC-315). What was
    /// decided before no longer holds then: the answer is `NotReady`
    /// (DEC-619).
    pub(super) fn take_transaction(
        &mut self,
        tx: TransactionView<'_>,
        now: u64,
        radio: bool,
    ) -> CallResult<Outcome> {
        let before = self.begin_call(now);
        let name = logging::tx_name(&tx);
        let not_ready = || (Outcome::Rejected(R::NotReady), Some(TxCause::NotReady));
        let (mut outcome, mut cause) = not_ready();
        if self.is_ready() {
            (outcome, cause) = self.classify_and_admit(tx, radio);
        }
        let next = self.settle_call(before, now, Creation::Open, false, None);
        if !self.is_ready() {
            (outcome, cause) = not_ready();
        }
        record!(
            debug,
            "tx tx={name} from={} result={} cause={}",
            if radio { "radio" } else { "local" },
            result_of(&outcome, radio),
            cause_of(cause.as_ref())
        );
        (outcome, next)
    }

    /// The judged block `h + 1` on the active head: `(head, h, s)`. `Err`
    /// carries the FR14 answer when none can be judged — a missing head
    /// (unreachable in Ready) waits, the FR53 ceiling refuses.
    pub(super) fn next_block(&self) -> Result<(u32, u32, u32), (Outcome, TxCause)> {
        let head = self.active_chain_head_idx;
        let Some(h) = self.blocks.get(head).map(|entry| entry.sequence()) else {
            return Err((Outcome::Held(HeldReason::NotChecked), TxCause::MissingHead));
        };
        match crate::snake_chain::next_sequence(h) {
            Some(s) => Ok((head, h, s)),
            None => Err((Outcome::Rejected(R::Invalid), TxCause::SequenceCeiling)),
        }
    }

    /// The FR14 classification of `tx` against the head `h`, in DEC-350's
    /// cheap-first order; the first step that decides wins. Mutates nothing it
    /// does not restore: the dry-run is undone by the step's exact inverse.
    fn classify_transaction(&mut self, tx: &TransactionView<'_>) -> Judgment {
        let (head, h, s) = match self.next_block() {
            Ok(next) => next,
            Err(answer) => return Judgment::settled(answer),
        };
        let invalid = |cause| Judgment::settled((Outcome::Rejected(R::Invalid), cause));

        // 1. The transaction alone (AC3): DEC-223's size, no carry-forward —
        //    a zero-input complex transaction is the block creator's own
        //    (FR51), never submitted (RD4.1) — the `h + W` horizon, and the
        //    per-transaction Tier 1.
        if exceeds_block_room(tx.len(), self.enforceable_block_size_limit()) {
            return invalid(TxCause::TooLarge);
        }
        if tx.as_complex().is_some_and(|cx| cx.input_count() == 0) {
            return invalid(TxCause::CarryForward);
        }
        // A reference above `h + W` is beyond this node's horizon: Rejected,
        // FR14's second named exception beside FR31's (RD1 addendum) — it
        // bounds an entry's life to about `2W` blocks.
        let floor = inclusion_floor(tx);
        if self
            .active_chain_length()
            .is_some_and(|w| floor.saturating_sub(1) > h.saturating_add(w))
        {
            return invalid(TxCause::BeyondHorizon);
        }
        // A reference at or above `h + 1` waits for the chain, but is judged
        // as fully as any (RD1): Tier 1 at its inclusion floor, then the
        // mempool, the scan and the dry-run — so a Deferred entry is
        // unverified only where its key is genuinely missing (DEC-350).
        match tier1_transaction(
            tx,
            floor.max(s),
            self.enforceable_active_chain_length(),
            &self.node_zero_public_key,
            &self.crypto,
        ) {
            Ok(utxo_outputs) if utxo_outputs > u32::from(self.enforceable_max_utxo_outputs()) => {
                return invalid(TxCause::TooManyOutputs); // no block can carry it (RD4.2)
            }
            Ok(_) => {}
            Err(err) => return invalid(TxCause::Rule(err)),
        }

        // 2. The mempool, Deferred entries included (AC10, DEC-354 keys).
        if self
            .mempool
            .entries_iter()
            .any(|entry| same_key(&entry, tx))
        {
            return Judgment::settled((
                Outcome::Rejected(R::DuplicateInMempool),
                TxCause::HeldAlready,
            ));
        }

        self.judge_on_chain(tx, (head, h, s), true)
    }

    /// FR14's chain half (DEC-350 steps 3 and 4), shared by intake and FR15's
    /// re-evaluation (DEC-372): the window duplicate scan when `scan` is set,
    /// then the dry-run for `s = h + 1` and the cap of an `Ok` at Deferred for
    /// a reference above `h + 1` or a scan that could not read. FR15 skips the
    /// scan except for a scan-pending entry (DEC-373): no other pool entry is
    /// Already-confirmed on the active chain, since every block that joins it
    /// passes FR32 step (2) (DEC-362).
    pub(super) fn judge_on_chain(
        &mut self,
        tx: &TransactionView<'_>,
        next: (u32, u32, u32),
        scan: bool,
    ) -> Judgment {
        let name = logging::tx_name(tx);
        logging::trial("transaction", name);
        let judgment = self.dry_run(tx, next, scan);
        logging::trial_end(
            "transaction",
            name,
            match judgment.outcome {
                // Each entrance has its own answer to it (DEC-620).
                Outcome::Rejected(R::OutputUnavailable) => "unavailable",
                ref outcome => result_of(outcome, false),
            },
            cause_of(judgment.cause.as_ref()),
        );
        judgment
    }

    /// The trial of [`Self::judge_on_chain`].
    fn dry_run(
        &mut self,
        tx: &TransactionView<'_>,
        (head, h, s): (u32, u32, u32),
        scan: bool,
    ) -> Judgment {
        let future = inclusion_floor(tx) > s;

        // 3. Already on the active chain (DEC-349, DEC-352, DEC-353). A
        //    failed read is the node's own fault, never a verdict: the
        //    transaction may be on the chain, so it is at most Deferred — after
        //    the dry-run has verified its signatures (DEC-350).
        let scan_fault = match scan.then(|| self.already_confirmed(tx, head, s)) {
            Some(Ok(true)) => {
                return Judgment::settled((
                    Outcome::Rejected(R::AlreadyConfirmed),
                    TxCause::OnChain,
                ));
            }
            Some(Err(())) => true,
            Some(Ok(false)) | None => false,
        };

        // 4. The dry-run of the shared step for `h + 1` on the head's
        //    post-state: served chain-info (`h + 1`'s pre-state, R1), every
        //    signature verified, then undone exactly.
        let max_known = self.node_info.max_known_node_id();
        let mut derivation = BlockDerivation {
            chain_info: self.chain_info_snapshot(true),
            currency_drop: None,
            total_fees: 0,
            replay_reward: 0,
            utxo_outputs: 0,
            liveness: None,
            hold_exit: None,
            failed_utxo_ref: 0,
            signatures_verified: false,
        };
        let projection = Projection::COMPLETE;
        let (outcome, cause) =
            match self.apply_transaction(tx, NONE_REF, head, s, &projection, &mut derivation) {
                Ok(()) => {
                    self.invert_transaction(tx, head, false);
                    (Outcome::Created, None)
                }
                Err(err) => {
                    let outcome = match &err {
                        ProcessingError::Invalid { reason, .. } => {
                            let at = FailureContext {
                                max_known,
                                failed_utxo_ref: derivation.failed_utxo_ref,
                                s,
                                switchable_from: self.verification_horizon().map_or(s, |horizon| {
                                    h.saturating_sub(horizon).saturating_add(1)
                                }),
                            };
                            outcome_of(reason, tx, &at)
                        }
                        // A failed read or an inconsistent ancestry is the
                        // node's own.
                        _ => Outcome::Held(HeldReason::NotChecked),
                    };
                    (outcome, Some(TxCause::Step(err)))
                }
            };
        // A scan that could not read hides the verdict (DEC-620): the outputs of
        // a confirmed transaction are spent by itself.
        let (outcome, cause) = match outcome {
            Outcome::Created | Outcome::Held(_) | Outcome::Rejected(R::OutputUnavailable)
                if scan_fault =>
            {
                (
                    Outcome::Held(HeldReason::NotChecked),
                    Some(TxCause::ScanUnread),
                )
            }
            Outcome::Created if future => (
                Outcome::Held(HeldReason::Waiting),
                Some(TxCause::FutureReference),
            ),
            judged => (judged, cause),
        };
        Judgment {
            outcome,
            signatures_verified: derivation.signatures_verified,
            scan_fault,
            cause,
        }
    }

    /// Whether a transaction with `tx`'s uniqueness key is on the active chain
    /// (ending at `head`) above its inclusion floor and the window's of the
    /// next block `s` (DEC-349): a registration by its registered key
    /// (DEC-352); a balance-only one by the window scan; a UTXO-bearing one
    /// only when every UTXO input's available bit is 0 — an equivalent on the
    /// chain spent them all, so one set bit rules it out with no read
    /// (DEC-353). `Err` when a block could not be read and no other carries it
    /// (DEC-606).
    pub(super) fn already_confirmed(
        &self,
        tx: &TransactionView<'_>,
        head: u32,
        s: u32,
    ) -> Result<bool, ()> {
        if let Some(reg) = tx.as_registration() {
            return Ok(self.node_info.key_is_registered(reg.new_public_key()));
        }
        if !is_balance_only(tx) {
            let Some(cx) = tx.as_complex() else {
                return Ok(false);
            };
            // One available (or unresolvable) input rules an equivalent out;
            // a failed walk is a read fault, never "unspent".
            for ui in cx.inputs().filter_map(|input| input.as_utxo()) {
                let spent = match self.ancestor_at(head, ui.block_sequence()) {
                    Ok(Some(slot)) => {
                        self.blocks.utxo_available(slot, ui.output_index() as usize) != Some(true)
                    }
                    Ok(None) => false,
                    Err(_) => return Err(()),
                };
                if !spent {
                    return Ok(false);
                }
            }
        }
        let floor = inclusion_floor(tx).max(self.window_floor(s));
        self.ancestry_carries(head, floor, &mut |included| same_key(included, tx))
            .map(|at| at.is_some())
    }
}
