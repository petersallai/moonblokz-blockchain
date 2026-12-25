//! Public outcome and error types of the `Blockchain` API (AR4 single-outcome
//! results), re-exported from `api` so `crate::api::X` paths are unchanged.

use super::*;

/// Next-call deadline carried alongside every state-changing outcome.
///
/// Single-outcome scheduling-pull pattern (architecture §3.2): each
/// state-changing call returns at most one semantic outcome plus a
/// [`NextCall`] telling the bridge layer when to call back via
/// `embassy_time::Timer::at(...)`.
// Deliberately no derives yet: in the embedded target, every generated trait impl
// must justify its code-size cost. Re-evaluate Copy/Clone/Debug only when a later
// story demonstrates a concrete API/scheduler need.
pub enum NextCall {
    /// Call back at the given absolute monotonic timestamp (ms).
    /// `At(now)` (or any past instant) means "call back as soon as possible".
    At(u64),
    /// Nothing scheduled; do not wake.
    Idle,
}

/// `(outcome, scheduling)` pair returned by every state-changing API call.
pub type CallResult<T> = (T, NextCall);

/// Reasons the FR54 genesis bootstrap can be refused.
///
/// Story 1.4 surfaces `LocalNodeIdNotZero` (the FR54 caller-side
/// precondition), `StorageNotEmpty` (genesis is only valid on a fresh chain),
/// initial chain-config retention errors, and storage persistence failure.
/// The broader `InvalidConfig` precondition and full persisted-storage
/// emptiness detection on reboot arrive when Story 5.6+ enforces the complete
/// precondition set.
pub enum GenesisRejectReason {
    /// `local_node_id` was not `0`. Genesis is a node-zero-only operation
    /// (FR54).
    LocalNodeIdNotZero,
    /// The chain is not empty: this instance has already been bootstrapped
    /// (Block #0 present, or the initial chain-config already retained), so
    /// genesis must not run again and overwrite it. Walking-skeleton scope
    /// checks the in-memory chain state; detecting a non-empty *persisted*
    /// store on reboot is Story 5.6.
    StorageNotEmpty,
    /// `initial_chain_config_bytes` plus its content-signature trailer would
    /// not fit in the Block #1 chain-config payload.
    InitialChainConfigTooLarge,
    /// The configuration module refused the genesis content (FR8 acceptance:
    /// malformed framing, an unknown identifier, a width mismatch, a bytecode
    /// value under a literal-only parameter, or a bound violation). The chain
    /// is not bootstrapped; nothing is written.
    InitialChainConfigRejected,
    /// Block #0 or Block #1 could not be persisted through the storage seam,
    /// so genesis must not report success.
    StorageSaveFailed,
    /// The storage control plane is not initialized, so the FR54 durable
    /// configuration could not be committed. Checked **before** any write,
    /// because `save_block` does not need the control plane and
    /// `set_chain_configuration` does: without the check the two genesis
    /// blocks would persist and the configuration would not, leaving a chain
    /// no retry can complete.
    StorageNotInitialized,
    /// A genesis block is larger than the block-size limit the genesis
    /// configuration itself declares, so every peer would reject it at Tier 1
    /// and the chain would be unusable from its first block.
    GenesisBlockExceedsBlockSizeLimit,
    /// The crypto instance's public key is not `node_zero_public_key`, the
    /// chain's trust anchor (FR68, FR69; DEC-293). Genesis would sign blocks
    /// #0 and #1 with a key that every node, this one included, rejects as not
    /// node #0's. Checked before anything is signed or written.
    KeyMismatch,
}

/// The two genesis blocks produced by [`Blockchain::process_genesis`], created
/// and persisted in a single call. The caller broadcasts both over the radio,
/// lowest-sequence first.
///
/// - `block_zero` — node-#0 registration + initial self-transfer (FR54).
/// - `block_one` — the chain-config block carrying `initial_chain_config_bytes`,
///   `previous_hash` chained to `block_zero`.
///
/// Refusal is carried by the `Err(GenesisRejectReason)` half of
/// `process_genesis`'s `Result`, so there is no `Rejected` variant here — this
/// is a plain product of the two success blocks, not a single-outcome enum.
///
/// **Owned** [`Block`] values: genesis runs once, before any other call, so the
/// two blocks cost no standing buffer (no blockchain-owned emit buffer exists,
/// DEC-447).
pub struct GenesisBlocks {
    pub block_zero: Block,
    pub block_one: Block,
}

/// Outcome of the join/restart init follow-up [`Blockchain::initialize_from_storage`].
///
/// A node is constructed once via the single in-place constructor
/// [`Blockchain::init`] (which lands it in `Collecting` with an empty tree) and
/// then reads durable storage through this follow-up — the split keeps the
/// raw-pointer construction isolated from the storage-reading business
/// logic (architecture §3.6 "in-place constructor + role-specific follow-up").
///
/// Story 5.1 realized the empty-storage (fresh-join) outcome; Story 5.10 (FR59)
/// added the restart-from-durable-blocks arms below.
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum InitOutcome {
    /// Storage held no blocks (fresh join): the node stays in `Collecting` as a
    /// pure receiver and acquires the chain from the mesh (FR1).
    StartedCollecting,
    /// FR59 restart: the tree was rebuilt from durable blocks and the FR2/FR3/FR6
    /// spine carried it to `Ready`.
    ResumedReady,
    /// FR59 restart: the tree was rebuilt, but no candidate segment satisfied the
    /// FR2 stopping condition (or no configuration is held), so the node stays in
    /// `Collecting` and continues ordinary intake until one does.
    ///
    /// Named for the phase the node is actually in. The epics text called this
    /// `ResumedProcessing`, inherited from a superseded design in which the
    /// lifecycle phase was persisted; FR59 persists no phase marker and enters
    /// `Collecting` unconditionally, so that name would contradict the state it
    /// reports (Story 5.10, ratified 2026-09-20).
    ResumedCollecting,
    /// FR59 restart: the durable footprint cannot be used to rebuild.
    Rejected(RestartRejectReason),
}

/// Why an FR59 restart refused the durable store (architecture §3.6: a failed
/// precondition is a `Rejected` outcome, never a panic).
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum RestartRejectReason {
    /// Durable blocks are present but the control plane could not be read, so the
    /// configuration those blocks were validated under cannot be established.
    ControlPlaneUnreadable,
    /// The control plane holds a chain-config block that cannot be used — its
    /// envelope does not frame, its node-#0 content signature does not verify,
    /// or the configuration module refused its content. Continuing would run the
    /// chain under a configuration nobody committed to.
    ChainConfigUnusable,
    /// Durable blocks are present but not one of them could be rebuilt — every
    /// slot was unreadable or unmeasurable. Reported rather than silently
    /// answering `StartedCollecting`, which would discard the whole chain and
    /// present a damaged node as a fresh one.
    NoUsableTree,
    /// The node has already been initialized. `initialize_from_storage` is a
    /// one-shot boot step; a second call would rebuild over live state.
    AlreadyInitialized,
}

/// The FR14 / FR10 classification of a transaction submitted to
/// [`Blockchain::receive_transaction`]: exactly one per call, derived from the
/// active chain at the head and independent of transport origin. A status
/// only (FR10's minimal response).
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum ReceiveTransactionOutcome {
    /// FR1 — the module is not in `Ready`, or left it during this call
    /// (DEC-619).
    NotReady,
    /// Valid for the next block, its signatures verified, and admitted to the
    /// mempool (FR31).
    AcceptedToMempool,
    /// A transaction with the same uniqueness key is on the active chain inside
    /// the window, or the registration's key is registered (DEC-352).
    AlreadyConfirmed,
    /// A mempool entry, Deferred ones included, has the same uniqueness key.
    DuplicateInMempool,
    /// Parseable, but missing context a later chain state can supply (an
    /// unknown node, a balance short of the debit, a later slot or anchor, a
    /// spent UTXO input); held in the mempool under its Deferred marker (FR31).
    Deferred,
    /// Invalid in a way no later chain state cures, or refused by the
    /// mempool's FR33 eviction draw (FR31's capacity outcome, DEC-351).
    Rejected,
}

/// The answer of [`Blockchain::submit_local_transaction`] (FR55, DEC-604,
/// DEC-620). The sender's vote counts as used after `Created` and
/// `Held(Waiting)`, never after `Rejected`.
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum LocalTransactionOutcome {
    /// In the mempool, and a candidate for the next block that can carry it: a
    /// clean slot takes no registration and no UTXO output.
    Created,
    /// In the mempool under FR14's Deferred mark, in no block until a later
    /// state clears it.
    Held(HeldReason),
    /// Not added by this call.
    Rejected(LocalRejectReason),
}

/// Why [`Blockchain::submit_local_transaction`] holds a transaction (DEC-620).
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum HeldReason {
    /// Something is still to come: an unknown node, a balance short of the
    /// debit, a later slot or block. It becomes ordinary by itself when that
    /// arrives (FR15), or leaves the mempool when its references expire.
    Waiting,
    /// This node could not read a block it needed; the transaction may be
    /// sound, or on the active chain already. Ask
    /// [`Blockchain::query_transaction_state`] later, before making another,
    /// and count its vote when that finds it in a block.
    NotChecked,
}

/// Why [`Blockchain::submit_local_transaction`] did not take a transaction.
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum LocalRejectReason {
    /// FR1 — the module is not in `Ready`, or left it during this call
    /// (DEC-619). Send the transaction again when it is.
    NotReady,
    /// A transaction with the same FR14 uniqueness key is on the active chain,
    /// or the registration's key is registered. Nothing is left to send. It
    /// need not be this one: a variant with another fee has the same key, while
    /// [`Blockchain::query_transaction_state`] matches the exact bytes. Another
    /// payment needs another comment or anchor.
    AlreadyConfirmed,
    /// The mempool holds these bytes or a variant with the same key (a
    /// registration's key includes its sponsor there). Wait for that one: a
    /// variant with another fee does not replace it.
    DuplicateInMempool,
    /// A UTXO input names an output that is spent, does not exist, or differs
    /// in amount or address from the one in a block a chain switch can still
    /// replace. Make a new transaction from the available outputs; only a chain
    /// switch could make this one valid. The radio entrance holds such a
    /// transaction instead (DEC-353, DEC-620).
    OutputUnavailable,
    /// Invalid: correct it. The same bytes can still become valid when the
    /// judging state changes, for example with a reference more than `W` above
    /// the head, when this node is far behind the signer (DEC-357), after a
    /// chain switch that replaces a key (DEC-361) or frees a registration's id,
    /// or with a fee limit computed from the chain (DEC-355).
    Invalid,
    /// Acceptable, but FR33 found no room for it, never for a transaction of
    /// the local node. Send it again later. Entries evicted before the refusal
    /// stay evicted (DEC-394).
    MempoolFull,
}

/// The answer of [`Blockchain::query_balance`] (FR41, DEC-599).
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub struct NodeBalance {
    pub balance: u64,
    pub accumulated_vote: u32,
}

/// Why a node-balance query [`Blockchain::query_balance`] returned no balance:
/// neither reason may be read as a zero balance (FR41).
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum BalanceQueryError {
    /// FR1 — the module is not in `Ready`; value state does not exist yet.
    NotReady,
    /// The identifier is above the highest registered node's (DEC-599).
    UnknownNode,
}

/// One unspent output, as [`Blockchain::query_address_utxos`] reports it
/// (FR41): the reference a UTXO input spends it by (ADR-016), and its amount.
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub struct AddressUtxo {
    pub block_sequence: u32,
    pub output_index: u16,
    pub amount: u64,
}

/// Why the list of [`Blockchain::query_address_utxos`] is missing or
/// incomplete.
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum UtxoQueryError {
    /// FR1 — the module is not in `Ready`; nothing was delivered.
    NotReady,
    /// A block that still holds an unspent output could not be read: what was
    /// delivered is valid, the list is incomplete (DEC-597, DEC-600). A read
    /// error can pass, so ask again. A corrupt block is released by a later
    /// state-changing call, one per call, and from then on the node answers
    /// `NotReady` until it is Ready again (DEC-584).
    Unreadable,
}

/// Why a block-retrieval query ([`Blockchain::query_block_by_hash`] /
/// [`Blockchain::query_block_by_sequence`]) returned no block.
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum BlockQueryError {
    /// FR1/FR42 — the module is not in `Ready`; block-retrieval is not served.
    NotReady,
    /// The active chain as this node holds it has no such block: it is unknown,
    /// ahead of the head, on a side branch only, or no longer held. The cases
    /// are not told apart (DEC-601).
    NotAvailable,
    /// The block is on the active chain but could not be read (DEC-597). A read
    /// error can pass, so ask again. A corrupt block is released by a later
    /// state-changing call, one per call, and from then on the node answers
    /// `NotReady` until it is Ready again (DEC-584).
    Unreadable,
}

/// The answer of [`Blockchain::query_transaction_state`] (FR40).
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum TransactionState {
    /// Not known to the module (neither in the mempool nor confirmed on-chain).
    Unknown,
    /// Present in the mempool but not yet confirmed on the active chain.
    InMempool,
    /// In a block of the active chain. The exposure at each depth, per value of
    /// `H`, is the depth table of the algorithmic risk register's AR-020.
    Confirmed {
        /// How many blocks stand above the confirming block.
        depth: u32,
        /// The confirming block, or a block below it, less than `H` deep, has a
        /// signed twin (FR70): the chain may still move to the other one.
        /// An approval of the block does not clear it.
        is_disputed: bool,
        /// The confirming block is at least `H` deep on a chain at least `W`
        /// long: no branch switch can drop it.
        is_final: bool,
    },
}

/// Why a transaction-state query [`Blockchain::query_transaction_state`]
/// returned no state.
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum TxStateQueryError {
    /// FR1/FR40 — the module is not in `Ready`; transaction state is unavailable.
    NotReady,
    /// A block that could change the answer could not be read (DEC-597,
    /// DEC-607). Ask again after a state-changing call.
    Unreadable,
}

/// Single-outcome classification returned by [`Blockchain::receive_block`]
/// (FR10; single-outcome scheduling-pull pattern, AR4). Exactly one variant is
/// produced per submitted block, and the response carries no descriptive
/// payload beyond the [`RejectReason`] discriminant (FR10 minimal-response
/// convention). Classification is deterministic in the block bytes + current
/// authoritative state and is independent of transport origin.
///
/// Epic 4 realizes the three terminal variants; Story 6.4 adds
/// [`Self::AcceptedAndSendSupport`], which carries an **owned**
/// [`SupportMessage`] (D4), and Story 7.5 [`Self::AcceptedAndSendReDisseminatedTx`],
/// which carries a transaction hash (DEC-316), so the enum has no lifetime. A
/// created or released block is never an intake outcome: it is
/// [`TickOutcome::SendCreatedBlock`] / [`TickOutcome::RelayReleasedBlock`]
/// (DEC-406, DEC-447, DEC-456). One component per
/// call (FR10): when support is due, the FR13 addendum is dropped, not
/// deferred (DEC-378).
///
/// **FR19 parent recovery is emitted from the tick, not here.** The architecture
/// §3.2 sketch also lists `AcceptedAndSendParentRecoveryRequest`, and Story 4.3
/// forward-tagged it to Story 4.4 — but per FR19/FR46 a parent-recovery request
/// is a *scheduler* effect gated by the FR46 global emit cooldown, so Story 4.4
/// emits it from [`Blockchain::on_tick`] as [`TickOutcome::SendParentRecoveryRequest`],
/// and `receive_block` that creates/retains a Stored head returns
/// `(AcceptedSilently, NextCall::At(next tick))` instead. This variant is
/// therefore **not** added to `ReceiveBlockOutcome` (it would never be emitted).
/// See the Story 4.4 "Emission surface" Dev Note.
// Same derive discipline as `AdmitError`/`LifecyclePhase`: no `Copy`/`Clone` in
// production (binary-size cost on embedded targets); `Debug` only under test.
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum ReceiveBlockOutcome {
    /// FR11 — the block's `(sequence, block_hash)` is already in the retained
    /// block-tree; it is not re-stored and not re-advanced through FR9.
    DuplicateKnown,
    /// FR16 — the block passed Tier 1 and was stored at [`BlockStatus::Stored`];
    /// no addendum effect is produced in Epic 4.
    AcceptedSilently,
    /// FR16 / FR60 — the block was refused; see [`RejectReason`].
    Rejected(RejectReason),
    /// FR12 — the block was admitted as [`Self::AcceptedSilently`] would be, and
    /// it is a deviating block the local node endorses: the bridge sends the
    /// support message to its proposer. Issuing support changes no chain
    /// state.
    AcceptedAndSendSupport(SupportMessage),
    /// FR13 — the block was admitted as [`Self::AcceptedSilently`] would be,
    /// joined the active chain with ordinary transactions, and left a mempool
    /// transaction its creator could have selected over its cheapest one, by
    /// fee-per-byte, room, UTXO outputs, references and content class, and
    /// still valid now (DEC-376, DEC-379, DEC-380): the bridge reads its bytes
    /// with [`Blockchain::mempool_transaction`] in the same task and sends it
    /// again. Carries the transaction's SHA-256 hash (DEC-316). A caller that
    /// does not re-disseminate discards it. Changes no chain state.
    AcceptedAndSendReDisseminatedTx([u8; 32]),
    /// FR9 pacing (Story 8.4, DEC-443, DEC-455) — a small transaction block
    /// extending the active head arrived before `t_accept + ID 1`. It passed
    /// the per-block step (or the step failed locally) and is stored, held:
    /// not relayed, not applied. The module releases it on the tick
    /// ([`TickOutcome::RelayReleasedBlock`]); the wait is information only
    /// (DEC-036).
    Deferred {
        /// `t_accept + ID 1 − now`, in milliseconds.
        remaining_wait_time_ms: u64,
    },
}

/// FR26 — the classification of a received support message (Story 6.5,
/// DEC-229). It carries nothing else (FR10 minimal response), and it gates the
/// radio relay.
///
/// The bridge maps it, and a [`SupportView::from_bytes`] `None`, onto the radio
/// layer: `Accepted` is reported as `MessageProcessingResult::NewSupportAdded`,
/// which queues the message for relay; `Rejected` and `None` are dropped, with
/// no relay. The bridge itself is AR12's.
// Same derive discipline as `ReceiveBlockOutcome`.
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum ReceiveSupportOutcome {
    /// Every applicable FR26 check holds: relay the message.
    Accepted,
    /// An applicable check failed, or the message is already known: drop it.
    Rejected,
}

/// Why a block was refused at intake. Per the FR10 minimal-response convention
/// the caller observes only this discriminant, never the granular
/// [`Tier1Failure`].
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum RejectReason {
    /// FR60 — outside the active `snake_chain` window (`S_new >= S_head + W` or
    /// `S_new < S_tail`). Ready-state only; never produced in collecting state.
    OutOfWindow,
    /// FR16 exact evidence of invalidity — any Story 4.2 Tier 1 gating failure,
    /// or the FR17 chain-config content mismatch. Not stored, not added to the
    /// tree, not advanced through FR9.
    InvalidEvidence,
    /// Operational refusal — the block could not be persisted or retained
    /// (`AdmitError::TableFull`: a table is full and no branch may be evicted
    /// for the block, FR57; or a storage-save failure). This is **not** an FR10
    /// block-validity classification: the block may be perfectly valid but
    /// could not be stored.
    ///
    /// No retry state is kept (DEC-463): the block leaves no state behind,
    /// and the call's `NextCall` is computed as at any root (`settle_call`).
    /// The block is obtained again by relay
    /// — the caller reports nothing to the radio that marks the message seen,
    /// so a later copy reaches [`Blockchain::receive_block`] again — or by
    /// parent recovery once a descendant names it.
    Unstorable,
}

/// FR19 parent-recovery request payload — the outbound message the module asks
/// the radio layer to send when a Stored head's tail-point parent is missing.
///
/// Non-borrowing owned struct (architecture §3.2): it carries the missing
/// parent's hash and the *claimed* parent sequence (`tail_point.sequence − 1`),
/// so the radio layer / peers can locate and return the block. Emitted by
/// [`Blockchain::on_tick`] as [`TickOutcome::SendParentRecoveryRequest`] — the
/// FR46 scheduler surface, **not** inline from `receive_block` (the FR46 global
/// emit cooldown is a tick concept; see the Story 4.4 "Emission surface" note).
// Same derive discipline as the outcome enums: no `Copy`/`Clone` in production;
// `Debug` only under test.
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub struct ParentRecoveryRequest {
    missing_parent_hash: [u8; 32],
    claimed_parent_sequence: u32,
}

impl ParentRecoveryRequest {
    pub(crate) fn new(missing_parent_hash: [u8; 32], claimed_parent_sequence: u32) -> Self {
        Self {
            missing_parent_hash,
            claimed_parent_sequence,
        }
    }

    /// The hash of the missing parent block (the tail-point's `previous_hash`).
    pub fn missing_parent_hash(&self) -> &[u8; 32] {
        &self.missing_parent_hash
    }

    /// The claimed sequence of the missing parent (`tail_point.sequence − 1`).
    pub fn claimed_parent_sequence(&self) -> u32 {
        self.claimed_parent_sequence
    }
}

/// Outcome of [`Blockchain::receive_replenishment_request`] (FR43, DEC-602).
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum ReplenishmentRequestOutcome {
    /// The node is not Ready (FR1): no answer.
    NotReady,
    /// No answer: every transaction this node could include in its next block
    /// is in the snapshot or refused now, or the same request was answered less
    /// than ID 22 ago (DEC-189, DEC-618), or the node's own state gave no next
    /// block (the sequence ceiling, a missing configuration).
    Nothing,
    /// Send the transaction with this hash to the requester; its bytes are
    /// read with [`Blockchain::mempool_transaction`]; `None` there means that
    /// there is nothing to send any more.
    SendTransaction([u8; 32]),
}

/// Single-outcome result of [`Blockchain::on_tick`] (AR4). One per call, in
/// the FR46 precedence (Story 8.4, DEC-409, DEC-458): the FR9 pacing release,
/// a created block, the parent-recovery request, the replenishment request
/// (Story 8.5 adds support between the created block and the request). A
/// behaviour due but not taken in this call keeps its term armed, so the
/// `NextCall` is `At(t)` with `t ≤ now`, which calls back at once; a locally
/// refused one waits for the next state-changing call (DEC-452).
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum TickOutcome {
    /// No time-driven behavior fired this tick.
    Idle,
    /// FR9 — a block held by pacing (`ReceiveBlockOutcome::Deferred`) reached
    /// `t_accept + ID 1`, passed the per-block step and is the active head:
    /// relay it as a received block (DEC-456, DEC-457). Read it through
    /// [`Blockchain::stored_block`]. Its original sender is not kept.
    RelayReleasedBlock(StoredBlock),
    /// FR45 — broadcast the block this node just created, admitted and made
    /// its active head. Read it through [`Blockchain::stored_block`]; every
    /// created block kind uses this variant (DEC-447).
    SendCreatedBlock(StoredBlock),
    /// FR47 / FR12 — a grace expiry admitted the rank of a held candidate's
    /// creator, and the node endorses it: broadcast the support (DEC-203,
    /// DEC-491).
    SendSupport(SupportMessage),
    /// FR19 — emit a single parent-recovery request for the selected Stored head.
    SendParentRecoveryRequest(ParentRecoveryRequest),
    /// FR46 — the mempool content is below the fill threshold: send a
    /// replenishment request (DEC-461). The caller fills the message with
    /// [`Blockchain::replenishment_snapshot`].
    SendMempoolReplenishmentRequest,
}

/// A reference to a block stored in this node's block table (DEC-447,
/// DEC-457): its slot and its hash, so a slot reused since then is never read
/// as that block ([`Blockchain::stored_block`] answers `None`).
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub struct StoredBlock {
    pub(super) idx: u32,
    pub(super) hash: [u8; 32],
}
