//! `on_tick`, the transaction entry points and the RAM readers beside them
//! (FR14, FR19, FR55).

use super::pacing::Release;
use super::*;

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
    /// Read-only query — returns the local node id (FR67).
    pub fn local_node_id(&self) -> u32 {
        self.local_node_id
    }

    /// The time-driven root (AR4). One outcome per call, in the FR46
    /// precedence (Story 8.4, DEC-409, DEC-458): (1) the FR9 pacing release
    /// ([`TickOutcome::RelayReleasedBlock`], DEC-456); (2) a created block —
    /// the approval evidence, then an FR45 ordinary block
    /// ([`TickOutcome::SendCreatedBlock`], DEC-406, DEC-459); (3) the grace
    /// expiry's support ([`TickOutcome::SendSupport`], DEC-491); (4) the FR19
    /// parent-recovery request; (5) the FR46
    /// replenishment request. A behaviour due but not taken in this call
    /// keeps its term armed, so the `NextCall` is `At(t)` with `t ≤ now` (the
    /// earliest due term's instant), which calls back at once (code review
    /// RD9); a locally refused one is not returned before the next
    /// state-changing call (DEC-452). A release or an admission runs the per-block step,
    /// so this is a root as `receive_block` is: a re-entry the step asked for
    /// runs here (DEC-390), then FR15 if mempool entries expired (DEC-371).
    /// Nothing is created after a release that moved the head in the same
    /// call: creation reads that head's `t_accept` and obligation, which
    /// `settle_call` records, so it runs on the next call (AC5) — whether the
    /// release relayed it or a switch in the same call moved the head away
    /// (a side branch left pending by a local failure connects in the
    /// release's pass and may outrank it, code review follow-up RD-A). A
    /// release that emitted nothing and left the head where it was —
    /// nothing due, an invalid candidate deleted, a local failure — passes on
    /// to creation, so a persistent local fault cannot spin the tick on the
    /// creation term (code review P1).
    pub fn on_tick(&mut self, now: u64) -> CallResult<TickOutcome> {
        debug_assert!(!self.reevaluation_due, "consumed at every root");
        let mut before = self.begin_call(now);
        let release = self.release_tick(now);
        // DEC-532: the creation arm's twin scan, handed to the settle.
        let mut scan = None;
        let created = match release {
            Release::None | Release::Refused
                if !self.reentry_due && self.head_mark() == before.head =>
            {
                self.create_own_block(now, &mut scan)
            }
            _ => Err(Creation::Open),
        };
        self.reenter_if_due();
        self.reevaluate_if_due();
        let release_refused = matches!(release, Release::Refused);
        let (outcome, creation) = match (release, created) {
            (Release::Relayed(block), _) => {
                (TickOutcome::RelayReleasedBlock(block), Creation::Open)
            }
            (_, Ok(block)) => (TickOutcome::SendCreatedBlock(block), Creation::Open),
            (_, Err(creation)) => {
                // The release, a sibling's switch or a re-entry may have moved
                // the anchor or the head: the arm runs on the origin the call
                // now holds (code review RP1).
                self.restart_grace_if_moved(&mut before, now);
                let outcome = match self.grace_tick(now) {
                    Some(support) => TickOutcome::SendSupport(support),
                    None => match self.parent_recovery_tick(now) {
                        TickOutcome::Idle => {
                            self.replenishment_tick(now).unwrap_or(TickOutcome::Idle)
                        }
                        request => request,
                    },
                };
                (outcome, creation)
            }
        };
        (
            outcome,
            self.settle_call(before, now, creation, release_refused, scan),
        )
    }

    /// FR19/FR46 parent recovery. First evaluates the FR46 **global emit
    /// cooldown** (`last_parent_request_emit_timestamp +
    /// parent_recovery_min_emit_interval ≤ now`); only if it has cleared does it
    /// select the most-overdue Stored head (deterministic FR63 tie-breaks) and
    /// emit **exactly one** [`ParentRecoveryRequest`], updating both the head's
    /// `last_request_timestamp` and the module-scope emit timestamp to `now`.
    ///
    /// Not while a corrupt slot waits for its release at the end of the call
    /// (DEC-584): a head table built meanwhile may not know the parent of the
    /// branch above that slot (DEC-653). The next call asks.
    fn parent_recovery_tick(&mut self, now: u64) -> TickOutcome {
        if self.slot_faults.corrupt.get() != NONE_REF {
            return TickOutcome::Idle;
        }
        let Some((min_emit, per_head_retry)) = self.parent_recovery_intervals() else {
            if self.chain_heads.earliest_recovery_deadline(0).is_some()
                && self.parent_told.changes_to(())
            {
                record!(warn, "parent state=impossible cause=no-configuration");
            }
            return TickOutcome::Idle;
        };

        let cooldown_cleared = self
            .last_parent_request_emit_timestamp
            .saturating_add(min_emit)
            <= now;
        if cooldown_cleared {
            match self
                .chain_heads
                .select_parent_recovery(&self.blocks, now, per_head_retry)
            {
                Some((slot, request)) => {
                    self.chain_heads.mark_requested(slot, now);
                    self.last_parent_request_emit_timestamp = now;
                    self.parent_told.forget();
                    record!(
                        debug,
                        "parent state=asked parent={} tip={}",
                        logging::name_of(
                            request.claimed_parent_sequence(),
                            request.missing_parent_hash()
                        ),
                        logging::name(
                            self.chain_heads
                                .tip_at(slot)
                                .and_then(|head| self.blocks.get(head))
                        )
                    );
                    TickOutcome::SendParentRecoveryRequest(request)
                }
                None => TickOutcome::Idle,
            }
        } else {
            TickOutcome::Idle
        }
    }

    // --- The transaction entrances (FR14 / FR55): two answers to one root -------

    /// FR14/FR10 transaction intake (Ready-state-only). Outside `Ready` the module
    /// returns [`ReceiveTransactionOutcome::NotReady`] (FR1: FR14's classification
    /// inputs — anchor-sequence window, already-confirmed detection, deferred
    /// evaluation — are defined against the active chain, which does not exist
    /// while collecting), also when it left `Ready` during this call (DEC-619).
    /// In `Ready` it classifies the transaction against the
    /// head and admits an Accepted or Deferred one to the mempool (Story 7.3,
    /// [`Self::take_transaction`]). Every return carries the pending
    /// parent-recovery and block-creation deadlines (AC2 of Story 8.3). The
    /// classification reads no clock, so the outcome depends only on the
    /// bytes and the state (FR14, FR63); `now` dates only the deadlines.
    pub fn receive_transaction(
        &mut self,
        tx: TransactionView<'_>,
        now: u64,
    ) -> CallResult<ReceiveTransactionOutcome> {
        use LocalRejectReason as R;
        use LocalTransactionOutcome::{Created, Held, Rejected};
        use ReceiveTransactionOutcome as O;
        let (outcome, next) = self.take_transaction(tx, now, true);
        let outcome = match outcome {
            Created => O::AcceptedToMempool,
            Held(_) | Rejected(R::OutputUnavailable) => O::Deferred,
            Rejected(R::NotReady) => O::NotReady,
            Rejected(R::AlreadyConfirmed) => O::AlreadyConfirmed,
            Rejected(R::DuplicateInMempool) => O::DuplicateInMempool,
            Rejected(R::Invalid | R::MempoolFull) => O::Rejected,
        };
        (outcome, next)
    }

    /// FR55 — submits a transaction of the local application (Story 10.5,
    /// DEC-604). The caller supplies it complete and signed, its vote target
    /// chosen; nothing in it is changed. It is judged as one from the radio
    /// ([`Self::receive_transaction`]) and admitted alike, except that one
    /// naming an unavailable output is refused, not held (DEC-620). Sending it
    /// on the radio is the caller's next step, after `Created` or `Held`.
    ///
    /// `Created` and `Held` say that the transaction is in the mempool when
    /// this call returns, not that it stays there. A transaction of the local
    /// node — signed by it or, unless held, paying a balance output to it — is
    /// always admitted, and evicted only by a later one of its own (FR33). Any
    /// other can be refused with [`LocalRejectReason::MempoolFull`] or evicted
    /// later, as one from the radio.
    ///
    /// Carries the pending deadlines, as every root does (AR4), and reads no
    /// clock for the answer (FR63).
    pub fn submit_local_transaction(
        &mut self,
        tx: TransactionView<'_>,
        now: u64,
    ) -> CallResult<LocalTransactionOutcome> {
        self.take_transaction(tx, now, false)
    }

    /// The next parent-recovery wake-up as the **exact** instant a request can
    /// next be emitted (AR4 scheduling-pull — no fixed periodic tick): the later
    /// of the earliest Stored-head per-head eligibility and the FR46 global emit
    /// cooldown clearing. `NextCall::Idle` when no Stored head awaits a parent
    /// (FR46 "deadline not scheduled when no Stored heads present"). An instant
    /// already in the past means "call back ASAP" (a request is due now).
    pub(super) fn next_parent_recovery_call(&self) -> NextCall {
        let Some((min_emit, per_head_retry)) = self.parent_recovery_intervals() else {
            return NextCall::Idle;
        };
        match self.chain_heads.earliest_recovery_deadline(per_head_retry) {
            Some(head_ready) => {
                let cooldown_clear = self
                    .last_parent_request_emit_timestamp
                    .saturating_add(min_emit);
                NextCall::At(head_ready.max(cooldown_clear))
            }
            None => NextCall::Idle,
        }
    }

    /// FR19 — the active-chain head's sequence, or `None` when no active head is
    /// established yet (collecting, pre-bootstrap). Architecture §3.1.
    pub fn current_active_head(&self) -> Option<u32> {
        if self.active_chain_head_idx == NONE_REF {
            return None;
        }
        self.blocks
            .get(self.active_chain_head_idx)
            .map(|entry| entry.sequence())
    }

    /// The bytes of the mempool transaction with this hash, for the bridge to
    /// send the FR13 addendum ([`ReceiveBlockOutcome::AcceptedAndSendReDisseminatedTx`])
    /// or the FR43 answer ([`ReplenishmentRequestOutcome::SendTransaction`])
    /// in the same task (DEC-316, DEC-378, DEC-602). `None` when no entry holds it — an
    /// eviction or removal since the outcome, and always outside Ready, where
    /// the pool is empty (DEC-315): the bridge then sends nothing.
    pub fn mempool_transaction(&self, hash: &[u8; 32]) -> Option<TransactionView<'_>> {
        self.mempool.get_by_hash(hash)
    }

    // FR44 creator-role determination is deliberately NOT a public query here.
    // It is an Epic-8-internal input to FR45 block creation (phase-gated inside
    // the scheduler — the determination is simply not made while collecting); any
    // external visibility is feature-gated introspection (architecture §3.5),
    // never a first-class public API method. See the Story-5.1 review record.

    /// The active-chain `(S_tail, S_head)` sequence bounds for the FR60 window
    /// check, or an [`SnakeChainWindowError`] explaining why there is none.
    ///
    /// `Result` (not `Option`) so the *reason* is explicit: `Err(NotReady)` while
    /// not `Ready` (Collecting / Processing — no active chain), which leaves the
    /// FR60 window inactive. In `Ready` it is the sequences of the
    /// `snake_chain_tail_idx` and `active_chain_head_idx` blocks (Story 9.1),
    /// with `S_tail ≤ S_head` because the tail is the head's ancestor. The intake
    /// caller only needs "window or not", so it maps this with `.ok()`.
    ///
    /// A Ready node always holds both blocks: every path into Ready establishes
    /// the tail, and every path that clears either index also leaves Ready. Were
    /// one missing anyway, the window stands down (`NotReady`) — FR60's
    /// fail-open, the same as for a missing `W` — rather than measuring against
    /// a freed slot.
    pub(super) fn active_snake_chain_window(&self) -> Result<(u32, u32), SnakeChainWindowError> {
        if !self.is_ready() {
            return Err(SnakeChainWindowError::NotReady);
        }
        let window = (
            self.blocks.get(self.snake_chain_tail_idx),
            self.blocks.get(self.active_chain_head_idx),
        );
        debug_assert!(
            window.0.is_some() && window.1.is_some(),
            "a Ready node holds its tail and head blocks"
        );
        match window {
            (Some(tail), Some(head)) => Ok((tail.sequence(), head.sequence())),
            _ => Err(SnakeChainWindowError::NotReady),
        }
    }

    /// FR11 duplicate-index probe used by the intake dispatcher: `true` iff a
    /// block with this `(sequence, hash)` is already in the block-tree.
    pub(crate) fn block_tree_contains(&self, sequence: u32, hash: &[u8; 32]) -> bool {
        self.blocks.find(sequence, hash).is_some()
    }

    /// Number of blocks currently retained in the block-tree. Test-only
    /// accessor for the `intake.rs` tests (a separate module cannot reach the
    /// private `blocks` field); `api`'s own tests read `self.blocks.len()`.
    #[cfg(test)]
    pub(crate) fn block_tree_len(&self) -> usize {
        self.blocks.len()
    }
}
