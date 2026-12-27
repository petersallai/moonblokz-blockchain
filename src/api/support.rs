//! FR12 support emission and FR26 support intake (Stories 6.4, 6.5).

use super::grace::GraceCheck;
use super::*;

/// Why the local node does not support an admitted deviation (record 21).
#[cfg_attr(test, derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub(crate) enum Withheld {
    NotReady,
    /// The active set is not known (record 23).
    ActiveSetOff,
    /// A block the decision needs is not in the table.
    MissingBlock,
    /// A block the decision needs could not be read.
    Unreadable,
    /// At or below the support floor.
    BelowFloor,
    /// The proposer has the node's support for another block at `p`.
    OtherSupported,
    /// The block's signature was not verified.
    Unverified,
    /// The block does not stand on the active block at `p − 1`.
    ParentNotActive,
    /// The grace schedule does not admit its creator yet.
    NotAdmitted,
    /// The state could not be taken back after the look at the schedule.
    Restore,
    /// The block has not joined the active chain yet.
    NotConnected,
    /// It owes a replay it does not carry, or carries one it does not owe.
    ReplayMismatch,
    /// The active block at `p` is not DEC-200's sibling case.
    OtherBlockActive,
    NoDeviation,
    /// An evidence for a deviation at `p` is held.
    EvidenceHeld,
    /// A block of the regular creator at `p` is held.
    RegularBlock,
    NotMember,
    /// No room to remember another support.
    RingFull,
}

/// What became of a received support that is relayed (record 22).
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum SupportTaken {
    /// Kept for the local node's own deviation.
    Counted,
    /// For another node's deviation, the signature checked or not checkable.
    Verified,
    Unverified,
    /// For the local node's deviation, whose approval is over.
    ApprovalOver,
    /// This supporter's is kept already.
    HeldAlready,
    /// Enough are kept.
    Surplus,
    /// The supporter has no key here: not checkable.
    MissingKey,
}

/// Why a received support is dropped (record 22).
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum SupportRefusal {
    RestartRefused,
    Duplicate,
    /// The supporter is not a registered node.
    UnknownNode,
    EvidenceHeld,
    /// The named proposer did not make the block, or it is no deviation.
    WrongProposer,
    RegularBlock,
    NotMember,
    SignatureInvalid,
}

/// Why the local node's open accumulator is over (record 20).
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum ApprovalEnd {
    /// None is open.
    Closed,
    NotReady,
    RunBound,
    BlockDeleted,
    ParentNotActive,
    BelowFloor,
    OwnEvidence,
    OtherEvidence,
    RegularBlock,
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
    /// FR26 (Story 6.5) — classifies a received support message and gates its
    /// radio relay: [`ReceiveSupportOutcome::Accepted`] means relay it,
    /// [`ReceiveSupportOutcome::Rejected`] drop it. It runs in every lifecycle
    /// state (FR1's gating list is not extended), from the message bytes and
    /// the module state alone, never the transport origin: the relay sender is
    /// not part of the [`SupportView`] (DEC-229). The bridge reports `Accepted`
    /// as the radio layer's `NewSupportAdded`, and drops `Rejected` and a
    /// `SupportView::from_bytes` `None` alike.
    ///
    /// The checks, cheapest first (AC2): (v) the relay-dedupe cache, a hit is
    /// `Rejected`; then, when the deviation is **on the active chain** (ready,
    /// held there, `S_tail ≤ p ≤ S_head` by sequence; D4), the supporter id at
    /// most `max_known_node_id`, (iv-a) no approval block above it (RAM),
    /// (iii) the proposer is the deviation's creator and the deviation is in
    /// deviation form, (iv-c) no validated block of the originally-top node `u`
    /// beside it,
    /// and (iv-b) the supporter in the ADR-015 subgroup at `p − 1` within `p +
    /// H > S_head`; off the active chain, in ready state, only (iv-c); and
    /// last (ii), the signature, whenever the supporter's key is derivable.
    /// Any check that cannot be evaluated is deferred, never rejected — also
    /// on a local read failure (DEC-232, DEC-233). Supports whose deviation is
    /// not on the active chain and whose key is not derivable are relayed
    /// unverified (AR-023).
    ///
    /// **The proposer's exception** (Story 6.6 D3, DEC-237): for the tuple of
    /// the local node's open accumulator, `(p, hash(d), local_node_id)`, (iv-b)
    /// is not run; FR27's authoritative subgroup check, the rank lookup in the
    /// accumulator, replaces it, after every other check has passed. A
    /// non-member is `Rejected`, and so is a bad signature where (ii) was
    /// deferred and is now checked against the supporter's registered key (the
    /// key at `p − 1`: keys never change); a verified support is not verified
    /// again. The first support of each rank is stored until `r_eff` are held;
    /// a valid support for a held rank, or past `r_eff`, stays `Accepted`, not
    /// stored. The accumulator's liveness is checked first after the FR26
    /// checks (RAM; before a deferred verification also its reads): a dead
    /// accumulator is cleared, and the support is classified as a plain relay,
    /// (iv-b) included.
    ///
    /// The state it changes is the dedupe cache (an `Accepted` message is
    /// cached as relayed) and the accumulator. A node that refused its restart
    /// rejects everything, as `receive_block` does.
    pub fn receive_support(
        &mut self,
        support: SupportView<'_>,
        now: u64,
    ) -> CallResult<ReceiveSupportOutcome> {
        // Story 8.4 AC2: `Idle` — a refused restart is terminal, its tree
        // empty: nothing to schedule.
        if self.restart_refused {
            self.record_support(&support, &Err(SupportRefusal::RestartRefused));
            return (ReceiveSupportOutcome::Rejected, NextCall::Idle);
        }
        let before = self.begin_call(now);
        let (sequence, key, supporter) = (
            support.deviation_sequence(),
            self.support_dedupe.key(support.tail()),
            support.supporter(),
        );
        let taken = if self.support_dedupe.contains(sequence, key, supporter) {
            Err(SupportRefusal::Duplicate)
        } else {
            self.support_is_acceptable(&support)
                .and_then(|verified| self.accumulate_support(&support, verified))
        };
        self.record_support(&support, &taken);
        let outcome = if taken.is_ok() {
            self.support_dedupe.insert(sequence, key, supporter);
            ReceiveSupportOutcome::Accepted
        } else {
            ReceiveSupportOutcome::Rejected
        };
        (
            outcome,
            self.settle_call(before, now, Creation::Open, false, None),
        )
    }

    /// Record 22, one per call of [`Self::receive_support`].
    fn record_support(
        &self,
        support: &SupportView<'_>,
        taken: &Result<SupportTaken, SupportRefusal>,
    ) {
        let supporter = support.supporter();
        let block = logging::name_of(support.deviation_sequence(), &support.hash());
        match taken {
            Ok(SupportTaken::Counted) => {
                let (_, needed, held) = self.approval.counts();
                record!(
                    debug,
                    "support-received supporter={supporter} block={block} result=counted held={held} needed={needed}"
                );
            }
            Ok(taken) => record!(
                debug,
                "support-received supporter={supporter} block={block} result=relayed cause={}",
                logging::why(taken)
            ),
            Err(refusal) => record!(
                debug,
                "support-received supporter={supporter} block={block} result=refused cause={}",
                logging::why(refusal)
            ),
        }
    }

    /// FR26 checks (ii)–(iv) for a support not in the dedupe cache: whether
    /// (ii) verified the signature (`false`: deferred). See
    /// [`Self::receive_support`].
    fn support_is_acceptable(&self, support: &SupportView<'_>) -> Result<bool, SupportRefusal> {
        let (p, supporter, proposer, hash) = (
            support.deviation_sequence(),
            support.supporter(),
            support.proposer(),
            support.hash(),
        );
        // On the active chain (D4): held there, inside the window by sequence
        // (horizon blocks keep the flag).
        let on_chain = self.blocks.find(p, &hash).filter(|&idx| {
            self.blocks
                .get(idx)
                .is_some_and(BlockEntry::is_on_active_chain)
                && self
                    .active_snake_chain_window()
                    .is_ok_and(|(tail, head)| tail <= p && p <= head)
        });
        // A fact block in deviation form is an ordinary deviation (code
        // review P1, DEC-501 (a)).
        if let Some(d_idx) = on_chain {
            // The accumulator's rank lookup replaces (iv-b) only while it is
            // live: a dead one is cleared at the hook and the support is a
            // plain relay, which (iv-b) still classifies.
            let own = self.is_own_tuple(p, &hash, proposer) && self.approval_live_ram().is_ok();
            self.on_chain_support_holds(d_idx, p, supporter, proposer, own)?;
        } else if self.is_ready() {
            if self.off_chain_u_block_stops(p, &hash) {
                return Err(SupportRefusal::RegularBlock);
            }
            // DEC-329: a deviation held as a sibling of the active block at
            // `p` gets (ii) and (iii) as on the active chain.
            if let Some(verdict) = self.held_sibling_support(support) {
                return verdict.map(|()| true);
            }
        }
        match self.support_signature_holds(support, on_chain.is_some()) {
            Some(false) => Err(SupportRefusal::SignatureInvalid),
            verdict => Ok(verdict.is_some()),
        }
    }

    /// Whether `(p, hash, proposer)` is the tuple of the local node's open
    /// accumulator (Story 6.6 D3).
    fn is_own_tuple(&self, p: u32, hash: &[u8; HASH_SIZE], proposer: u32) -> bool {
        proposer == self.local_node_id && self.approval.deviation() == Some((p, hash))
    }

    /// Story 6.6 AC5 (D3) — the accumulation step for a support every FR26
    /// check passed (`verified`: whether (ii) checked its signature). Another
    /// tuple is untouched. For the proposer's own tuple, a non-member or a bad
    /// signature is refused. See [`Self::receive_support`].
    fn accumulate_support(
        &mut self,
        support: &SupportView<'_>,
        verified: bool,
    ) -> Result<SupportTaken, SupportRefusal> {
        if !self.is_own_tuple(
            support.deviation_sequence(),
            &support.hash(),
            support.proposer(),
        ) {
            return Ok(if verified {
                SupportTaken::Verified
            } else {
                SupportTaken::Unverified
            });
        }
        let d_idx = match self.approval_live_ram() {
            Ok(d_idx) => d_idx,
            Err(end) => {
                self.record_approval_end(&end);
                self.approval.clear();
                return Ok(SupportTaken::ApprovalOver);
            }
        };
        let j = self
            .approval
            .rank_of(support.supporter())
            .ok_or(SupportRefusal::NotMember)?;
        if self.approval.holds_rank(j) {
            return Ok(SupportTaken::HeldAlready);
        }
        if self.approval.is_complete() {
            return Ok(SupportTaken::Surplus);
        }
        if !verified {
            if let Err(end) = self.approval_live_reads(d_idx) {
                self.record_approval_end(&end);
                self.approval.clear();
                return Ok(SupportTaken::ApprovalOver);
            }
            // A member is in `A` at `p − 1`, so it created a block and is
            // registered; a missing key is the node's own inconsistency: not
            // stored, never evidence.
            let Some(key) = self.registered_key(support.supporter()) else {
                return Ok(SupportTaken::MissingKey);
            };
            if !self.support_verifies(support, key) {
                return Err(SupportRefusal::SignatureInvalid);
            }
        }
        self.approval.store(j, support.signature());
        Ok(SupportTaken::Counted)
    }

    /// Record 20 when the open accumulator died without its evidence, once per
    /// deviation.
    pub(super) fn record_approval_end(&self, end: &ApprovalEnd) {
        if !matches!(end, ApprovalEnd::Closed | ApprovalEnd::OwnEvidence)
            && let Some((p, hash)) = self.approval.deviation()
        {
            self.record_given_up(p, hash, self.approval.counts(), logging::why(end));
        }
    }

    pub(super) fn record_given_up(
        &self,
        p: u32,
        hash: &[u8; HASH_SIZE],
        (_, needed, held): (u8, u8, u8),
        cause: Cause,
    ) {
        if self.approval_told.changes_to(p) {
            record!(
                warn,
                "approval state=given-up block={} held={held} needed={needed} cause={cause}",
                logging::name_of(p, hash)
            );
        }
    }

    /// The end of a call: record 20 for an accumulator that died in it, as far
    /// as RAM tells, and record 23 while the node cannot support, once each.
    pub(super) fn record_support_state(&self) {
        if !logging::ON {
            return;
        }
        if let Err(end) = self.approval_live_ram() {
            self.record_approval_end(&end);
        }
        if !self.is_ready() || self.active_set.is_valid() {
            self.support_off_told.forget();
        } else if self.support_off_told.changes_to(()) {
            record!(error, "support-off cause={}", self.active_set.off());
        }
    }

    /// The registered key of `node` (node 0's is a construction input).
    pub(super) fn registered_key(&self, node: u32) -> Option<&[u8; PUBLIC_KEY_SIZE]> {
        if node == 0 {
            Some(&self.node_zero_public_key)
        } else {
            self.node_info.public_key_of(node)
        }
    }

    /// Story 6.6 AC6 (D5, DEC-239) — whether the open accumulator is live: the
    /// single pure predicate for its discard and its release; it never mutates.
    /// The RAM half ([`Self::approval_live_ram`]) and then the reads
    /// ([`Self::approval_live_reads`]). Only `&mut` sites clear on an error.
    pub(super) fn approval_live(&self) -> Result<(), ApprovalEnd> {
        self.approval_live_ram()
            .and_then(|d_idx| self.approval_live_reads(d_idx))
    }

    /// AC6's RAM half: an accumulator is open, `d` is held (its index is the
    /// result), its parent is the active block at `p − 1` inside the window,
    /// `p > F` and `p + H > S_head`, complete or not (Story 6.7 D1, DEC-258:
    /// the run bound withdrew DEC-240's lift, so a package is never carried
    /// past `p + H`, and DEC-239's complete-package floor exemption with it).
    pub(super) fn approval_live_ram(&self) -> Result<u32, ApprovalEnd> {
        let (p, hash) = self.approval.deviation().ok_or(ApprovalEnd::Closed)?;
        let (Some(h), Some(s_head)) = (
            self.verification_horizon(),
            self.blocks
                .get(self.active_chain_head_idx)
                .map(BlockEntry::sequence),
        ) else {
            return Err(ApprovalEnd::NotReady);
        };
        if p.checked_add(h).is_none_or(|bound| bound <= s_head) {
            return Err(ApprovalEnd::RunBound);
        }
        let d_idx = self.blocks.find(p, hash).ok_or(ApprovalEnd::BlockDeleted)?;
        let parent = self.blocks.get(d_idx).map_or(NONE_REF, |d| d.parent_ref());
        if !self.approval_parent_holds(p, parent) {
            return Err(ApprovalEnd::ParentNotActive);
        }
        if p <= self.non_conflict.floor() {
            return Err(ApprovalEnd::BelowFloor);
        }
        Ok(d_idx)
    }

    /// AC6's read half for the deviation at `d_idx`: no validated evidence
    /// block for any deviation at `p`, and no validated block of `u =
    /// first_voted(d)` at `p` on `p − 1` (DEC-200, DEC-183). Only validated
    /// blocks stop (D5: a planted unverified block must not silence a
    /// deviation), and a failed read never discards (local I/O is not
    /// evidence). The proposer's own evidence, once admitted, makes it false:
    /// the FR27 release. A fact block in deviation form gets the same `u`
    /// stop as any deviation (DEC-183, DEC-501 (a), DEC-503).
    fn approval_live_reads(&self, d_idx: u32) -> Result<(), ApprovalEnd> {
        self.approval_live_reads_with(d_idx, self.header_at(d_idx).map(|(_, u)| u))
    }

    /// [`Self::approval_live_reads`] with `u = first_voted(d)` already read
    /// (`None`: the read failed, so only the evidence half is evaluable).
    pub(super) fn approval_live_reads_with(
        &self,
        d_idx: u32,
        u: Option<u32>,
    ) -> Result<(), ApprovalEnd> {
        let entry = self.blocks.get(d_idx).ok_or(ApprovalEnd::BlockDeleted)?;
        let (p, parent) = (entry.sequence(), entry.parent_ref());
        if self.holds_own_evidence(d_idx, p) {
            return Err(ApprovalEnd::OwnEvidence);
        }
        if self.holds_evidence_at(p) == Some(true) {
            return Err(ApprovalEnd::OtherEvidence);
        }
        if u.is_some_and(|u| {
            self.creator_block_at(parent, p, u, [d_idx, d_idx], true) == Some(true)
        }) {
            return Err(ApprovalEnd::RegularBlock);
        }
        Ok(())
    }

    /// Story 6.7 AC10 (D3) — whether a held evidence block descends from the
    /// local deviation at `d_idx` (sequence `p`) and was created by the local
    /// node: a RAM scan, then one header read per candidate. The AC4 rules
    /// admit above `d` only its creator's blocks, and the first evidence
    /// closes the run, so such a block is the proposer's own evidence (also as
    /// a side block, while a heavier approval-less sibling is the head): the
    /// release. The creator check keeps out a block stored unjudged (a walk
    /// fault at intake); an unreadable header does not release.
    pub(super) fn holds_own_evidence(&self, d_idx: u32, p: u32) -> bool {
        (0..MAX_BLOCKS as u32).any(|idx| {
            self.blocks.get(idx).is_some_and(|entry| {
                entry.payload_type() == PAYLOAD_TYPE_APPROVAL
                    && entry.sequence() > p
                    && self.ancestor_at(idx, p).ok().flatten() == Some(d_idx)
                    && self
                        .header_at(idx)
                        .is_some_and(|(creator, _)| creator == self.local_node_id)
            })
        })
    }

    /// Story 6.6 AC6, Story 6.7 D3 — whether a validated evidence block
    /// (`payload_type` 4, on the active chain) names a deviation at `p`:
    /// a RAM scan of the block table, then one read per candidate. `None` when
    /// none does but a read failed: the discard counts it as not held, the
    /// emission as held.
    fn holds_evidence_at(&self, p: u32) -> Option<bool> {
        let mut failed = false;
        for idx in 0..MAX_BLOCKS as u32 {
            let Some(entry) = self.blocks.get(idx) else {
                continue;
            };
            // The evidence extends the deviation's branch, so it lies above `p`;
            // only an active evidence block counts (Story 6.7 D3, DEC-260): it
            // passed Tier 3 (or the pass's trust) and descends from the active
            // `p − 1`.
            if entry.payload_type() != PAYLOAD_TYPE_APPROVAL
                || entry.sequence() <= p
                || !entry.is_on_active_chain()
            {
                continue;
            }
            match self.evidence_deviation(idx) {
                Some(Some(sequence)) if sequence == p => return Some(true),
                Some(_) => {}
                None => failed = true,
            }
        }
        (!failed).then_some(false)
    }

    /// The deviation sequence the evidence block at `idx` names; `Some(None)`
    /// when its read header is not type 4 or its payload does not frame;
    /// `None` on a failed read. Its own read buffer.
    #[inline(never)]
    fn evidence_deviation(&self, idx: u32) -> Option<Option<u32>> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self.view_retained(idx, &mut buf)?;
        Some(
            (view.payload_type() == PAYLOAD_TYPE_APPROVAL)
                .then(|| ApprovalView::from_payload(view.payload()))
                .flatten()
                .map(|approval| approval.deviation_sequence()),
        )
    }

    /// FR26 for a deviation `d` (at `d_idx`, sequence `p`) on the active chain:
    /// the supporter watermark, (iv-a), (iii), (iv-c) and (iv-b), cheapest
    /// first (D4, D5). For the proposer's `own` tuple (iv-b) is not run: the
    /// accumulator's rank lookup answers it (Story 6.6 D3).
    fn on_chain_support_holds(
        &self,
        d_idx: u32,
        p: u32,
        supporter: u32,
        proposer: u32,
        own: bool,
    ) -> Result<(), SupportRefusal> {
        // Ids are contiguous: a supporter in `A` at `p − 1` is at most the
        // head's watermark. Not `public_key_of`: a pre-seed node has no key.
        if supporter > self.node_info.max_known_node_id() {
            return Err(SupportRefusal::UnknownNode);
        }
        let Some(s_head) = self
            .blocks
            .get(self.active_chain_head_idx)
            .map(BlockEntry::sequence)
        else {
            return Ok(());
        };
        let above = s_head - p + 1;
        // (iv-a), RAM only and so first: an approval block above `d` is its
        // evidence (FR27). The walk's result also answers (iv-b) below.
        let above_d = self.active_above(d_idx, above);
        if above_d == AboveP::Evidence {
            return Err(SupportRefusal::EvidenceHeld);
        }
        // (iii): the signed proposer is `d`'s creator, and `d` deviates. A
        // failed read defers (iii) and (iv-b).
        let header = self.header_at(d_idx);
        if let Some((creator_d, first_voted_d)) = header
            && (proposer != creator_d || creator_d == first_voted_d)
        {
            return Err(SupportRefusal::WrongProposer);
        }
        let (Some((creator_d, u)), Some(parent)) =
            (header, self.blocks.get(d_idx).map(BlockEntry::parent_ref))
        else {
            return Ok(());
        };
        // (iv-c): a validated block of `u` beside `d`.
        if self.creator_block_at(parent, p, u, [d_idx, d_idx], true) == Some(true) {
            return Err(SupportRefusal::RegularBlock);
        }
        // (iv-b): a valid counter and a configuration; deferred otherwise.
        // No evidence above `d` (iv-a) means `p + H > S_head` (the run bound,
        // `ValidationReason::RunBound`: the active block at `p + H` would be
        // `d`'s evidence), so the `p − 1` correction's dropped blocks are still
        // in the horizon, and only `d`'s creator is above it (DEC-325).
        if own {
            return Ok(());
        }
        let (Some(w), Some(configuration)) = (
            self.active_chain_length(),
            self.chain_config.active_configuration(),
        ) else {
            return Ok(());
        };
        if !self.active_set.is_valid() || above_d != AboveP::Clean {
            return Ok(());
        }
        let member = self.in_subgroup_at(
            supporter,
            p,
            parent,
            proposer,
            u,
            creator_d,
            above,
            w,
            configuration.required_support(),
        );
        if member == Some(false) {
            return Err(SupportRefusal::NotMember);
        }
        Ok(())
    }

    /// FR26 (iv-c) for a deviation not on the active chain, in ready state:
    /// whether a validated block of the originally-top node `u` stands at `p`
    /// beside it. `u` comes from (b) the deviation's own header, when it is
    /// held on the active block at `p − 1` (a forged header can only stop its
    /// own creator's supports), else (c) the validated header of the active
    /// block at `p`, when that is an approval-less deviation; otherwise the
    /// check is not evaluable (D5).
    fn off_chain_u_block_stops(&self, p: u32, hash: &[u8; HASH_SIZE]) -> bool {
        let candidate = match self.blocks.find(p, hash) {
            Some(x_idx) => {
                let Some(parent) = self.blocks.get(x_idx).map(BlockEntry::parent_ref) else {
                    return false;
                };
                if !self
                    .blocks
                    .get(parent)
                    .is_some_and(|e| e.is_on_active_chain() && e.sequence() + 1 == p)
                {
                    return false;
                }
                x_idx
            }
            None => {
                let head = self.active_chain_head_idx;
                let (Some(Some(a_idx)), Some(s_head)) = (
                    self.ancestor_at(head, p).ok(),
                    self.blocks.get(head).map(BlockEntry::sequence),
                ) else {
                    return false;
                };
                if self.active_above(a_idx, s_head - p + 1) != AboveP::Clean {
                    return false;
                }
                a_idx
            }
        };
        let Some(parent) = self.blocks.get(candidate).map(BlockEntry::parent_ref) else {
            return false;
        };
        match self.header_at(candidate) {
            Some((creator, u)) if creator != u => {
                self.creator_block_at(parent, p, u, [candidate, candidate], true) == Some(true)
            }
            _ => false,
        }
    }

    /// DEC-329 — FR26 (iii) and (ii) for a support whose deviation the node
    /// holds off the active chain on the active block at `p − 1` (a sibling of
    /// the active block at `p`), in ready state. (iii) first, on the held header
    /// alone, before the watermark walk (code review RP2): the signed
    /// proposer is the deviation's creator and the deviation deviates (a
    /// failed read defers (iii) alone, as on the active chain). (ii): both
    /// branches share every block up to `p − 1`, so a supporter registered
    /// there — every member of `A` at `p − 1` is — has the same key on both,
    /// and its signature is checked. `Some` when (iii) fails or (ii) ran;
    /// `None` when the case does not apply, the watermark at `p − 1` is not
    /// derivable or the supporter is above it: the caller's general rule then
    /// decides (deferred, AC8).
    fn held_sibling_support(
        &self,
        support: &SupportView<'_>,
    ) -> Option<Result<(), SupportRefusal>> {
        let (p, supporter, proposer) = (
            support.deviation_sequence(),
            support.supporter(),
            support.proposer(),
        );
        let x = self.blocks.find(p, &support.hash())?;
        let entry = self.blocks.get(x)?;
        if entry.is_on_active_chain()
            || !self
                .blocks
                .get(entry.parent_ref())
                .is_some_and(|e| e.is_on_active_chain() && e.sequence() + 1 == p)
        {
            return None;
        }
        if let Some((creator, first_voted)) = self.header_at(x)
            && (proposer != creator || creator == first_voted)
        {
            return Some(Err(SupportRefusal::WrongProposer));
        }
        let watermark = self.watermark_below(p)?;
        if supporter > watermark {
            return None;
        }
        let key = self.registered_key(supporter)?;
        Some(if self.support_verifies(support, key) {
            Ok(())
        } else {
            Err(SupportRefusal::SignatureInvalid)
        })
    }

    /// The registration watermark at `p − 1`: the head's, less every
    /// registration in the active blocks at `p ..= S_head` (ids are
    /// contiguous, one per registration, FR34). A read for each transaction
    /// block among them; `None` beyond the switch bound (`S_head − p ≥ H`,
    /// FR58: no switch reaches such a sibling) or on a failed read.
    pub(super) fn watermark_below(&self, p: u32) -> Option<u32> {
        self.watermark_below_from(self.active_chain_head_idx, p)
    }

    /// DEC-514 — [`Self::watermark_below`] relative to `tip`, the block
    /// `node_info` stands at (the active head, or a judged block's parent in
    /// the connect walk and the FR3 pass): `tip`'s watermark less every
    /// registration in `p ..= S_tip` on `tip`'s chain. A transaction block
    /// is read, but for a run's replays: while the run opened at `p` is
    /// still open at `tip` (`active_open_run`, which moves with `node_info`),
    /// every block above `p` is its proposer's replay, and a transaction
    /// block there holds the carry-forward alone (DEC-548), no registration —
    /// so inside a run only the opener is read (Story 9.5, deferred-work
    /// 1132). Its own frame (one read buffer): call it outside any
    /// projection closure (DEC-136).
    #[inline(never)]
    pub(super) fn watermark_below_from(&self, tip: u32, p: u32) -> Option<u32> {
        let s_tip = self.blocks.get(tip)?.sequence();
        if s_tip.checked_add(1)?.checked_sub(p)? > self.verification_horizon()? {
            return None;
        }
        let mut watermark = self.node_info.max_known_node_id();
        let mut cur = tip;
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let in_run = self.active_open_run == p;
        for _ in p..=s_tip {
            let entry = self.blocks.get(cur)?;
            if entry.payload_type() == PAYLOAD_TYPE_TRANSACTION && !(in_run && entry.sequence() > p)
            {
                let view = self.view_retained(cur, &mut buf)?;
                let registrations = view
                    .transactions()?
                    .iter()
                    .filter(|tx| tx.as_registration().is_some())
                    .count();
                watermark = watermark.checked_sub(u32::try_from(registrations).ok()?)?;
            }
            cur = entry.parent_ref();
        }
        Some(watermark)
    }

    /// FR26 (ii): the supporter's signature over the 45 B content, when its
    /// key is derivable (D4): node 0's always; in ready state, any registered
    /// key when the deviation is on the active chain, else a key that is
    /// branch-independent at the tail (DEC-157's rule). `Some(verdict)` when
    /// verified, `None` when not derivable: deferred.
    fn support_signature_holds(&self, support: &SupportView<'_>, on_chain: bool) -> Option<bool> {
        let supporter = support.supporter();
        let key = if supporter == 0 {
            Some(&self.node_zero_public_key)
        } else if !self.is_ready() {
            None
        } else if on_chain {
            self.node_info.public_key_of(supporter)
        } else {
            self.blocks
                .get(self.snake_chain_tail_idx)
                .is_some_and(|tail| self.key_is_branch_independent(supporter, tail.sequence()))
                .then(|| self.node_info.public_key_of(supporter))
                .flatten()
        };
        Some(self.support_verifies(support, key?))
    }

    /// FR26 (ii) / FR27 — the support's signature over its 45 B content
    /// against `key`. Its own frame: the backend values never overlap a read
    /// buffer.
    #[inline(never)]
    fn support_verifies(&self, support: &SupportView<'_>, key: &[u8; PUBLIC_KEY_SIZE]) -> bool {
        #[cfg(test)]
        crate::approval::test_seams::count(&crate::approval::test_seams::VERIFICATIONS);
        let bytes = support_message_bytes(
            support.proposer(),
            support.deviation_sequence(),
            &support.hash(),
        );
        match (
            MultiSignature::new(support.signature()),
            PublicKey::new(key),
        ) {
            (Ok(signature), Ok(key)) => {
                self.crypto.verify_multi_signature(&bytes, &signature, &key)
            }
            _ => false,
        }
    }

    /// FR12 / ADR-015 (Story 6.4) — whether the local node endorses the
    /// admitted block `x` at `x_idx` (creator `x_creator`, header
    /// `first_voted_node` `x_first_voted`, from the view in hand), and the
    /// signed support message when it does. Every condition is a runtime check
    /// (AC5), RAM-only ones first. Issuing support changes no chain state beyond the
    /// non-conflict record and the support floor.
    ///
    /// In order: (1) `p > F`, `F` first raised to `S_head − H` (D8); (2) the
    /// grace seam, false until Story 8.5; (3) no conflicting live support in
    /// the ring; `x` signature-verified (D3) on a flagged parent at `p − 1`;
    /// (4) replay completion at `p` (Story 6.6 D6, DEC-240): the block `x`
    /// itself drops, at `p − W`, is preserved by `x` — for the balance kind,
    /// `x` is a balance block exactly when the active block at `p` is
    /// (Story 9.3 D3, DEC-539); (5) the shape (DEC-200):
    /// `d`, the active block at `p`, is `x` or another proposer's
    /// approval-less deviation, every active block above `p` is by `d`'s
    /// creator, and `x` deviates from `u`; (6) the resolution stop (DEC-183):
    /// no validated evidence block for any deviation at `p` (a failed read
    /// counts as held) and no validated block at `p` on `p − 1` by `u` (Story
    /// 6.6 D5, amending DEC-233: an unverified one no longer stops); (7) the
    /// local node is in `A'` and in the subgroup.
    ///
    /// **`u` comes from a validated header** (D3): `x`'s own `first_voted_node`
    /// when `x` is active, else `d`'s. Sound only because `p > F` and `F` is
    /// at least the ready-entry head: blocks up to it were validated with an
    /// incomplete projection, where the vote check does not pin the top;
    /// everything above it, with a complete one, which does. A non-top
    /// creator's block in normal form (`first_voted_node == creator`) passes
    /// that check — grace admission is local and unbuilt (I-10) — and is
    /// classed as no deviation here, the safe direction.
    ///
    /// Story 8.5 calls the same function when a grace expiry admits a held
    /// candidate (DEC-203). It takes `x`'s creator and `first_voted_node` as
    /// arguments, not only `x_idx` as AC3 sketched, so the intake path reads
    /// nothing for them; 8.5 reads them from the held candidate's header.
    pub(super) fn evaluate_support(
        &mut self,
        x_idx: u32,
        x_creator: u32,
        x_first_voted: u32,
        grace: GraceCheck,
    ) -> Result<SupportMessage, Withheld> {
        // (1) Live sequence (D8), raised first, whatever follows: `F = max(F,
        // S_head − H)`. `p > F` implies `p + H > S_head`, so the window of
        // `p − 1` is retained, and catches a head the drive or a switch moved
        // past intake's FR58 check in this same call.
        let head = self.active_chain_head_idx;
        let missing = Withheld::MissingBlock;
        let s_head = self.blocks.get(head).ok_or(Withheld::NotReady)?.sequence();
        let configuration = self
            .chain_config
            .active_configuration()
            .ok_or(Withheld::NotReady)?;
        let (h, w, required_support) = (
            configuration.verification_horizon(),
            configuration.active_chain_length(),
            configuration.required_support(),
        );
        self.non_conflict.raise_floor(s_head.saturating_sub(h));
        if !self.is_ready() {
            return Err(Withheld::NotReady);
        }
        if !self.active_set.is_valid() {
            return Err(Withheld::ActiveSetOff);
        }
        let x = self.blocks.get(x_idx).ok_or(missing)?;
        let (p, x_hash, x_parent, x_verified, x_payload_type) = (
            x.sequence(),
            *x.hash(),
            x.parent_ref(),
            x.is_signature_verified(),
            x.payload_type(),
        );
        if p <= self.non_conflict.floor() {
            return Err(Withheld::BelowFloor);
        }
        // (3) Non-conflict (D8); `x` verified against the key at `p − 1` (D3)
        // on the active block at `p − 1`.
        let key = NonConflictRing::key_of(&x_hash);
        let ring = self.non_conflict.check(x_creator, p, key);
        if ring == RingCheck::Conflict {
            return Err(Withheld::OtherSupported);
        }
        if !x_verified {
            return Err(Withheld::Unverified);
        }
        if !self
            .blocks
            .get(x_parent)
            .is_some_and(|parent| parent.is_on_active_chain() && parent.sequence() + 1 == p)
        {
            return Err(Withheld::ParentNotActive);
        }
        // (2) Grace eligibility (D3), after the RAM checks: its run case
        // rewinds the engine (Story 8.5 AC9).
        self.grace_admitted(x_creator, grace)?;
        // `y`, the active block at `p` (RAM), shared by steps (4) and (5):
        // step (5) needs it, so the head stands at or above `p` here.
        let d_idx = self
            .ancestor_at(head, p)
            .ok()
            .flatten()
            .ok_or(Withheld::NotConnected)?;
        // (4) Replay completion at `p` (D6): `x`'s own drop, the block at
        // `p − W` (none while `p < W`), is preserved by `x`. Obligations that
        // come due above `p − 1` do not stop support. An unreadable or
        // released block gives none: local I/O never endorses.
        //
        // The balance half (Story 9.3 D3, DEC-539): `x` is a balance block
        // exactly when `y` is one. Exact, where the active state is not:
        // `x` and `y` share the parent `p − 1`, so they owe the same thing;
        // `y` passed the binding there (it is on the active chain, so judged
        // at Tier 3 — pending side heads and Stored-unjudged blocks are not on
        // it), and a balance block stands only where a balance replay is owed
        // (DEC-519; trigger 2 owes one as `Balance`, DEC-544). The
        // active state, past `y`'s seed moves, would endorse an `x` without
        // the replay (deferred-work 646) and an unowed balance `x`. RAM: the
        // entries' payload flags; `x == y` passes trivially. With `y` not a
        // balance block the drop owes no balance replay at `p − 1`, which no
        // later seed move can create. The chain-config half keeps
        // [`Self::extension_preserves`] (its flag is RAM-exact, no fee); the
        // UTXO half (Story 9.5 D5, DEC-550) is the balance half's shape:
        // [`Self::carry_forward_agrees`], below `W` too, where nothing is
        // owed and `x` must carry none (DEC-550 as amended by the 9.5 review).
        let x_balance = x_payload_type == PAYLOAD_TYPE_BALANCE;
        let y_payload_type = self.blocks.get(d_idx).ok_or(missing)?.payload_type();
        if x_balance != (y_payload_type == PAYLOAD_TYPE_BALANCE) {
            return Err(Withheld::ReplayMismatch);
        }
        if !x_balance {
            let preserved = match p.checked_sub(w) {
                Some(dropped_sequence) => {
                    let dropped = self
                        .ancestor_at(x_parent, dropped_sequence)
                        .ok()
                        .flatten()
                        .ok_or(missing)?;
                    let entry = self.blocks.get(dropped).ok_or(missing)?;
                    if entry.payload_type() == PAYLOAD_TYPE_CHAIN_CONFIG {
                        Some(self.extension_preserves(x_idx, dropped))
                    } else {
                        self.carry_forward_agrees(x_idx, d_idx, Some(dropped))
                    }
                }
                None => self.carry_forward_agrees(x_idx, d_idx, None),
            };
            if !preserved.ok_or(Withheld::Unreadable)? {
                return Err(Withheld::ReplayMismatch);
            }
        }
        // (5) Shape (DEC-200), deviation and `u`. The first storage reads.
        let (creator_d, u) = if d_idx == x_idx {
            (x_creator, x_first_voted)
        } else {
            let (d_creator, d_first_voted) = self.header_at(d_idx).ok_or(Withheld::Unreadable)?;
            // Another proposer's (not a twin) deviation, and `x` claims the
            // same top: a normal-form `x` (I-10) or one naming another top is
            // no deviation to endorse, the safe direction as in shape (a).
            if d_creator == x_creator
                || d_creator == d_first_voted
                || x_first_voted != d_first_voted
            {
                return Err(Withheld::OtherBlockActive);
            }
            (d_creator, d_first_voted)
        };
        if x_creator == u {
            return Err(Withheld::NoDeviation);
        }
        // Above `p`: no approval evidence, so only `d`'s creator (FR27 run
        // rules, DEC-325). At most `H − 1` blocks, since `p + H > S_head`.
        let above = s_head - p + 1;
        match self.active_above(d_idx, above) {
            AboveP::Clean => {}
            AboveP::Evidence => return Err(Withheld::EvidenceHeld),
            AboveP::Unreadable => return Err(missing),
        }
        // (6) Resolution stop (DEC-183): a validated evidence block for any
        // deviation at `p` (a failed read counts as held, the conservative
        // side), or a validated block of `u` at `p` (D5: an unverified one
        // must not silence the deviation).
        let unreadable = Withheld::Unreadable;
        if self.holds_evidence_at(p).ok_or(unreadable)? {
            return Err(Withheld::EvidenceHeld);
        }
        if self
            .creator_block_at(x_parent, p, u, [x_idx, d_idx], true)
            .ok_or(unreadable)?
        {
            return Err(Withheld::RegularBlock);
        }
        // (7) `A'` at `p − 1` and the subgroup (D2, ADR-015).
        let member = self.in_subgroup_at(
            self.local_node_id,
            p,
            x_parent,
            x_creator,
            u,
            creator_d,
            above,
            w,
            required_support,
        );
        if !member.ok_or(unreadable)? {
            return Err(Withheld::NotMember);
        }

        // Emission (AC7): record, then sign in its own frame.
        if ring == RingCheck::Free && !self.non_conflict.insert(x_creator, p, key) {
            return Err(Withheld::RingFull);
        }
        let bytes = support_message_bytes(x_creator, p, &x_hash);
        let support_signature = self.sign_support(&bytes);
        // Story 6.5 (AC3): cache the node's own support as relayed, so a
        // neighbour's echo of it is not relayed back.
        let local = self.local_node_id;
        let dedupe_key = self.support_dedupe.key(&support_body_tail(
            local,
            x_creator,
            &x_hash,
            &support_signature,
        ));
        if !self.support_dedupe.contains(p, dedupe_key, local) {
            self.support_dedupe.insert(p, dedupe_key, local);
        }
        Ok(SupportMessage {
            supporter_node_id: local,
            proposer_node_id: x_creator,
            deviation_sequence: p,
            deviation_block_hash: x_hash,
            support_signature,
        })
    }

    /// [`Self::evaluate_support`] with record 21, for a deviation only.
    pub(super) fn decide_support(
        &mut self,
        x_idx: u32,
        x_creator: u32,
        x_first_voted: u32,
        grace: GraceCheck,
    ) -> Option<SupportMessage> {
        let block = logging::name(self.blocks.get(x_idx));
        let decided = self.evaluate_support(x_idx, x_creator, x_first_voted, grace);
        if x_creator != x_first_voted {
            match &decided {
                Ok(_) => record!(debug, "support state=sent block={block}"),
                Err(why) => record!(
                    debug,
                    "support state=withheld block={block} cause={}",
                    logging::why(why)
                ),
            }
        }
        decided.ok()
    }

    /// DEC-550 — FR12 step (4), the UTXO half: `x` carries a carry-forward
    /// exactly when `y` at `y_idx`, the active block at `p`, carries one.
    /// They share the parent `p − 1`, so they owe the same thing, and `y`
    /// passed the binding on the active chain (DEC-546: a valid block
    /// carries a carry-forward exactly where its position owed one); the
    /// active state stands above `p`, where a chain-info custodian fee is the
    /// head's, not `p − 1`'s (deferred-work 646 / 650). RAM pre-filter: a
    /// carry-forward is owed only where the dropping block `dropped` has a
    /// set bit (a carry-forward clears none; nothing at or above `p` can
    /// spend `p − W`'s outputs) — `dropped` is `None` below `W`, where
    /// nothing is owed —, and only a transaction block carries one. So `y`
    /// is read only behind the set bit, while a transaction-block `x` is
    /// read either way: where nothing is owed it must carry none, or the
    /// support would endorse a block every validator refuses
    /// (`CarryForwardUnowed`; the one-way form DEC-539 rejected for the
    /// balance half). `x == y` passes. `None` on a failed read: local I/O
    /// never endorses.
    fn carry_forward_agrees(&self, x_idx: u32, y_idx: u32, dropped: Option<u32>) -> Option<bool> {
        if x_idx == y_idx {
            return Some(true);
        }
        let carries = |idx: u32| {
            if self.blocks.get(idx)?.payload_type() == PAYLOAD_TYPE_TRANSACTION {
                self.carries_carry_forward_at(idx)
            } else {
                Some(false)
            }
        };
        let owed = match dropped {
            Some(dropped) => self.blocks.has_available_utxo(dropped)?,
            None => false,
        };
        let y_carries = if owed { carries(y_idx)? } else { false };
        Some(carries(x_idx)? == y_carries)
    }

    /// FR48 / FR12 (Story 6.6 D6) — whether the block at `x_idx` preserves the
    /// obligation of `dropped`, the block it drops: no obligation (RAM), or
    /// `x` is the matching replay kind (one read, its own buffer). An
    /// unclassifiable or unreadable block: `false`.
    #[inline(never)]
    pub(super) fn extension_preserves(&self, x_idx: u32, dropped: u32) -> bool {
        match self.tail_obligation(dropped) {
            Ok(TailObligation::None) => true,
            Ok(obligation) => {
                let mut buf = [0u8; MAX_BLOCK_SIZE];
                self.view_retained(x_idx, &mut buf)
                    .is_some_and(|x| tail_drop_binding(obligation, &x) == TailBinding::Advance)
            }
            Err(_) => false,
        }
    }

    /// The active blocks above `d_idx`, the active block at `p`, walked down from
    /// the head: `above − 1` of them, with `above = S_head − p + 1`. RAM only:
    /// the payload-type flags. Shared by FR12 emission (6.4) and FR26 intake
    /// (6.5).
    ///
    /// No creator check (DEC-325): a deviation-form `d` opens a run, and every
    /// active block above it passed the FR27 run rules in the per-block step
    /// (`check_run_rules`; in a window-anchored pass `d` itself settles the
    /// run state), so until an approval block every one of them is `d`'s
    /// creator's (`ValidationReason::RunCreator`).
    pub(super) fn active_above(&self, d_idx: u32, above: u32) -> AboveP {
        let head = self.active_chain_head_idx;
        let mut cur = head;
        for _ in 1..above {
            let Some(entry) = self.blocks.get(cur) else {
                return AboveP::Unreadable;
            };
            if entry.payload_type() == PAYLOAD_TYPE_APPROVAL {
                return AboveP::Evidence;
            }
            cur = entry.parent_ref();
        }
        if cur != d_idx {
            return AboveP::Unreadable;
        }
        AboveP::Clean
    }

    /// Whether a retained child of `parent` at `p`, other than the `skip`
    /// entries, was created by `creator` (DEC-183's originally-top block):
    /// `Some(true)` if one was; `None` if none was but a read failed; else
    /// `Some(false)`. With `validated_only`, only a block on the active chain or
    /// signature-verified counts (FR26 (iv-c), FR12 emission and the FR27
    /// accumulator alike: DEC-233 as amended by Story 6.6 D5, a planted
    /// unverified block must not silence a deviation). The `parent_ref` and
    /// flag filters are RAM, so only a candidate costs a read.
    pub(super) fn creator_block_at(
        &self,
        parent: u32,
        p: u32,
        creator: u32,
        skip: [u32; 2],
        validated_only: bool,
    ) -> Option<bool> {
        // An unlinked block has no resolved parent: every root would match.
        if parent == NONE_REF {
            return None;
        }
        let mut failed = false;
        for idx in 0..MAX_BLOCKS as u32 {
            if skip.contains(&idx) {
                continue;
            }
            let Some(entry) = self.blocks.get(idx) else {
                continue;
            };
            if entry.parent_ref() != parent
                || entry.sequence() != p
                || (validated_only && !entry.is_on_active_chain() && !entry.is_signature_verified())
            {
                continue;
            }
            match self.header_at(idx) {
                Some((c, _)) if c == creator => return Some(true),
                Some(_) => {}
                None => failed = true,
            }
        }
        (!failed).then_some(false)
    }

    /// AC5 check 7 (6.4) and FR26 (iv-b) (6.5): whether `node` is in
    /// `A' = A \ {proposer, u}` at `p − 1` and among its `m` smallest node
    /// values. `None` when a read the correction needs fails (local: 6.4 gives
    /// no support, intake defers); `Some(false)` is the only "not a member",
    /// including a node beyond `max_known_node_id`. The head's watermark,
    /// not `p − 1`'s, only bounds the range (DEC-514): a node registered in
    /// `p ..= S_head` created no block below `p`, so it is in no active set
    /// at `p − 1` and `A'` excludes it. `A` at `p − 1` is the
    /// active set corrected on the fly (D2): the `above` active blocks in `[p,
    /// S_head]`, all by `creator_d`, leave it, and the blocks they dropped
    /// (`[p − W, S_head − W]`, in the horizon, one read each) return. Their
    /// creators are noted in a transient `[bool; MAX_NODES]` in this frame
    /// (about 1 KB at the reference build), never in the counter. The
    /// physical window is always `[max(0, S_head − W + 1), S_head]`: no
    /// switch shortens a matured window (DEC-209), and a ready entry rebuilds
    /// it.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub(super) fn in_subgroup_at(
        &self,
        node: u32,
        p: u32,
        parent: u32,
        proposer: u32,
        u: u32,
        creator_d: u32,
        above: u32,
        w: u32,
        required_support: u8,
    ) -> Option<bool> {
        #[cfg(test)]
        crate::approval::test_seams::count(&crate::approval::test_seams::SUBGROUP_EVALS);
        let last_node = self.node_info.max_known_node_id().min(MAX_NODES as u32 - 1);
        // Before any index by `node`: a wire id can be anything.
        if node > last_node {
            return Some(false);
        }
        let mut returned = [false; MAX_NODES];
        let Some(returning_d) = self.parent_set_correction(
            self.active_chain_head_idx,
            p,
            self.physical_counter_tail(),
            w,
            creator_d,
            &mut returned,
        )?
        else {
            return Some(false);
        };
        let a_prime = APrime {
            proposer,
            u,
            creator_d,
            above,
            returning_d,
            returned: &returned,
        };
        let member = |n: &u32| a_prime.contains(&self.active_set, *n);
        let eligible = (0..=last_node).filter(member).count() as u32;
        if !member(&node) {
            return Some(false);
        }
        let Some(m) = subgroup_size(required_support, eligible) else {
            return Some(false);
        };
        // Story 7.6 (DEC-386): the currency at `p − 1`, walked down from the
        // active head; a failed read leaves the question unevaluable.
        let currency = self.circulating_currency_at(self.active_chain_head_idx, parent, true)?;
        let seed = subgroup_seed(p, currency, proposer);
        Some(in_subgroup(&seed, node, (0..=last_node).filter(member), m))
    }

    /// The `A`-at-`p − 1` correction (6.4 D2), shared by every `A'` computation
    /// (6.4 emission, 6.5 intake, 6.6 open, 6.7 evidence): the active blocks
    /// in `[p, tip]`, all by `creator_d`, leave the window again (the caller's
    /// `above`), and the blocks that left the counter's window since `p − 1` —
    /// `[p − W, counter_tail − 1]`, measured from the counter's actual tail
    /// (the physical one in Ready, a chain switch's virtual one on the walk;
    /// Story 6.7 AC8), in the horizon, one read each — return. Their creators
    /// are marked in `returned`; the count of `creator_d`'s returning blocks
    /// is the result. `Some(None)`: a returning creator id beyond this build's
    /// capacity, chain data, so no member; `None`: a failed read, local, not
    /// evaluable.
    pub(super) fn parent_set_correction(
        &self,
        tip: u32,
        p: u32,
        counter_tail: u32,
        w: u32,
        creator_d: u32,
        returned: &mut [bool; MAX_NODES],
    ) -> Option<Option<u32>> {
        let mut returning_d = 0u32;
        if let Some(last) = counter_tail.checked_sub(1) {
            for sequence in p.saturating_sub(w)..=last {
                let creator = self
                    .ancestor_at(tip, sequence)
                    .ok()
                    .flatten()
                    .and_then(|idx| self.header_at(idx))
                    .map(|(creator, _)| creator);
                match creator {
                    Some(c) if c == creator_d => returning_d += 1,
                    Some(c) if (c as usize) < MAX_NODES => returned[c as usize] = true,
                    Some(_) => return Some(None),
                    None => return None,
                }
            }
        }
        Some(Some(returning_d))
    }

    /// AC7 — signs the support content with the local node's multi-signature
    /// key, in its own frame: the backend's signature value and the signer's
    /// working set never overlap a read buffer.
    #[inline(never)]
    fn sign_support(&self, bytes: &[u8; SUPPORT_MESSAGE_SIZE]) -> [u8; MULTI_SIGNATURE_SIZE] {
        *self.crypto.multi_sign(bytes).serialize()
    }
}
