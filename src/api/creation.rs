//! FR45 ordinary transactional block creation (Story 8.3; DEC-405, DEC-406,
//! DEC-443..452).
//!
//! The creation root is [`Blockchain::on_tick`] (DEC-406): in Ready, the
//! local node — the top of the active head's creator order (DEC-440),
//! registered with the key it signs with (DEC-446) — fills a block from the
//! mempool by FR45's greedy rule (DEC-405 (1)–(6), DEC-449), builds and signs
//! it, and admits it through the core every inbound block takes
//! ([`Blockchain::admit_created`]). Only a block that became the active head
//! is handed over, by reference ([`CreatedBlock`], DEC-447).
//!
//! The pull is driven by one rule at every state-changing return
//! ([`Blockchain::settle_call`]): the earliest of the parent-recovery call,
//! `At(now)` when a RAM bound of the fill reaches trigger (a)'s threshold, and
//! trigger (b)'s instant `t_accept + ID 1` (DEC-450). The gates are the
//! pull's own ([`Blockchain::creation_gate`]), so a returned instant is never
//! refused for a reason that persists.

use super::duplicate::inclusion_floor;
use super::evidence::{is_clean_slot, is_clean_transaction};
use super::mempool_drive::expired;
use super::redissemination::utxo_outputs;
use super::*;
use crate::creator::admitted;

/// `t_accept` before a root with a clock has seen the active head (genesis
/// takes no `now`): trigger (b)'s instant saturates, and the first root
/// records its own `now`.
pub(super) const T_ACCEPT_UNSET: u64 = u64::MAX;

/// The active head as one identity: its slot and its hash, so a slot reused
/// by another block is never mistaken for the same head (DEC-444).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct HeadMark {
    idx: u32,
    hash: [u8; 32],
}

/// What a call's own creation attempt leaves for the creation call it
/// returns (DEC-452, amending DEC-450). Every root but `on_tick` passes
/// [`Creation::Open`].
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Creation {
    /// No attempt, or nothing included: the RAM bound decides.
    Open,
    /// This call's exact fill included a transaction but stayed below the
    /// trigger-(a) threshold before trigger (b)'s instant: only that instant
    /// is returned. The bound also counts candidates the fill skips for size,
    /// the output cap or a repeated registration key, so its `At(now)` would
    /// repeat on an unchanged state.
    FillShort,
    /// The attempt failed locally: the vote growth or the signing failed, or
    /// a built block did not become the active head (a storage write, a full
    /// table, an `Extension::Local` step): no creation call until the next
    /// state-changing call, so a persistent fault cannot turn into a signing
    /// loop (DEC-452).
    Refused,
}

/// Trigger (a): the payload (`2 + Σ len`, FR9's "actually-included payload
/// size") reaches `percent` (ID 20) of the block-size limit.
fn reaches_threshold(payload: usize, limit: usize, percent: u8) -> bool {
    payload as u64 * 100 >= limit as u64 * u64::from(percent)
}

/// FR45 condition (2): `tx` fits the content class of what `builder` holds —
/// the first included registration or complex transaction fixes the kind
/// (DEC-449) — and no included registration carries its `new_public_key`
/// (DEC-358).
fn fits_class(builder: &BlockBuilder, tx: &TransactionView<'_>) -> bool {
    let Some(held) = builder.transactions() else {
        return true;
    };
    let registration = tx.as_registration();
    let complex = tx.as_complex().is_some();
    held.iter().all(|other| match other.as_registration() {
        Some(held_registration) => {
            !complex
                && registration
                    .as_ref()
                    .is_none_or(|reg| reg.new_public_key() != held_registration.new_public_key())
        }
        None => registration.is_none() || other.as_complex().is_none(),
    })
}

/// The block [`Blockchain::create_block`] signs into: a header-only block,
/// out of line so it is built in the caller's slot — the one block-sized
/// value the creation path holds (`assemble` writes the signed block over it,
/// `build_signed_into`; the admission reads it in place).
#[inline(never)]
fn unbuilt_block() -> Block {
    let mut header = [0u8; HEADER_SIZE];
    header[0] = SUPPORTED_VERSION;
    match Block::from_bytes(&header) {
        Ok(block) => block,
        Err(_) => unreachable!("a version-1 header is a valid block"),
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
    /// The block [`TickOutcome::SendCreatedBlock`] names, read into `buf`
    /// (DEC-447): `None` when its slot no longer holds that block (it was
    /// deleted, or the slot reused) or the read failed — the caller drops the
    /// outcome (the DEC-378 precedent). One read; nothing changes.
    pub fn created_block<'b>(
        &self,
        created: &CreatedBlock,
        buf: &'b mut [u8; MAX_BLOCK_SIZE],
    ) -> Option<BlockView<'b>> {
        if self.blocks.get(created.idx)?.hash() != &created.hash {
            return None;
        }
        self.view_retained(created.idx, buf)
    }

    /// The active head's identity now; the zero hash when there is none.
    pub(super) fn head_mark(&self) -> HeadMark {
        let idx = self.active_chain_head_idx;
        HeadMark {
            idx,
            hash: self.blocks.get(idx).map_or([0; 32], |entry| *entry.hash()),
        }
    }

    /// The end of every state-changing root (AR4; DEC-444, DEC-448,
    /// DEC-450). When the active head differs from `before` — its slot or its
    /// hash — the head was accepted in this call: `t_accept = now` (also when
    /// none is recorded yet), and the next block's obligation is computed
    /// again (also after a failed computation, at most one read per call).
    /// Returns the call's [`NextCall`].
    pub(super) fn settle_call(
        &mut self,
        before: HeadMark,
        now: u64,
        creation: Creation,
    ) -> NextCall {
        let changed = self.head_mark() != before;
        if changed || self.t_accept == T_ACCEPT_UNSET {
            self.t_accept = now;
        }
        if changed || self.next_obligation.is_none() {
            self.next_obligation = self.obligation_for_next_block();
        }
        self.next_call(now, creation)
    }

    /// The one `NextCall` rule (AC2): the earliest of the parent-recovery
    /// call and the creation call — `At(now)` when the fill's RAM bound
    /// reaches trigger (a)'s threshold, else trigger (b)'s instant `t_accept +
    /// ID 1` (a past instant calls back at once) — the creation call only
    /// while [`Self::creation_gate`] holds and the bound counts a candidate.
    fn next_call(&self, now: u64, creation: Creation) -> NextCall {
        let recovery = match self.next_parent_recovery_call() {
            NextCall::At(at) => Some(at),
            NextCall::Idle => None,
        };
        let create = match creation {
            Creation::Refused => None,
            Creation::Open | Creation::FillShort => self.creation_instant(now, creation),
        };
        match (recovery, create) {
            (Some(a), Some(b)) => NextCall::At(a.min(b)),
            (Some(at), None) | (None, Some(at)) => NextCall::At(at),
            (None, None) => NextCall::Idle,
        }
    }

    /// The creation half of [`Self::next_call`].
    fn creation_instant(&self, now: u64, creation: Creation) -> Option<u64> {
        let (_, s) = self.creation_gate()?;
        let (count, bound) = self.fill_bound(s)?;
        if count == 0 {
            return None;
        }
        let (percent, interval, _) = self.creation_parameters()?;
        let limit = self.enforceable_block_size_limit() as usize;
        if creation == Creation::Open && reaches_threshold(bound, limit, percent) {
            Some(now)
        } else {
            Some(self.t_accept.saturating_add(u64::from(interval)))
        }
    }

    /// DEC-448: the essential-state obligation the next block on the active
    /// head owes — `Some(TailObligation::None)` below `W` too (the FR48
    /// growth phase drops nothing). `None` outside Ready, or when it cannot
    /// be computed (a block not retained, a failed read: [`TailUnreadable`]).
    /// The creator's `served` is true at the head, so `None` is never a
    /// declined fee (deferred-work 873).
    fn obligation_for_next_block(&self) -> Option<TailObligation> {
        if !self.is_ready() {
            return None;
        }
        let w = self.active_chain_length()?;
        match self.dropped_by_extension(self.active_chain_head_idx, self.snake_chain_tail_idx, w) {
            Ok(None) => Some(TailObligation::None),
            Ok(Some(dropped)) => self.tail_obligation(dropped, true).ok(),
            Err(()) => None,
        }
    }

    /// The pull's gates, shared with [`Self::next_call`] (AC1, AC2): Ready;
    /// a next sequence below the FR53 ceiling (DEC-435); no essential-state
    /// obligation due (DEC-448); the local node is the top of the active
    /// head's creator order (DEC-440) and registered with the key it signs
    /// with (DEC-446: a comparison, no verification); and the head holds no
    /// stored child the local node created (DEC-451). `(head, s)` when all
    /// hold.
    pub(super) fn creation_gate(&self) -> Option<(u32, u32)> {
        if !self.is_ready() || self.next_obligation != Some(TailObligation::None) {
            return None;
        }
        let (head, _, s) = self.next_block().ok()?;
        let local = self.local_node_id;
        let registered = self
            .node_info
            .public_key_of(local)
            .is_some_and(|key| key == self.crypto.public_key().serialize());
        (registered && admitted(&self.vote_engine, local, 0) && !self.holds_own_child(head))
            .then_some((head, s))
    }

    /// DEC-451 (FR70): whether the active head has a stored child the local
    /// node created — a RAM scan for `parent == head`, one header read per
    /// such child; a failed read counts as own (no creation; the next
    /// state-changing call looks again).
    fn holds_own_child(&self, head: u32) -> bool {
        (0..MAX_BLOCKS as u32).any(|idx| {
            self.blocks
                .get(idx)
                .is_some_and(|entry| entry.parent_ref() == head)
                && self
                    .header_at(idx)
                    .is_none_or(|(creator, _)| creator == self.local_node_id)
        })
    }

    /// DEC-450: the candidates for block `s` passing FR45 (1) and (3) — RAM
    /// only, one pass — and the payload bound `2 + Σ transfers +
    /// max(Σ registrations, Σ complex)` (the two kinds never share a block).
    /// Never below the exact fill: every included candidate passes (1) and
    /// (3), and at most one of the two kinds is included.
    fn fill_bound(&self, s: u32) -> Option<(usize, usize)> {
        let w = self.active_chain_length()?;
        let clean_slot = is_clean_slot(s, self.verification_horizon());
        let (mut count, mut transfers, mut registrations, mut complex) = (0, 0, 0, 0);
        for tx in self.mempool.eligible_iter() {
            if inclusion_floor(&tx) > s
                || expired(&tx, s, w)
                || (clean_slot && !is_clean_transaction(&tx))
            {
                continue;
            }
            count += 1;
            if tx.as_registration().is_some() {
                registrations += tx.len();
            } else if tx.as_complex().is_some() {
                complex += tx.len();
            } else {
                transfers += tx.len();
            }
        }
        Some((count, 2 + transfers + registrations.max(complex)))
    }

    /// IDs 20, 1 and 5 at the head's chain-info (the next block's pre-state):
    /// the fill threshold, the creation interval and the mining reward.
    fn creation_parameters(&self) -> Option<(u8, u32, u32)> {
        let source = self.chain_info_at_head();
        let configuration = self.chain_config.active_configuration()?;
        let resolved = configuration.with_chain_info(&source);
        Some((
            resolved.block_fill_threshold_percent(),
            resolved.inter_block_interval_ms(),
            resolved.mining_reward(),
        ))
    }

    /// The creation pull (AC1): behind [`Self::creation_gate`], fill, build
    /// and sign a block ([`Self::assemble`]), then admit it through the
    /// shared core (DEC-446). `Ok` only for a block that became the active
    /// head; anything else is the [`Creation`] the call returns.
    #[inline(never)]
    pub(super) fn create_block(&mut self, now: u64) -> Result<CreatedBlock, Creation> {
        let (head, s) = self.creation_gate().ok_or(Creation::Open)?;
        let mut block = unbuilt_block();
        self.assemble(head, s, now, &mut block)?;
        let view = block.view();
        let hash = view.hash();
        match self.admit_created(&view, &hash) {
            Ok(idx) if idx == self.active_chain_head_idx => Ok(CreatedBlock { idx, hash }),
            // `Extension::Local`: stored under the head, not emitted (DEC-451
            // then refuses a second child).
            Ok(_) => Err(Creation::Refused),
            Err(err) => {
                // The fill guarantees validity: a refusal is a bug.
                debug_assert!(
                    !matches!(err, AdmitError::Rejected(_) | AdmitError::InvalidExtension),
                    "a created block was refused"
                );
                Err(Creation::Refused)
            }
        }
    }

    /// FR45's greedy fill (DEC-405, DEC-449) on the head's post-state, then
    /// the triggers, then the build. The walk follows the mempool's priority
    /// order (Deferred entries are not candidates) and includes a candidate
    /// iff, in this order: (1) its references lie below `s` and inside its
    /// window; (2) it fits the content class and repeats no included
    /// registration key; (3) at a clean slot it is clean (DEC-265); (4) the
    /// block stays within the size limit; (5) its UTXO outputs stay within the
    /// per-block cap; (6) it applies on the post-state of those already
    /// included (the shared step on one derivation; a verified bit skips its
    /// signatures, DEC-374, and a verification sets it). (1)–(5) skip; a
    /// failing (6) is marked Deferred (DEC-382). Every applied transaction
    /// is then inverted, newest first, so the state is as before the fill.
    /// The block is signed into `out` only when trigger (a) or (b) holds; it
    /// never has no transaction (deferred-work 49).
    #[inline(never)]
    fn assemble(&mut self, head: u32, s: u32, now: u64, out: &mut Block) -> Result<(), Creation> {
        let local = self.local_node_id;
        let (Some(head_hash), Some(w), Some((percent, interval, reward))) = (
            self.blocks.get(head).map(|entry| *entry.hash()),
            self.active_chain_length(),
            self.creation_parameters(),
        ) else {
            return Err(Creation::Open);
        };
        // DEC-156: the post-interest, pre-credit vote; the normal form.
        let consumed_votes = self
            .vote_engine
            .grown(self.vote_engine.accumulated_vote_of(local))
            .map_err(|_| Creation::Refused)?;
        let mut builder = BlockBuilder::new().header(BlockHeader {
            version: SUPPORTED_VERSION,
            sequence: s,
            creator: local,
            mined_amount: reward,
            payload_type: 0,
            consumed_votes,
            first_voted_node: local,
            consumed_votes_from_first_voted_node: 0,
            previous_hash: head_hash,
            signature: [0; SIGNATURE_SIZE],
        });
        let limit = self.enforceable_block_size_limit() as usize;
        let max_outputs = usize::from(self.enforceable_max_utxo_outputs());
        let clean_slot = is_clean_slot(s, self.verification_horizon());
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
        // Each candidate is copied here, so the dry-run's `&mut self` does
        // not hold the pool's bytes borrowed.
        let mut buf = [0u8; MAX_TRANSACTION_SIZE];
        let (mut payload, mut outputs, mut included) = (2usize, 0usize, 0usize);
        let mut cursor = None;
        while let Some((slot, len)) = self.mempool.top_after(cursor).map(|(slot, tx)| {
            let len = tx.len().min(MAX_TRANSACTION_SIZE);
            buf[..len].copy_from_slice(&tx.as_bytes()[..len]);
            (slot, len)
        }) {
            cursor = Some(slot);
            let Some(tx) = TransactionView::from_bytes(&buf[..len]) else {
                continue;
            };
            let tx_outputs = utxo_outputs(&tx);
            if inclusion_floor(&tx) > s
                || expired(&tx, s, w)
                || !fits_class(&builder, &tx)
                || (clean_slot && !is_clean_transaction(&tx))
                || HEADER_SIZE + payload + len > limit
                || outputs + tx_outputs > max_outputs
            {
                continue;
            }
            let projection = Projection::COMPLETE;
            if self
                .apply_transaction(&tx, NONE_REF, head, s, &projection, &mut derivation)
                .is_err()
            {
                self.mempool
                    .defer_where(|entry| entry.as_bytes() == tx.as_bytes());
                continue;
            }
            if builder.add_transaction_bytes(tx.as_bytes()).is_err() {
                self.invert_transaction(&tx, head, false);
                continue;
            }
            if derivation.signatures_verified {
                self.mempool
                    .mark_verified_where(|entry| entry.as_bytes() == tx.as_bytes());
            }
            payload += len;
            outputs += tx_outputs;
            included += 1;
        }
        if let Some(txs) = builder.transactions() {
            for i in (0..included).rev() {
                if let Some(tx) = txs.iter().nth(i) {
                    self.invert_transaction(&tx, head, false);
                }
            }
        }
        if included == 0 {
            return Err(Creation::Open);
        }
        if !reaches_threshold(payload, limit, percent)
            && now < self.t_accept.saturating_add(u64::from(interval))
        {
            return Err(Creation::FillShort);
        }
        builder
            .build_signed_into(&self.crypto, out)
            .map_err(|_| Creation::Refused)
    }
}
