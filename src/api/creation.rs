//! FR45 ordinary transactional block creation (Story 8.3; DEC-405, DEC-406,
//! DEC-443..452).
//!
//! The creation root is [`Blockchain::on_tick`] (DEC-406): in Ready, the
//! local node — the top of the active head's creator order (DEC-440),
//! registered with the key it signs with (DEC-446) — fills a block from the
//! mempool by FR45's greedy rule (DEC-405 (1)–(6), DEC-449), builds and signs
//! it, and admits it through the core every inbound block takes
//! ([`Blockchain::admit_created`]). Only a block that became the active head
//! is handed over, by reference ([`StoredBlock`], DEC-447).
//!
//! The creation term of the deadline registry ([`Blockchain::settle_call`],
//! Story 8.4): `At(now)` when a RAM bound of the fill reaches trigger (a)'s
//! threshold, else trigger (b)'s instant `t_accept + ID 1` (DEC-450). The
//! gates are the pull's own ([`Blockchain::creation_gate`]), so a returned
//! instant is never refused for a reason that persists.

use super::duplicate::inclusion_floor;
use super::evidence::{is_clean_slot, is_clean_transaction};
use super::mempool_drive::expired;
use super::redissemination::utxo_outputs;
use super::twin::TwinScan;
use super::*;
use crate::creator::rank_of;
use crate::why::Explain;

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

/// Why a creation attempt gave no block to hand out.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(super) enum NotCreated {
    /// No failure: the [`Creation`] the call returns.
    Left(Creation),
    /// A local failure: [`Creation::Refused`], told by record 18.
    Failed(CreationError),
}

impl From<CreationError> for NotCreated {
    fn from(error: CreationError) -> Self {
        Self::Failed(error)
    }
}

/// The step at which a block the local node owed was not made, and why.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum CreationError {
    Header(CreationFault),
    CarryForward(CreationFault),
    Build(CreationFault),
    /// The approval evidence: the state at the deviation or at its tip.
    Project(CreationFault),
    Sign,
    Admit(AdmitError),
    /// Stored, but it did not become the active head; the fault, if known.
    NotHead(Note<Option<logging::Why>>),
    /// The call has to build the node's state again.
    Restore,
}

impl CreationError {
    pub(super) fn cause(&self) -> Cause {
        match self {
            Self::Header(fault)
            | Self::CarryForward(fault)
            | Self::Build(fault)
            | Self::Project(fault) => logging::why(fault),
            Self::Admit(error) => logging::why(error),
            Self::Sign => logging::cause("signing"),
            Self::NotHead(fault) => match fault.get().flatten() {
                Some(why) => Note::new(|| why),
                None => logging::cause("stored"),
            },
            Self::Restore => logging::cause("re-entry"),
        }
    }

    /// The node's own checks refused the block it built: a bug.
    pub(super) fn is_own_refusal(&self) -> bool {
        matches!(
            self,
            Self::Admit(AdmitError::Rejected(_) | AdmitError::InvalidExtension(_))
        )
    }
}

/// Why a step of [`CreationError`] failed.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum CreationFault {
    /// A block the step needs is not in the table.
    MissingBlock,
    /// A block the step needs could not be read.
    Unreadable,
    NoConfiguration,
    SequenceCeiling,
    /// The creator order has no top.
    NoTop,
    Vote(VoteEngineError),
    /// The dropped or repeated block has a payload the step cannot carry on.
    WrongKind,
    /// The custodian fee could not be resolved.
    FeeDeclined,
    /// The next block owes no replay, or no output is worth carrying.
    NothingOwed,
    /// FR36: the block's credit does not fit the local balance.
    CreditOverflow,
    /// A registered node without a key.
    MissingKey,
    /// The content does not fit the block.
    NoRoom,
    /// The block builder refused the content.
    Content,
    /// The carry-forward does not apply.
    Step(ProcessingError),
    /// The twin could not be judged.
    TwinUnjudged,
    /// The evidence is not due any more: the run step's own conditions.
    NotDue,
    /// The supports do not aggregate.
    Aggregate,
    /// The vote engine could not be taken back to the deviation.
    Rewind,
    /// The deviation's `first_voted_node` is not the top at its parent.
    CreatorNotTop,
    /// DEC-216's sum of the supporters' votes has no value.
    VoteSum,
}

/// Which gate keeps the local node from creating the next block.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum GateClosed {
    NotReady,
    /// The essential-state obligation of the next block could not be computed.
    ObligationUnknown,
    /// A deviation run is open at the head.
    OpenRun,
    SequenceCeiling,
    /// The local node is not registered with the key it signs with.
    KeyNotRegistered,
    /// The head has a stored child the local node created, or one that cannot
    /// be read.
    OwnChild,
}

/// Trigger (a): the payload (`2 + Σ len`, FR9's "actually-included payload
/// size") reaches `percent` (ID 20) of the block-size limit.
pub(super) fn reaches_threshold(payload: usize, limit: usize, percent: u8) -> bool {
    payload as u64 * 100 >= limit as u64 * u64::from(percent)
}

/// FR45 conditions (1) and (3) for block `s` in a window of `w` (DEC-450):
/// its references lie below `s` and inside its window, and at a clean slot
/// it is clean (DEC-265). The one predicate of the fill, its RAM bound,
/// the replenishment snapshot (DEC-461) and its responder (DEC-603).
pub(super) fn includable(tx: &TransactionView<'_>, s: u32, w: u32, clean_slot: bool) -> bool {
    inclusion_floor(tx) <= s && !expired(tx, s, w) && (!clean_slot || is_clean_transaction(tx))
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

/// The kind of the replay a drop of `owed` asks for, for records 17 and 18.
pub(super) fn replay_kind(owed: Option<TailObligation>) -> Note<&'static str> {
    Note::new(|| match owed {
        Some(TailObligation::ChainConfig) => "chain-config",
        Some(TailObligation::Balance) => "balance",
        Some(TailObligation::Utxo) => "carry-forward",
        Some(TailObligation::None) | None => "none",
    })
}

/// The block [`Blockchain::create_block`] signs into: a header-only block,
/// out of line so it is built in the caller's slot — the one block-sized
/// value the creation path holds (`assemble` writes the signed block over it,
/// `build_signed_into`; the admission reads it in place).
#[inline(never)]
pub(super) fn unbuilt_block() -> Block {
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
    /// The block [`TickOutcome::SendCreatedBlock`] or
    /// [`TickOutcome::RelayReleasedBlock`] names, read into `buf` (DEC-447,
    /// DEC-457): `None` when its slot no longer holds that block (it was
    /// deleted, or the slot reused) or the read failed — the caller drops the
    /// outcome (the DEC-378 precedent). One read. Like the queries it notes a
    /// corrupt slot, which the next state-changing call releases (DEC-588), so
    /// it is an event of a replay (FR63).
    pub fn stored_block<'b>(
        &self,
        created: &StoredBlock,
        buf: &'b mut [u8; MAX_BLOCK_SIZE],
    ) -> Option<BlockView<'b>> {
        if self.blocks.get(created.idx)?.hash() != &created.hash {
            return None;
        }
        self.view_retained(created.idx, buf)
    }

    /// The creation term of [`Self::next_call`]: `At(now)` while a twin
    /// fact block is due (DEC-477, DEC-478: the build-time scan, whatever the
    /// mempool holds); else `At(now)` when the fill's RAM bound reaches
    /// trigger (a)'s threshold, else trigger (b)'s instant `t_accept + ID 1`
    /// (a past instant calls back at once) — only while
    /// [`Self::creation_gate_open`] holds and the bound counts a candidate.
    /// A due carry-forward (FR51, DEC-521) is such a candidate, with an empty
    /// mempool too, and the twin scan waits for the next position (C6).
    /// For a local node below the top, never before its rank's grace expiry
    /// (FR47, Story 8.5 AC5), and nothing while the schedule is unarmed; its
    /// due fact block is made in deviation form (DEC-501 (a)). A due FR49
    /// replay goes first (FR45, Story 9.2): `At(now)` with no fill and no
    /// twin scan, the replay at `s` and a due fact block at `s + 1`. The
    /// scan is the root's one (`scan`, DEC-532; the gate's head is the
    /// active head).
    ///
    /// `s` and `rank` are what the open gate gave: the caller asks it once,
    /// because the gate reads the storage.
    pub(super) fn creation_instant_at(
        &self,
        s: u32,
        rank: u32,
        now: u64,
        creation: Creation,
        scan: &mut Option<TwinScan>,
    ) -> Option<u64> {
        let earliest = match rank {
            0 => 0,
            _ => self.rank_instant(rank)?,
        };
        if self.replay_due() || (!self.carry_due() && self.fact_due_at_head(scan)) {
            return Some(now.max(earliest));
        }
        let (count, bound) = self.fill_bound(s)?;
        if count == 0 {
            return None;
        }
        let (percent, interval, _) = self.creation_parameters()?;
        let limit = self.enforceable_block_size_limit() as usize;
        let trigger = if creation == Creation::Open && reaches_threshold(bound, limit, percent) {
            now
        } else {
            self.t_accept.saturating_add(u64::from(interval))
        };
        Some(trigger.max(earliest))
    }

    /// [`Self::creation_instant_at`] behind its gate.
    #[cfg(test)]
    pub(super) fn creation_instant(
        &self,
        now: u64,
        creation: Creation,
        scan: &mut Option<TwinScan>,
    ) -> Option<u64> {
        let (_, s, rank) = self.creation_gate_open().ok()?;
        self.creation_instant_at(s, rank, now, creation, scan)
    }

    /// DEC-448: the essential-state obligation the next block on the active
    /// head owes — the dropping block's, else `Balance` where FR50 trigger 2
    /// holds (DEC-544, [`Self::with_spacing`]); `Some(TailObligation::None)`
    /// below `W` too (the FR48 growth phase drops nothing). `None` outside
    /// Ready, or when it cannot be computed (a block not retained, a failed
    /// read: [`TailUnreadable`]).
    /// The creator's `served` is true at the head, so `None` is never a
    /// declined fee (deferred-work 873).
    pub(super) fn obligation_for_next_block(&self) -> Option<TailObligation> {
        if !self.is_ready() {
            return None;
        }
        let head = self.active_chain_head_idx;
        self.with_spacing(head, self.obligation_after(head)?)
    }

    /// The pull's gates, shared with [`Self::next_call`] (AC1, AC2): Ready;
    /// a next sequence below the FR53 ceiling (DEC-435); an essential-state
    /// obligation that could be computed (DEC-448 as narrowed by Stories
    /// 9.2, 9.3 and 9.5: every kind's block is built — the replays by
    /// [`Self::emit_replay`], the carry-forward by [`Self::assemble`]); the
    /// local node is the top of the active
    /// head's creator order (DEC-440) and registered with the key it signs
    /// with (DEC-446: a comparison, no verification); the head holds no
    /// stored child the local node created (DEC-451); and no run is open at
    /// the head (FR27, DEC-281, DEC-484): a run's positions are
    /// its proposer's replays and its evidence, which the evidence path
    /// builds ([`Self::run_step`]), never an ordinary or a fact block —
    /// inside another proposer's run the block would be refused, inside the
    /// node's own it would break the frozen run (another proposer's run gets
    /// DEC-200's sibling instead, [`Self::create_sibling`]). `(head, s,
    /// rank)` when all hold, `rank` the local node's in the head's creator
    /// order (DEC-440; ranks from 0, the top); the grace admission is
    /// [`Self::creation_gate`]'s.
    pub(super) fn creation_gate_open(&self) -> Result<(u32, u32, u32), GateClosed> {
        if !self.is_ready() {
            return Err(GateClosed::NotReady);
        }
        if self.next_obligation.is_none() {
            return Err(GateClosed::ObligationUnknown);
        }
        if self.active_open_run != NO_OPEN_RUN {
            return Err(GateClosed::OpenRun);
        }
        let Ok((head, _, s)) = self.next_block() else {
            return Err(GateClosed::SequenceCeiling);
        };
        if !self.signs_with_registered_key() {
            return Err(GateClosed::KeyNotRegistered);
        }
        if self.holds_own_child(head) {
            return Err(GateClosed::OwnChild);
        }
        Ok((head, s, rank_of(&self.vote_engine, self.local_node_id)))
    }

    /// Whether the next block on the active head owes a replay this build
    /// makes (DEC-448 as narrowed): a chain-config replay (FR49, Story 9.2)
    /// or a balance replay (FR50, Story 9.3) — the unpaced replays. RAM only:
    /// the recorded obligation. A due carry-forward is [`Self::carry_due`].
    pub(super) fn replay_due(&self) -> bool {
        matches!(
            self.next_obligation,
            Some(TailObligation::ChainConfig | TailObligation::Balance)
        )
    }

    /// Whether the next block on the active head owes a carry-forward (FR51,
    /// Story 9.5): a transaction block, paced and filled (DEC-521), that goes
    /// before a due twin fact block (C6). RAM only: the recorded obligation.
    pub(super) fn carry_due(&self) -> bool {
        self.next_obligation == Some(TailObligation::Utxo)
    }

    /// A bound on the encoded size of the carry-forward the next block on the
    /// active head owes: every available output of the dropping block carried
    /// (those at most the fee are not, so it is never below the built one).
    /// RAM only; `None` where the dropping block is not in the table.
    fn carry_forward_bound(&self) -> Option<usize> {
        let dropped = self.dropped_at_head()?;
        Some(
            COMPLEX_TRANSACTION_BASE_SIZE
                + UTXO_OUTPUT_SIZE * self.blocks.available_utxo_count(dropped)?,
        )
    }

    /// The block the next extension of the active head drops (RAM); `None`
    /// below `W` or where it is not in the table.
    pub(super) fn dropped_at_head(&self) -> Option<u32> {
        let w = self.active_chain_length()?;
        self.dropped_by_extension(self.active_chain_head_idx, self.snake_chain_tail_idx, w)
            .ok()?
    }

    /// [`Self::creation_gate_open`] with FR47's admission at `now`: the top
    /// always, a lower rank once `k(now)` reaches it (Story 8.5 AC5).
    pub(super) fn creation_gate(&self, now: u64) -> Option<(u32, u32, u32)> {
        self.creation_gate_open()
            .ok()
            .filter(|&(_, _, rank)| rank <= self.grace_rank(now))
    }

    /// DEC-446: the local node is registered with the key it signs with — a
    /// comparison, no verification.
    pub(super) fn signs_with_registered_key(&self) -> bool {
        self.node_info
            .public_key_of(self.local_node_id)
            .is_some_and(|key| key == self.crypto.public_key().serialize())
    }

    /// DEC-451 (FR70): whether the active head has a stored child the local
    /// node created — a RAM scan for `parent == head`, one header read per
    /// such child; a failed read counts as own (no creation; the next
    /// state-changing call looks again).
    pub(super) fn holds_own_child(&self, head: u32) -> bool {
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
    /// A carry-forward due at the head's next position outside a run (FR51)
    /// counts as a candidate and adds its bound
    /// ([`Self::carry_forward_bound`]); no registration shares its block. So
    /// it also arms the grace schedule there (DEC-535's direct case).
    /// Never below the exact fill: every included candidate passes (1) and
    /// (3), and at most one of the two kinds is included.
    pub(super) fn fill_bound(&self, s: u32) -> Option<(usize, usize)> {
        let w = self.active_chain_length()?;
        let clean_slot = is_clean_slot(s, self.verification_horizon());
        let (mut count, mut transfers, mut registrations, mut complex) = (0, 0, 0, 0);
        for tx in self.mempool.eligible_iter() {
            if !includable(&tx, s, w, clean_slot) {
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
        // The head's next position, the direct case only: a run's own fill
        // level (DEC-488's `P_g = p`) owes no carry-forward of the head's.
        if self.carry_due() && self.active_open_run == NO_OPEN_RUN {
            let carry = self.carry_forward_bound()?;
            return Some((count + 1, 2 + transfers + complex + carry));
        }
        Some((count, 2 + transfers + registrations.max(complex)))
    }

    /// IDs 20, 1 and 5 at the head's chain-info (the next block's pre-state):
    /// the fill threshold, the creation interval and the mining reward.
    pub(super) fn creation_parameters(&self) -> Option<(u8, u32, u32)> {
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
    /// head; anything else is the [`Creation`] the call returns. A node below
    /// the top builds the deviation form and, its block the active head,
    /// opens its accumulator (FR47, FR27; Story 8.5 AC5).
    #[inline(never)]
    pub(super) fn create_block(&mut self, now: u64) -> Result<StoredBlock, NotCreated> {
        let (head, s, rank) = self
            .creation_gate(now)
            .ok_or(NotCreated::Left(Creation::Open))?;
        let mut block = unbuilt_block();
        let parent = self.head_name();
        logging::trial("creation", parent);
        let filled = self.assemble(head, s, now, rank > 0, &mut block);
        let (verdict, cause) = match &filled {
            Ok(()) => ("built", None),
            Err(NotCreated::Left(Creation::FillShort)) => ("fill-short", None),
            Err(NotCreated::Left(_)) => ("nothing-to-include", None),
            Err(NotCreated::Failed(err)) => ("failed", Some(err.cause())),
        };
        logging::trial_end("creation", parent, verdict, logging::OrNone(cause));
        filled?;
        self.admit_own_head(&block, head, rank, now)
    }

    /// Admits the block the local node built on the active head `head`
    /// through the shared core (DEC-446) and, from a rank below the top,
    /// opens its accumulator (FR27; Story 8.5 AC5, DEC-501 (a)) and records
    /// `now` as FR29's emission origin (DEC-459). `Ok` only
    /// when it became the active head; an `Extension::Local` step stores it
    /// under the head unemitted (DEC-451 then refuses a second child). Its
    /// builder guarantees validity (the fill, I-43, FR49's byte-equal copy),
    /// so a refusal is a bug ([`Self::conclude_creation`]). Shared by the
    /// ordinary block, the fact block and the replay.
    pub(super) fn admit_own_head(
        &mut self,
        block: &Block,
        head: u32,
        rank: u32,
        now: u64,
    ) -> Result<StoredBlock, NotCreated> {
        let view = block.view();
        let hash = view.hash();
        let (idx, fault) = self
            .admit_created(&view, &hash, head)
            .map_err(CreationError::Admit)?;
        if idx != self.active_chain_head_idx {
            return Err(CreationError::NotHead(fault).into());
        }
        self.record_created(logging::kind(view.payload_type()), &view, &hash, Some(rank));
        if rank > 0 {
            self.open_own_approval(idx);
            self.last_emit_ms = now;
            self.record_run_obligation(idx);
        }
        Ok(StoredBlock { idx, hash })
    }

    /// Record 17: the local node made a block and stored it.
    pub(super) fn record_created(
        &self,
        kind: Note<&'static str>,
        view: &BlockView<'_>,
        hash: &[u8; HASH_SIZE],
        rank: Option<u32>,
    ) {
        self.creation_told.forget();
        record!(
            info,
            "created block={} kind={kind} rank={} txs={} bytes={}",
            logging::name_of(view.sequence(), hash),
            logging::OrNone(rank),
            view.transactions().map_or(0, |list| list.iter().count()),
            view.serialized_bytes().len()
        );
    }

    /// The end of every creation attempt, of a block of `kind` above `parent`:
    /// record 18 for a failure, once until the kind, the step or the cause
    /// changes, because every received message can start the next attempt
    /// (DEC-452). `checked`: the builder guarantees that the block is valid.
    /// Its own frame: inlined, it widens the tick's, below which the evidence
    /// is verified.
    #[inline(never)]
    pub(super) fn conclude_creation(
        &self,
        kind: Note<&'static str>,
        parent: u32,
        checked: bool,
        made: Result<StoredBlock, NotCreated>,
    ) -> Result<StoredBlock, Creation> {
        made.map_err(|not| {
            let error = match not {
                NotCreated::Left(creation) => return creation,
                NotCreated::Failed(error) => error,
            };
            let cause = error.cause();
            let told = kind.get().zip(cause.get());
            if told.is_some_and(|(kind, cause)| {
                self.creation_told.changes_to((kind, error.word(), cause))
            }) {
                let seq = logging::OrNone(
                    self.blocks
                        .get(parent)
                        .map(|entry| entry.sequence().saturating_add(1)),
                );
                let step = error.word();
                record!(
                    error.is_own_refusal() => Error / Warn,
                    "not-created kind={kind} seq={seq} step={step} cause={cause}"
                );
            }
            debug_assert!(
                !(checked && error.is_own_refusal()),
                "a created block was refused"
            );
            Creation::Refused
        })
    }

    /// The header of the local node's block at `s` on the active head `head`
    /// (DEC-156): the post-interest, pre-credit vote `grown(av(local))` and
    /// FR45's mining reward (ID 5) at the head; the normal form, or with
    /// `deviation` the head's top and its snapshot (I-09; FR47's fallback
    /// creator, Story 8.5 AC5). The payload setter writes the type. Shared
    /// by the ordinary fill and the FR49 replay (Story 9.2).
    pub(super) fn creation_header(
        &self,
        head: u32,
        s: u32,
        deviation: bool,
    ) -> Result<BlockHeader, CreationError> {
        let header = CreationError::Header;
        let previous_hash = *self
            .blocks
            .get(head)
            .ok_or(header(CreationFault::MissingBlock))?
            .hash();
        let (_, _, mined_amount) = self
            .creation_parameters()
            .ok_or(header(CreationFault::NoConfiguration))?;
        let local = self.local_node_id;
        let grown = |node: u32| {
            self.vote_engine
                .grown(self.vote_engine.accumulated_vote_of(node))
                .map_err(|err| header(CreationFault::Vote(err)))
        };
        let consumed_votes = grown(local)?;
        let (first_voted_node, consumed_votes_from_first_voted_node) = if deviation {
            let top = self
                .vote_engine
                .top_creator()
                .ok_or(header(CreationFault::NoTop))?;
            (top, grown(top)?)
        } else {
            (local, 0)
        };
        Ok(BlockHeader {
            version: SUPPORTED_VERSION,
            sequence: s,
            creator: local,
            mined_amount,
            payload_type: 0,
            consumed_votes,
            first_voted_node,
            consumed_votes_from_first_voted_node,
            previous_hash,
            signature: [0; SIGNATURE_SIZE],
        })
    }

    /// Record 32: the block builder refused what the fill had checked. Once,
    /// until a record 18 or a new head: the next attempt meets the entry again.
    #[cold]
    #[inline(never)]
    pub(super) fn record_fill_guard(&self, head: u32) {
        const SITE: &str = "fill-builder";
        if logging::cause(SITE)
            .get()
            .is_some_and(|cause| self.creation_told.changes_to((SITE, SITE, cause)))
        {
            record!(
                error,
                "impossible site={SITE} head={}",
                logging::name(self.blocks.get(head))
            );
        }
    }

    /// FR45's greedy fill (DEC-405, DEC-449) on the head's post-state, then
    /// the triggers, then the build. A due carry-forward (FR51, DEC-521) is
    /// the block's first transaction, fixed ([`Self::build_carry_forward_into`]),
    /// and the fill follows it (a carry-forward-only block is valid). The walk follows the mempool's priority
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
    /// never has no transaction (deferred-work 49). `deviation`: the header
    /// names the head's top as `first_voted_node` with its snapshot (I-09;
    /// FR47's fallback creator, Story 8.5 AC5).
    #[inline(never)]
    fn assemble(
        &mut self,
        head: u32,
        s: u32,
        now: u64,
        deviation: bool,
        out: &mut Block,
    ) -> Result<(), NotCreated> {
        let (Some(w), Some((percent, interval, _))) =
            (self.active_chain_length(), self.creation_parameters())
        else {
            return Err(CreationError::Header(CreationFault::NoConfiguration).into());
        };
        let mut builder = BlockBuilder::new().header(self.creation_header(head, s, deviation)?);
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
        if self.carry_due() {
            let carry = |fault| NotCreated::from(CreationError::CarryForward(fault));
            let dropped = self
                .dropped_at_head()
                .ok_or_else(|| carry(CreationFault::MissingBlock))?;
            let len = self
                .build_carry_forward_into(dropped, &mut buf)
                .map_err(carry)?;
            let tx = TransactionView::from_bytes(&buf[..len])
                .ok_or_else(|| carry(CreationFault::Content))?;
            if HEADER_SIZE + payload + len > limit {
                return Err(carry(CreationFault::NoRoom));
            }
            self.apply_transaction(
                &tx,
                NONE_REF,
                head,
                s,
                &Projection::COMPLETE,
                &mut derivation,
            )
            .map_err(|err| carry(CreationFault::Step(err)))?;
            if builder.add_transaction_bytes(tx.as_bytes()).is_err() {
                self.invert_transaction(&tx, head, false);
                return Err(carry(CreationFault::Content));
            }
            payload += len;
            outputs += utxo_outputs(&tx);
            included += 1;
        }
        let mut cursor = None;
        while let Some((slot, len)) = self.mempool.top_after(cursor).map(|(slot, tx)| {
            let len = tx.len().min(MAX_TRANSACTION_SIZE);
            buf[..len].copy_from_slice(&tx.as_bytes()[..len]);
            (slot, len)
        }) {
            cursor = Some(slot);
            let Some(tx) = TransactionView::from_bytes(&buf[..len]) else {
                self.record_fill_guard(head);
                continue;
            };
            let tx_outputs = utxo_outputs(&tx);
            if !includable(&tx, s, w, clean_slot)
                || !fits_class(&builder, &tx)
                || HEADER_SIZE + payload + len > limit
                || outputs + tx_outputs > max_outputs
            {
                continue;
            }
            let projection = Projection::COMPLETE;
            if let Err(err) =
                self.apply_transaction(&tx, NONE_REF, head, s, &projection, &mut derivation)
            {
                self.mempool.defer_where(|entry| {
                    let failed = entry.as_bytes() == tx.as_bytes();
                    let cause = logging::why(&err);
                    logging::changed(failed, entry, "deferred", cause, logging::no_name())
                });
                continue;
            }
            if builder.add_transaction_bytes(tx.as_bytes()).is_err() {
                self.record_fill_guard(head);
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
            return Err(NotCreated::Left(Creation::Open));
        }
        if !reaches_threshold(payload, limit, percent)
            && now < self.t_accept.saturating_add(u64::from(interval))
        {
            return Err(NotCreated::Left(Creation::FillShort));
        }
        builder
            .build_signed_into(&self.crypto, out)
            .map_err(|_| CreationError::Sign.into())
    }
}
