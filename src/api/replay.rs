//! FR49 chain-config replay (Story 9.2; DEC-512, DEC-448 narrowed).
//!
//! When the next block on a tip drops a chain-config block (`s − W`,
//! [`Blockchain::dropped_by_extension`]), that block must be a chain-config
//! block carrying the dropping block's content (Story 9.1's binding). The
//! creator copies the dropping block's whole payload byte-equal from
//! storage — node #0's content signature included — so Tier 1
//! (`tier1_chain_config_block`) and `derive_block`'s content identity
//! (`ChainConfigMismatch`) pass by construction. A replay is always its own
//! block: it carries no transaction (FR45).

use super::creation::{CreationError, CreationFault, NotCreated, unbuilt_block};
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
    /// FR49 (DEC-512) — the replay of the chain-config block at `dropped`
    /// under `header` (its form is the caller's: the top's normal form, a
    /// fallback's deviation form, or the run's override form), signed into
    /// `out`. Reads `dropped` into its own buffer, checks that it is a
    /// chain-config block, checks FR36's credit before signing (DEC-493,
    /// [`Self::own_credit_fits`]: `mined_amount` plus `replay_block_reward`,
    /// a chain-config block carries no fee) and copies the whole payload.
    /// An error on a failed read (DEC-320's release and re-fetch is Story
    /// 9.9's, DEC-525), another payload type, an overflow or a failed build:
    /// a [`CreationError`]. Its own frame: the read buffer
    /// and the builder.
    #[inline(never)]
    pub(super) fn build_chain_config_replay_into(
        &self,
        dropped: u32,
        header: BlockHeader,
        out: &mut Block,
    ) -> Result<(), CreationError> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let build = CreationError::Build;
        let view = self
            .view_retained(dropped, &mut buf)
            .ok_or(build(CreationFault::Unreadable))?;
        if view.payload_type() != PAYLOAD_TYPE_CHAIN_CONFIG {
            return Err(build(CreationFault::WrongKind));
        }
        // FR36 (c): the replay always earns the reward, read directly — the
        // dropped block's own `replay_reward` is 0 when it is block #0's
        // chain-config (FR36-exempt at genesis).
        let reward = self
            .chain_config
            .active_configuration()
            .ok_or(build(CreationFault::NoConfiguration))?
            .replay_block_reward();
        self.own_credit_fits(header.mined_amount, 0, reward)
            .ok_or(build(CreationFault::CreditOverflow))?;
        let mut builder = BlockBuilder::new().header(header);
        builder
            .set_chain_config_payload(view.payload())
            .map_err(|_| build(CreationFault::Content))?;
        builder
            .build_signed_into(&self.crypto, out)
            .map_err(|_| CreationError::Sign)
    }

    /// The replay a drop of `obligation`'s kind owes, under `header`, into
    /// `out`: the chain-config block at `dropped` copied (FR49,
    /// [`Self::build_chain_config_replay_into`]) or the canonical balance
    /// block on the current projection (FR50, Story 9.3,
    /// [`Self::build_balance_replay_into`]) or the carry-forward block (FR51,
    /// Story 9.5, [`Self::build_carry_forward_replay_into`]); an error for no
    /// obligation.
    pub(super) fn build_replay_into(
        &self,
        obligation: TailObligation,
        dropped: u32,
        header: BlockHeader,
        out: &mut Block,
    ) -> Result<(), CreationError> {
        match obligation {
            TailObligation::ChainConfig => {
                self.build_chain_config_replay_into(dropped, header, out)
            }
            TailObligation::Balance => self.build_balance_replay_into(header, out),
            TailObligation::Utxo => self.build_carry_forward_replay_into(dropped, header, out),
            TailObligation::None => Err(CreationError::Build(CreationFault::NothingOwed)),
        }
    }

    /// A run's carry-forward replay (FR51 inside a run, DEC-548): a
    /// transaction block under `header` holding only the carry-forward the
    /// drop of `dropped` owes ([`Self::build_carry_forward_into`]), on the
    /// derived state as it stands, checked by FR36's pre-sign credit check
    /// (DEC-493: `mined_amount` plus `replay_block_reward`; no fee). Its own
    /// frame: the transaction buffer and the builder.
    #[inline(never)]
    fn build_carry_forward_replay_into(
        &self,
        dropped: u32,
        header: BlockHeader,
        out: &mut Block,
    ) -> Result<(), CreationError> {
        let reward = self
            .chain_config
            .active_configuration()
            .ok_or(CreationError::Build(CreationFault::NoConfiguration))?
            .replay_block_reward();
        self.own_credit_fits(header.mined_amount, 0, reward)
            .ok_or(CreationError::Build(CreationFault::CreditOverflow))?;
        let mut tx = [0u8; MAX_TRANSACTION_SIZE];
        let len = self
            .build_carry_forward_into(dropped, &mut tx)
            .map_err(CreationError::CarryForward)?;
        let mut builder = BlockBuilder::new().header(header);
        builder
            .add_transaction_bytes(&tx[..len])
            .map_err(|_| CreationError::Build(CreationFault::Content))?;
        builder
            .build_signed_into(&self.crypto, out)
            .map_err(|_| CreationError::Sign)
    }

    /// The FR49 / FR50 replay at `s` on the active head `head` outside any run
    /// (the creation gate's): the top's normal form, an admitted lower
    /// rank's deviation form (FR47), whose accumulator it opens. The dropping
    /// block is the slot [`Self::dropped_by_extension`] gives for `head`.
    #[inline(never)]
    pub(super) fn emit_replay(
        &mut self,
        head: u32,
        s: u32,
        rank: u32,
        now: u64,
    ) -> Result<StoredBlock, NotCreated> {
        let dropped = self
            .dropped_at_head()
            .ok_or(CreationError::Build(CreationFault::MissingBlock))?;
        let header = self.creation_header(head, s, rank > 0)?;
        let obligation = self.next_obligation.unwrap_or(TailObligation::None);
        let mut block = unbuilt_block();
        self.build_replay_into(obligation, dropped, header, &mut block)?;
        self.admit_own_head(&block, head, rank, now)
    }

    /// FR27 / FR29 (DEC-459) — the replay on the local node's own run, at
    /// its tip `tip` (the run step's `Replay`): the override form
    /// ([`Self::post_deviation_header`]), `now` recorded as the emission
    /// origin. On the active chain (the tip is the head) it must become the
    /// head; off it (DEC-200's sibling run, an own deviation beside a heavier
    /// block) it is a side block, run through the FR22 comparison and handed
    /// out as the sibling is (DEC-494). It is built on the state at `tip`:
    /// the head's, or off the active chain the branch's own, projected in
    /// place (DEC-537, [`Self::branch_projection`]) — so the content, the
    /// header's `mined_amount` and FR36's credit check are the ones a peer's
    /// Tier 3 judges against (FR63). `now` becomes the origin only for a
    /// replay that is emitted, and the next position is classified there
    /// (DEC-538). A refused admission is a bug, as in
    /// [`Self::admit_own_head`].
    #[inline(never)]
    pub(super) fn emit_run_replay(
        &mut self,
        tip: u32,
        now: u64,
    ) -> Result<StoredBlock, NotCreated> {
        let direct = tip == self.active_chain_head_idx;
        let mut block = unbuilt_block();
        let mut built = Err(CreationError::Project(CreationFault::Rewind));
        let mut build = |bc: &Self| built = bc.build_run_replay_into(tip, &mut block);
        if direct {
            build(self);
        } else if let Projected::RestoreFailed = self.branch_projection(tip, build) {
            self.ask_reentry(true, logging::cause("projection-restore"));
            return Err(CreationError::Restore.into());
        }
        built?;
        let view = block.view();
        let hash = view.hash();
        let (idx, fault) = self
            .admit_created(&view, &hash, tip)
            .map_err(CreationError::Admit)?;
        if direct && idx != self.active_chain_head_idx {
            return Err(CreationError::NotHead(fault).into());
        }
        let kind = match view.payload_type() {
            PAYLOAD_TYPE_TRANSACTION => logging::word("carry-forward"),
            other => logging::kind(other),
        };
        self.record_created(kind, &view, &hash, None);
        if !direct {
            if !self.reentry_due && idx != self.active_chain_head_idx {
                self.compare_and_switch([Some(idx), None]);
            }
            if self.reentry_due {
                return Err(NotCreated::Left(Creation::Refused));
            }
        }
        self.last_emit_ms = now;
        self.record_run_obligation(idx);
        if self.reentry_due {
            return Err(NotCreated::Left(Creation::Refused));
        }
        Ok(StoredBlock { idx, hash })
    }

    /// The run replay on `tip` into `out`, on the derived state as it stands
    /// (the head's, or [`Self::emit_run_replay`]'s projected branch): the
    /// block `tip`'s extension drops, its obligation (the first match), the
    /// override-form header, then [`Self::build_replay_into`].
    fn build_run_replay_into(&self, tip: u32, out: &mut Block) -> Result<(), CreationError> {
        let build = CreationError::Build;
        let entry = self
            .blocks
            .get(tip)
            .ok_or(build(CreationFault::MissingBlock))?;
        let (tip_seq, tip_hash) = (entry.sequence(), *entry.hash());
        let w = self
            .active_chain_length()
            .ok_or(build(CreationFault::NoConfiguration))?;
        let dropped = self
            .dropped_by_extension(tip, self.snake_chain_tail_idx, w)
            .ok()
            .flatten()
            .ok_or(build(CreationFault::MissingBlock))?;
        let obligation = self
            .tail_obligation(dropped)
            .map_err(|_| build(CreationFault::Unreadable))?;
        let header = self
            .post_deviation_header(tip_seq, tip_hash)
            .ok_or(CreationError::Header(CreationFault::SequenceCeiling))?;
        self.build_replay_into(obligation, dropped, header, out)
    }
}
