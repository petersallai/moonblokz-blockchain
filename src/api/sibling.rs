//! DEC-200's sibling deviation (Story 8.5; DEC-493, DEC-494, DEC-496).
//!
//! When the head is another proposer's approval-less deviation `d1` at `p`
//! (its run open, `d1` alone), a node the grace schedule admits at `p`, below
//! the top, proposes a sibling of `d1` on `p − 1`: `d1`'s payload under
//! `d1`'s header with three fields replaced — `creator`, `consumed_votes`
//! (`grown(av(local))` at `p − 1`, on DEC-238's scoped rewind) and the
//! signature. Every other field I-09 fixed at the same parent: the top and
//! its snapshot, `mined_amount`, the payload type, the sequence and the
//! parent (DEC-493). The one creator-dependent rule, FR36's credit overflow,
//! is checked before signing. The sibling is admitted as a side block, opens
//! the accumulator and is handed out even while it stays lighter (DEC-494).
//! The top creates nothing at `p` (DEC-496).

use super::creation::{CreationError, CreationFault, NotCreated, unbuilt_block};
use super::step::fees_and_utxo_outputs;
use super::*;
use crate::creator::rank_of;
use moonblokz_chain_types::{BlockBuilder, BlockHeader, NodeInfo};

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
    /// DEC-493 / DEC-494 — builds, admits and hands out the sibling when
    /// [`Self::sibling_due`] holds; `None` when it does not (the caller goes
    /// on), else the creation's result.
    pub(super) fn create_sibling(&mut self, now: u64) -> Option<Result<StoredBlock, Creation>> {
        let (d1, anchor, consumed_votes, rank) = self.sibling_due(now)?;
        let made = self.emit_sibling(d1, anchor, consumed_votes, rank, now);
        Some(self.conclude_creation(logging::word("sibling"), anchor, false, made))
    }

    /// Builds the sibling into the one block slot, admits it under `p − 1`
    /// through the FR22 comparison, opens the accumulator and records `now`
    /// as FR29's emission origin (DEC-459). Its own frame:
    /// the block stays out of the tick's created-block frame (the node's
    /// deepest path, Story 8.6 footprint).
    #[inline(never)]
    fn emit_sibling(
        &mut self,
        d1: u32,
        anchor: u32,
        consumed_votes: u32,
        rank: u32,
        now: u64,
    ) -> Result<StoredBlock, NotCreated> {
        let mut block = unbuilt_block();
        self.build_sibling_into(d1, consumed_votes, &mut block)?;
        let view = block.view();
        let hash = view.hash();
        let (idx, _) = self
            .admit_created(&view, &hash, anchor)
            .map_err(CreationError::Admit)?;
        self.record_created(logging::word("sibling"), &view, &hash, Some(rank));
        // FR22 for a side block, as the own evidence in DEC-200's case.
        if !self.reentry_due && idx != self.active_chain_head_idx {
            self.compare_and_switch([Some(idx), None]);
        }
        if self.reentry_due {
            return Err(NotCreated::Left(Creation::Refused));
        }
        self.open_own_approval(idx);
        self.last_emit_ms = now;
        self.record_run_obligation(idx);
        if self.reentry_due {
            return Err(NotCreated::Left(Creation::Refused));
        }
        Ok(StoredBlock { idx, hash })
    }

    /// The sibling's preconditions: Ready; the head lies in the run open at
    /// `p` (DEC-534: its opener `d1 = ancestor_at(head, p)`, the head `d1`
    /// or one of its creator's replays above it); `d1` another proposer's
    /// deviation, a twin fact block in deviation form included (DEC-501 (b),
    /// DEC-505); the local node signs with its registered key, holds no own
    /// child of `p − 1` (DEC-451) and, by the order at `p − 1`, is below the
    /// top (DEC-496) within `k(now)`. `(d1, p − 1, consumed_votes, rank)`. RAM
    /// first, then one header read, then one rewind of `d1 ..= head`.
    fn sibling_due(&mut self, now: u64) -> Option<(u32, u32, u32, u32)> {
        let (p, head) = (self.active_open_run, self.active_chain_head_idx);
        if !self.is_ready() || p == NO_OPEN_RUN {
            return None;
        }
        if self.blocks.get(head)?.sequence() < p {
            return None;
        }
        let d1 = self.ancestor_at(head, p).ok()??;
        let anchor = self.blocks.get(d1)?.parent_ref();
        let k = self.grace_rank(now);
        if k == 0 || !self.signs_with_registered_key() || self.holds_own_child(anchor) {
            return None;
        }
        let local = self.local_node_id;
        let (creator, top) = self.header_at(d1)?;
        if creator == top || creator == local {
            return None;
        }
        let mut at_parent = None;
        match self.vote_projection(d1, head, creator, true, |bc, at_tip| {
            if !at_tip {
                let engine = &bc.vote_engine;
                at_parent = Some((
                    rank_of(engine, local),
                    engine.grown(engine.accumulated_vote_of(local)).ok(),
                ));
            }
            true
        }) {
            Projected::Done => {}
            Projected::Refused => return None,
            Projected::RestoreFailed => {
                // The tick re-enters after the creation arm (code review RP4).
                self.ask_reentry(true, logging::cause("projection-restore"));
                return None;
            }
        }
        let (rank, consumed_votes) = at_parent?;
        (rank > 0 && rank <= k).then_some((d1, anchor, consumed_votes?, rank))
    }

    /// DEC-493 — `d1`'s payload under `d1`'s header with `creator`,
    /// `consumed_votes` and the signature replaced, signed into `out`; an error
    /// on a failed read, an unsupported payload or FR36's credit overflow
    /// (the local balance after `d1`'s payload plus the block's credit).
    /// The balance is read at the head, also past the opener (DEC-534): the
    /// run's blocks above `d1` are its creator's replays, which credit only
    /// that creator; a balance replay restates `s − 1`'s balances, and a
    /// carry-forward touches no account — so the local node's balance at the
    /// head is still the one after `d1`'s payload, FR36's exact pre-credit
    /// state. Its own frame: the read buffer and the builder.
    #[inline(never)]
    pub(super) fn build_sibling_into(
        &self,
        d1: u32,
        consumed_votes: u32,
        out: &mut Block,
    ) -> Result<(), CreationError> {
        let build = CreationError::Build;
        let content = || build(CreationFault::Content);
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let view = self
            .view_retained(d1, &mut buf)
            .ok_or(build(CreationFault::Unreadable))?;
        let local = self.local_node_id;
        self.own_credit_fits(
            view.mined_amount(),
            fees_and_utxo_outputs(&view).0,
            replay_reward(&self.chain_config, &view),
        )
        .ok_or(build(CreationFault::CreditOverflow))?;
        let mut builder = BlockBuilder::new().header(BlockHeader {
            version: view.version(),
            sequence: view.sequence(),
            creator: local,
            mined_amount: view.mined_amount(),
            payload_type: view.payload_type(),
            consumed_votes,
            first_voted_node: view.first_voted_node(),
            consumed_votes_from_first_voted_node: view.consumed_votes_from_first_voted_node(),
            previous_hash: view.previous_hash().try_into().map_err(|_| content())?,
            signature: [0; SIGNATURE_SIZE],
        });
        match view.payload_type() {
            PAYLOAD_TYPE_TRANSACTION => {
                for tx in view.transactions().ok_or_else(content)?.iter() {
                    builder
                        .add_transaction_bytes(tx.as_bytes())
                        .map_err(|_| content())?;
                }
            }
            PAYLOAD_TYPE_CHAIN_CONFIG => {
                builder
                    .set_chain_config_payload(view.payload())
                    .map_err(|_| content())?;
            }
            PAYLOAD_TYPE_BALANCE => {
                let balances = view.balances().ok_or_else(content)?;
                for entry in balances.iter() {
                    let key = entry.public_key().try_into().map_err(|_| content())?;
                    let info =
                        NodeInfo::new(entry.owner(), entry.balance(), entry.vote_count(), key);
                    builder.add_node_info(&info).map_err(|_| content())?;
                }
                builder
                    .set_max_node_id(balances.max_node_id())
                    .map_err(|_| content())?;
            }
            // DEC-501 (b), DEC-505: a fact block, byte-equal (its proof and
            // `c`'s snapshot rest on the shared parent).
            PAYLOAD_TYPE_TWIN_FACT => {
                builder
                    .twin_fact_payload_mut(view.payload().len())
                    .map_err(|_| content())?
                    .copy_from_slice(view.payload());
            }
            _ => return Err(build(CreationFault::WrongKind)),
        }
        builder
            .build_signed_into(&self.crypto, out)
            .map_err(|_| CreationError::Sign)
    }

    /// DEC-493 — FR36's pre-sign overflow check of a block the local node
    /// creates: the local balance on the derived state as it stands (the
    /// active head's, or an off-chain run's own branch projected in place,
    /// DEC-537 — exact on both, Story 9.3) plus the block's credit
    /// ([`fr36_credit`]) stays within `u64`. Unchecked for an unseeded local
    /// node (the pre-seed zone). The sibling ([`Self::build_sibling_into`])
    /// and the FR49 / FR50 replays ([`Self::build_chain_config_replay_into`],
    /// [`Self::build_balance_replay_into`]) share it; `None` on an overflow.
    pub(super) fn own_credit_fits(&self, mined_amount: u32, fees: u64, replay: u64) -> Option<()> {
        let credit = fr36_credit(mined_amount, fees, replay)?;
        let local = self.local_node_id;
        if self.node_info.is_seeded(local) {
            self.node_info.balance_of(local).checked_add(credit)?;
        }
        Some(())
    }
}

/// FR36's credit of one block to its creator, `mined_amount + fees +
/// replay_reward`; `None` on an overflow. The pre-sign check's sum
/// ([`Blockchain::own_credit_fits`]).
fn fr36_credit(mined_amount: u32, fees: u64, replay: u64) -> Option<u64> {
    u64::from(mined_amount)
        .checked_add(fees)?
        .checked_add(replay)
}
