//! FR50 balance-seed replay (Story 9.3; DEC-517, DEC-518, DEC-519).
//!
//! A balance block is the canonical set: the first `min(N_active, K_max)`
//! registered nodes strictly ascending by the key `(seed sequence,
//! node_id)`, each entry the node's state at `s − 1` (DEC-517). The creator
//! builds it by repeated minimum selection straight into the block builder
//! (no sort buffer, no copy of the projection), and the validator checks it
//! statelessly with the same key ([`Blockchain::seed_key`]), so the two
//! cannot drift apart. A node's seed sequence is the sequence of the block
//! its `seed_source_idx` names (DEC-516: the index form stays).

use moonblokz_chain_types::{BALANCE_HEADER_SIZE, BalanceBlockPayloadView, NodeInfo};

use super::*;

/// FR50 `K_max` (DEC-517): the number of NodeInfo entries a balance block
/// holds under `block_size_limit` — the limit minus the block header and the
/// 8-byte balance-payload header, over the per-entry size (48 / 112 / 64 B
/// with Schnorr / `bls-min-sig` / `bls-min-pk`, DEC-251). The chain's limit,
/// not the build's `MAX_PAYLOAD_SIZE` (C3).
pub(super) fn balance_k_max(block_size_limit: u32) -> usize {
    (block_size_limit as usize).saturating_sub(HEADER_SIZE + BALANCE_HEADER_SIZE) / NODE_INFO_SIZE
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
    /// DEC-517's key of node `node` on the current projection: `(seed
    /// sequence, node_id)`, the seed sequence read from the seed-source
    /// block's entry (RAM). `None` for an unseeded node (`NONE_REF`) and for
    /// one whose seed source was released at the horizon
    /// ([`SEED_SOURCE_RELEASED`] names no slot): neither has a sequence.
    pub(super) fn seed_key(&self, node: u32) -> Option<(u32, u32)> {
        let idx = self.node_info.seed_source_of(node)?;
        Some((self.blocks.get(idx)?.sequence(), node))
    }

    /// DEC-518's coverage: every registered node (`0..=max_known_node_id`)
    /// is seeded. O(`MAX_NODES`).
    pub(super) fn every_node_seeded(&self) -> bool {
        self.registered_nodes()
            .all(|node| self.node_info.is_seeded(node))
    }

    /// The registered range `0..=max_known_node_id` (bounded by `MAX_NODES`).
    fn registered_nodes(&self) -> core::ops::RangeInclusive<u32> {
        0..=self.node_info.max_known_node_id().min(MAX_NODES as u32 - 1)
    }

    /// DEC-517's repeated minimum: the smallest key strictly above `after`
    /// (the first key when `None`) among the registered nodes, `Ok(None)`
    /// past the last. O(`N`) per call, no buffer. `Err` when a registered
    /// node has no key ([`Self::seed_key`]): the canonical order is then
    /// undefined.
    pub(super) fn next_canonical(
        &self,
        after: Option<(u32, u32)>,
    ) -> Result<Option<(u32, u32)>, ()> {
        let mut best: Option<(u32, u32)> = None;
        for node in self.registered_nodes() {
            let key = self.seed_key(node).ok_or(())?;
            if after.is_some_and(|after| key <= after) {
                continue;
            }
            if best.is_none_or(|best| key < best) {
                best = Some(key);
            }
        }
        Ok(best)
    }

    /// FR50 trigger 1 (DEC-517) — the canonical balance replay under
    /// `header`, signed into `out`: the first `min(max_known_node_id + 1,
    /// K_max)` registered nodes by [`Self::next_canonical`], each written
    /// with its state on the current projection — the block's pre-state `s −
    /// 1`: balance, accumulated vote and public key, none of the block's own
    /// effects (FR50 snapshot (i)–(v)) — straight into the builder, then
    /// `max_node_id` set to the watermark (the builder's auto-raise names the
    /// largest listed owner, lower whenever `k < N_active`). `K_max` from the
    /// held configuration's `block_size_limit` (C3). FR36's credit is checked
    /// before signing ([`Self::own_credit_fits`]: `mined_amount` plus
    /// `replay_block_reward`, no fee). A replay is always its own block
    /// (FR45).
    ///
    /// `None` — the caller's [`Creation::Refused`] — on an overflow, a failed
    /// build, no configuration, and (DEC-511, a runtime guard) when a
    /// registered node has no key: unseeded or released. On a valid chain in
    /// a complete projection coverage excludes it (every registered node is
    /// seeded at its registration and re-seeded before its source drops,
    /// DEC-518); it could be met after a local fault left the projection
    /// inconsistent — a failed restore re-enters Collecting, and the
    /// creation gate holds only in Ready, where pending side heads and
    /// Stored-unjudged blocks are never applied to it, and a same-call FR22
    /// pass commits or restores its switch whole before the creation reads
    /// the head. Its own frame: the
    /// builder.
    #[inline(never)]
    pub(super) fn build_balance_replay_into(
        &self,
        header: BlockHeader,
        out: &mut Block,
    ) -> Option<()> {
        let config = self.chain_config.active_configuration()?;
        self.own_credit_fits(header.mined_amount, 0, config.replay_block_reward())?;
        let watermark = self.node_info.max_known_node_id();
        let count = (watermark as usize + 1).min(balance_k_max(config.block_size_limit()));
        let mut builder = BlockBuilder::new().header(header);
        let mut last = None;
        for _ in 0..count {
            let key = self.next_canonical(last).ok()??;
            let node = key.1;
            let info = NodeInfo::new(
                node,
                self.node_info.balance_of(node),
                self.vote_engine.accumulated_vote_of(node),
                self.node_info.public_key_of(node)?,
            );
            builder.add_node_info(&info).ok()?;
            last = Some(key);
        }
        builder.set_max_node_id(watermark).ok()?;
        builder.build_signed_into(&self.crypto, out).ok()
    }

    /// DEC-517's stateless canonical check on `payload` at the block's
    /// pre-state (the per-block step, before the commit moves any seed):
    /// the entry count is `min(max_known_node_id + 1, K_max)`, the keys
    /// ascend strictly (which also refuses a duplicate owner), and exactly
    /// that many registered nodes have a key at or below the last entry's —
    /// together, the entries are the canonical prefix. `K_max` from the held
    /// configuration's `block_size_limit`, durable or not (DEC-542): in an FR3
    /// pass the held configuration is the candidate's own (the preload), the
    /// one a successful pass locks, as DEC-174 judges the anchor bound. With
    /// none held `Ok(true)`: no derivation runs then (a guard, DEC-511). `Err`
    /// when a node the check needs has no key, which the caller reports as
    /// `ProcessingError::MissingSeedKey`: the node's own inconsistency (on a
    /// covered projection every registered node is seeded, DEC-518), never
    /// evidence. O(`MAX_NODES` + count).
    pub(super) fn balance_is_canonical(
        &self,
        payload: &BalanceBlockPayloadView<'_>,
    ) -> Result<bool, ()> {
        let Some(config) = self.chain_config.active_configuration() else {
            return Ok(true);
        };
        let expected = (self.node_info.max_known_node_id() as usize + 1)
            .min(balance_k_max(config.block_size_limit()));
        if payload.count() as usize != expected {
            return Ok(false);
        }
        let mut last: Option<(u32, u32)> = None;
        for info in payload.iter() {
            let key = self.seed_key(info.owner()).ok_or(())?;
            if last.is_some_and(|last| key <= last) {
                return Ok(false);
            }
            last = Some(key);
        }
        let Some(last) = last else {
            return Ok(expected == 0);
        };
        let mut at_or_below = 0usize;
        for node in self.registered_nodes() {
            if self.seed_key(node).ok_or(())? <= last {
                at_or_below += 1;
            }
        }
        Ok(at_or_below == expected)
    }
}
