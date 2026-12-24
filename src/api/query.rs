//! The read-only queries (FR40–FR42).
//!
//! Each takes `&self`, returns no `NextCall` and answers only in Ready;
//! `NotReady` is an error, apart from every "absent" answer (FR1). A slot that
//! fails its integrity check or reads as empty during a query is noted and
//! released by a later state-changing call (DEC-588, DEC-616).

use super::duplicate::inclusion_floor;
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
    /// FR40: what happened to `tx`, compared by its exact bytes (DEC-596). A
    /// mempool entry answers from RAM, unless its duplicate scan is pending
    /// (DEC-373). Otherwise the active chain is read from the head down to the
    /// lowest block that can hold `tx`, never below `S_tail`: at most a window
    /// of transaction blocks. The highest match counts.
    pub fn query_transaction_state(
        &self,
        tx: &TransactionView<'_>,
    ) -> Result<TransactionState, TxStateQueryError> {
        let (Ok((tail, head)), Some(h), Some(w)) = (
            self.active_snake_chain_window(),
            self.verification_horizon(),
            self.active_chain_length(),
        ) else {
            return Err(TxStateQueryError::NotReady);
        };
        let is_tx = |other: &TransactionView<'_>| other.as_bytes() == tx.as_bytes();
        let in_mempool = self.mempool.entries_iter().any(|entry| is_tx(&entry));
        if in_mempool && !self.is_scan_pending(tx) {
            return Ok(TransactionState::InMempool);
        }
        let floor = inclusion_floor(tx).max(tail);
        let confirming = self
            .ancestry_carries(self.active_chain_head_idx, floor, &mut |included| {
                is_tx(included)
            })
            .map_err(|()| TxStateQueryError::Unreadable)?;
        let Some(confirming) = confirming else {
            return Ok(if in_mempool {
                TransactionState::InMempool
            } else {
                TransactionState::Unknown
            });
        };
        let depth = head.saturating_sub(confirming);
        let switchable_from = *Self::switchable(head, h).start();
        Ok(TransactionState::Confirmed {
            depth,
            is_disputed: self.has_verified_twin(switchable_from..=confirming)?,
            is_final: depth >= h && head.saturating_add(1) >= w,
        })
    }

    /// Whether the mempool entry with `tx`'s bytes still waits for its
    /// duplicate scan (DEC-373).
    fn is_scan_pending(&self, tx: &TransactionView<'_>) -> bool {
        let mut from = 0;
        while let Some((slot, entry, pending)) = self.mempool.deferred_from(from) {
            if entry.as_bytes() == tx.as_bytes() {
                return pending;
            }
            from = slot + 1;
        }
        false
    }

    /// FR70's disputed flag: whether an active block in `range` has a held twin
    /// whose creator signature is verified (DEC-598). One found decides; with
    /// none found and a candidate unread the answer is `Unreadable` (DEC-607).
    fn has_verified_twin(
        &self,
        range: core::ops::RangeInclusive<u32>,
    ) -> Result<bool, TxStateQueryError> {
        let mut unread = false;
        for y in 0..MAX_BLOCKS as u32 {
            let Some(twin) = self
                .twin_candidate(y, &range)
                .filter(|entry| entry.is_signature_verified())
            else {
                continue;
            };
            let active = self.ancestor_at(self.active_chain_head_idx, twin.sequence());
            let creator = |idx| self.header_at(idx).map(|(creator, _)| creator);
            match (creator(y), active.ok().flatten().and_then(creator)) {
                (Some(a), Some(b)) if a == b => return Ok(true),
                (Some(_), Some(_)) => {}
                _ => unread = true,
            }
        }
        if unread {
            Err(TxStateQueryError::Unreadable)
        } else {
            Ok(false)
        }
    }

    /// FR41: the balance and the accumulated vote of `node_id` at the head of
    /// the active chain, from RAM. A chain switch can still change both; for
    /// the safety of one payment ask [`Self::query_transaction_state`]
    /// (DEC-599).
    pub fn query_balance(&self, node_id: u32) -> Result<NodeBalance, BalanceQueryError> {
        if !self.is_ready() {
            return Err(BalanceQueryError::NotReady);
        }
        if node_id > self.node_info.max_known_node_id() {
            return Err(BalanceQueryError::UnknownNode);
        }
        Ok(NodeBalance {
            balance: self.node_info.balance_of(node_id),
            accumulated_vote: self.vote_engine.accumulated_vote_of(node_id),
        })
    }

    /// FR41: calls `entry` once for each unspent output of the active chain
    /// that pays `address`, from the head block down and by ascending
    /// `output_index` inside a block (DEC-600). One storage read per block that
    /// still holds an unspent output of anyone, at most a window.
    ///
    /// A `(block_sequence, output_index)` pair is valid only on the chain it
    /// was read from: ask again after a chain switch or a carry-forward, which
    /// moves the output to a new block and takes the custodian fee off it. The
    /// mempool is not looked at, so an output that a waiting transaction spends
    /// is still listed. An output `W − 1` blocks below the head is listed too,
    /// although it can no longer be spent as it stands: the next block carries
    /// it forward or, at most the fee, discards it (DEC-610).
    ///
    /// After `Unreadable` the delivered list is incomplete. `entry` runs with
    /// this frame's 2 KB block buffer on the stack and cannot wait.
    pub fn query_address_utxos(
        &self,
        address: &[u8; PUBLIC_KEY_SIZE],
        mut entry: impl FnMut(AddressUtxo),
    ) -> Result<(), UtxoQueryError> {
        let (tail, _) = self
            .active_snake_chain_window()
            .map_err(|_| UtxoQueryError::NotReady)?;
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let mut unread = false;
        let mut idx = self.active_chain_head_idx;
        for _ in 0..MAX_BLOCKS {
            let block = self.blocks.get(idx).ok_or(UtxoQueryError::Unreadable)?;
            if self.blocks.has_available_utxo(idx) == Some(true) {
                let view = self.view_retained(idx, &mut buf);
                if let Some(outputs) = view.as_ref().and_then(utxo_outputs) {
                    for (index, output) in outputs.enumerate() {
                        if block.utxo_available(index) && output.address() == address {
                            entry(AddressUtxo {
                                block_sequence: block.sequence(),
                                output_index: index as u16,
                                amount: output.amount(),
                            });
                        }
                    }
                } else {
                    unread = true;
                }
            }
            // A horizon block below the tail keeps its bits (DEC-206).
            if block.sequence() <= tail {
                return if unread {
                    Err(UtxoQueryError::Unreadable)
                } else {
                    Ok(())
                };
            }
            idx = block.parent_ref();
        }
        Err(UtxoQueryError::Unreadable)
    }

    /// FR42: the block with `hash`, read into `buf`, if it is on the active
    /// chain. Served are all its blocks this node holds: the window and the
    /// `H` horizon blocks below it, which a joining peer needs as well
    /// (DEC-611). [`Self::query_transaction_state`] and
    /// [`Self::query_address_utxos`] look at the window only, so a horizon
    /// block's transactions are unknown to them.
    ///
    /// The view carries the block's exact bytes as received, signature
    /// included. It borrows `buf`, whose content is unspecified after an error.
    /// The answer becomes `NotAvailable` when a chain switch abandons the block
    /// or it leaves the horizon, and a switch to its branch makes it available.
    pub fn query_block_by_hash<'b>(
        &self,
        hash: &[u8; 32],
        buf: &'b mut [u8; MAX_BLOCK_SIZE],
    ) -> Result<BlockView<'b>, BlockQueryError> {
        self.active_block(|entry| entry.hash() == hash, buf)
    }

    /// FR42: the active chain's block at `sequence`, as
    /// [`Self::query_block_by_hash`]. After a chain switch the same sequence
    /// can name another block.
    pub fn query_block_by_sequence<'b>(
        &self,
        sequence: u32,
        buf: &'b mut [u8; MAX_BLOCK_SIZE],
    ) -> Result<BlockView<'b>, BlockQueryError> {
        self.active_block(|entry| entry.sequence() == sequence, buf)
    }

    /// The retained block of the active path that `is_asked` picks. The active
    /// flag covers the window and the horizon (DEC-206). One read, and none
    /// for a block that is not there.
    fn active_block<'b>(
        &self,
        is_asked: impl Fn(&BlockEntry<AVAILABLE_UTXO_BYTES>) -> bool,
        buf: &'b mut [u8; MAX_BLOCK_SIZE],
    ) -> Result<BlockView<'b>, BlockQueryError> {
        if !self.is_ready() {
            return Err(BlockQueryError::NotReady);
        }
        let is_served = |entry: &BlockEntry<_>| entry.is_on_active_chain() && is_asked(entry);
        let idx = (0..MAX_BLOCKS as u32)
            .find(|idx| self.blocks.get(*idx).is_some_and(is_served))
            .ok_or(BlockQueryError::NotAvailable)?;
        self.view_retained(idx, buf)
            .ok_or(BlockQueryError::Unreadable)
    }
}
