//! The read-only queries (FR40–FR42).
//!
//! Each takes `&self`, returns no `NextCall` and answers only in Ready;
//! `NotReady` is an error, apart from every "absent" answer (FR1). A slot that
//! fails its integrity check during a query is noted and released by the next
//! state-changing call (DEC-588).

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
        let not_final_from = head.saturating_add(1).saturating_sub(h).max(1);
        Ok(TransactionState::Confirmed {
            depth,
            is_disputed: self.has_verified_twin(not_final_from..=confirming)?,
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

    /// FR41 node-balance query (Ready-state-only). `Err(BalanceQueryError::NotReady)`
    /// while not `Ready`; the ready-state lookup (and the `UnknownNode` arm) is
    /// **Epic 10**. A `Result`, not `Option`, so not-ready stays distinct from a
    /// missing node and from a legitimate zero balance.
    pub fn query_balance(&self, _node_id: u32) -> Result<u64, BalanceQueryError> {
        if !self.is_ready() {
            return Err(BalanceQueryError::NotReady);
        }
        todo!("FR41 ready-state balance lookup — Epic 10")
    }

    /// FR42 block-retrieval by hash (Ready-state-only). `Err(BlockQueryError::NotReady)`
    /// while not `Ready` — a collecting node does not serve blocks, including
    /// radio-forwarded peer requests (FR1). Ready-state lookup (and the
    /// `NotFound` arm) is **Epic 10**.
    pub fn query_block_by_hash(&self, _hash: &[u8; 32]) -> Result<BlockView<'_>, BlockQueryError> {
        if !self.is_ready() {
            return Err(BlockQueryError::NotReady);
        }
        todo!("FR42 ready-state block retrieval by hash — Epic 10")
    }

    /// FR42 block-retrieval by sequence (Ready-state-only). `Err(BlockQueryError::NotReady)`
    /// while not `Ready`. Ready-state lookup is **Epic 10**.
    pub fn query_block_by_sequence(&self, _seq: u32) -> Result<BlockView<'_>, BlockQueryError> {
        if !self.is_ready() {
            return Err(BlockQueryError::NotReady);
        }
        todo!("FR42 ready-state block retrieval by sequence — Epic 10")
    }
}
