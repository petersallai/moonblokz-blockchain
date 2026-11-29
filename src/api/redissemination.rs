//! FR13 re-dissemination addendum (Story 7.5; DEC-310, DEC-316, DEC-376,
//! DEC-378).
//!
//! When an externally delivered block joins the active chain with at least one
//! ordinary transaction, a mempool transaction the block's creator would have
//! chosen, had it known it, is assumed under-disseminated: one is returned by
//! its hash for the radio layer to send again. The choice draws from the
//! node's own seeded stream, so nodes diverge while each replays from its seed.
//! Mandatory replay content (zero-input carry-forwards, FR51) is never a
//! comparison basis: it is outside the fee bound and fixed space ahead of
//! every mempool transaction.

use super::duplicate::inclusion_floor;
use super::step::transaction_fee;
use super::*;
use moonblokz_chain_types::TransactionBlockPayloadView;
use rand_xoshiro::rand_core::RngCore;

/// Whether `tx` is a zero-input complex transaction: an FR51 carry-forward,
/// replay content rather than a fee-selected transaction.
fn is_carry_forward(tx: &TransactionView<'_>) -> bool {
    tx.as_complex().is_some_and(|cx| cx.input_count() == 0)
}

/// Whether the fee-per-byte `fee / len` is at least `other_fee / other_len`,
/// by `u128` cross-multiplication like the mempool's priority order.
fn ratio_at_least(fee: u64, len: usize, other_fee: u64, other_len: usize) -> bool {
    u128::from(fee) * other_len as u128 >= u128::from(other_fee) * len as u128
}

/// What FR13 reads from the delivered block (DEC-376), all from its view.
pub(super) struct Bound<'a> {
    txs: TransactionBlockPayloadView<'a>,
    /// The cheapest ordinary transaction's fee and length.
    fee: u64,
    len: usize,
    /// Space no mempool transaction competes for: the header and count
    /// prefix, and the carry-forwards (mandatory replay, placed first).
    fixed: usize,
    has_registration: bool,
    has_complex: bool,
    sequence: u32,
}

impl<'a> Bound<'a> {
    /// The bound of `block`, or `None` when it cannot trigger FR13: not a
    /// transaction block, or one without an ordinary transaction (a block of
    /// carry-forwards only is replay content).
    pub(super) fn of(block: &BlockView<'a>) -> Option<Self> {
        let txs = block.transactions()?;
        let mut cheapest: Option<(u64, usize)> = None;
        let (mut payload, mut carry_forwards) = (0usize, 0usize);
        let (mut has_registration, mut has_complex) = (false, false);
        for tx in txs.iter() {
            payload += tx.len();
            has_registration |= tx.as_registration().is_some();
            has_complex |= tx.as_complex().is_some();
            if is_carry_forward(&tx) {
                carry_forwards += tx.len();
                continue;
            }
            let (fee, len) = (transaction_fee(&tx, false), tx.len());
            if cheapest.is_none_or(|(c_fee, c_len)| !ratio_at_least(fee, len, c_fee, c_len)) {
                cheapest = Some((fee, len));
            }
        }
        let (fee, len) = cheapest?;
        Some(Self {
            txs,
            fee,
            len,
            fixed: block.serialized_bytes().len().saturating_sub(payload) + carry_forwards,
            has_registration,
            has_complex,
            sequence: block.sequence(),
        })
    }

    /// Whether `candidate`, of stored fee `fee`, is under-disseminated against
    /// this block under the build-enforced `limit` (DEC-376):
    /// 1. a strictly higher fee-per-byte than the block's cheapest ordinary
    ///    transaction;
    /// 2. its turn in the creator's FR45 greedy fill: the fixed space, the
    ///    block's ordinary transactions of at least its fee-per-byte (an equal
    ///    ratio counts ahead: the creator's tie-break is unknown) and itself
    ///    stay within `limit`;
    /// 3. every reference below the block;
    /// 4. the block's content class admits it (FR6 / FR45: no registration
    ///    beside a complex transaction).
    pub(super) fn qualifies(
        &self,
        candidate: &TransactionView<'_>,
        fee: u64,
        limit: usize,
    ) -> bool {
        let len = candidate.len();
        if ratio_at_least(self.fee, self.len, fee, len) {
            return false;
        }
        if inclusion_floor(candidate) > self.sequence {
            return false;
        }
        if (candidate.as_registration().is_some() && self.has_complex)
            || (candidate.as_complex().is_some() && self.has_registration)
        {
            return false;
        }
        let ahead: usize = self
            .txs
            .iter()
            .filter(|tx| !is_carry_forward(tx))
            .filter(|tx| ratio_at_least(transaction_fee(tx, false), tx.len(), fee, len))
            .map(|tx| tx.len())
            .sum();
        self.fixed + ahead + len <= limit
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
    /// FR13 for the delivered `block` at the end of its `receive_block` call
    /// (DEC-376): the hash of the chosen under-disseminated transaction, or
    /// `None`. The block must trigger ([`Bound::of`]) and be on the active
    /// chain now; the candidates are the ordinary entries [`Bound::qualifies`]
    /// accepts, the own ones preferred, and the stream is drawn only when one
    /// qualifies. The block's view is the caller's: no read (DEC-136).
    pub(super) fn choose_redissemination(&mut self, block: &BlockView<'_>) -> Option<[u8; 32]> {
        let bound = Bound::of(block)?;
        let idx = self.blocks.find(block.sequence(), &block.hash())?;
        if !self.blocks.get(idx)?.is_on_active_chain() {
            return None;
        }
        let limit = self.enforceable_block_size_limit() as usize;
        let stream = &mut self.redissemination;
        self.mempool
            .choose_eligible(
                |candidate, fee| bound.qualifies(candidate, fee, limit),
                || stream.next_u64(),
            )
            .map(|tx| tx.hash())
    }
}
