//! FR13 re-dissemination addendum (Story 7.5; DEC-310, DEC-316, DEC-376,
//! DEC-378).
//!
//! When an externally delivered block joins the active chain with at least one
//! ordinary transaction, a mempool transaction the block's creator could have
//! selected over its cheapest one — by fee-per-byte, room, UTXO outputs,
//! references and content class (DEC-376, DEC-380), and still valid now
//! (DEC-379, DEC-382) — is assumed under-disseminated: one is returned by its hash for
//! the radio layer to send again. The choice draws from the
//! node's own seeded stream, so nodes diverge while each replays from its seed.
//! Mandatory replay content (zero-input carry-forwards, FR51) is never a
//! comparison basis: it is outside the fee bound and fixed space ahead of
//! every mempool transaction.

use super::duplicate::inclusion_floor;
use super::evidence::{is_clean_slot, is_clean_transaction};
use super::step::transaction_fee;
use super::transaction_intake::cause_of;
use super::*;
use moonblokz_chain_types::TransactionBlockPayloadView;
use rand_xoshiro::rand_core::RngCore;

/// Whether `tx` is a zero-input complex transaction: an FR51 carry-forward,
/// replay content rather than a fee-selected transaction.
fn is_carry_forward(tx: &TransactionView<'_>) -> bool {
    tx.as_complex().is_some_and(|cx| cx.input_count() == 0)
}

/// The UTXO outputs `tx` creates (the FR6 / FR45 per-block cap counts them,
/// DEC-360).
pub(super) fn utxo_outputs(tx: &TransactionView<'_>) -> usize {
    tx.as_complex().map_or(0, |cx| {
        cx.outputs()
            .filter(|output| output.as_utxo().is_some())
            .count()
    })
}

/// Copies the bytes of `tx` into `copy` and returns their length
/// ([`Blockchain::draw_valid`]); `None` for one the buffer cannot hold (none
/// can: the buffer is the protocol's bound).
pub(super) fn copy_bytes(
    tx: TransactionView<'_>,
    copy: &mut [u8; MAX_TRANSACTION_SIZE],
) -> Option<usize> {
    let bytes = tx.as_bytes();
    copy.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(bytes.len())
}

/// Whether the fee-per-byte `fee / len` is at least `other_fee / other_len`,
/// by `u128` cross-multiplication like the mempool's priority order.
pub(super) fn ratio_at_least(fee: u64, len: usize, other_fee: u64, other_len: usize) -> bool {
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
    /// The carry-forwards' UTXO outputs: fixed against the per-block cap
    /// as their bytes are against the limit (DEC-380).
    fixed_outputs: usize,
    has_registration: bool,
    has_complex: bool,
    sequence: u32,
    /// The block sits at a DEC-265 clean slot (FR13 (f)).
    clean_slot: bool,
}

impl<'a> Bound<'a> {
    /// The bound of `block`, or `None` when it cannot trigger FR13: not a
    /// transaction block, or one without an ordinary transaction (a block of
    /// carry-forwards only is replay content). `h` is the verification
    /// horizon the clean slots are counted by.
    pub(super) fn of(block: &BlockView<'a>, h: Option<u32>) -> Option<Self> {
        let txs = block.transactions()?;
        let mut cheapest: Option<(u64, usize)> = None;
        let (mut payload, mut carry_forwards, mut fixed_outputs) = (0usize, 0usize, 0usize);
        let (mut has_registration, mut has_complex) = (false, false);
        for tx in txs.iter() {
            payload += tx.len();
            has_registration |= tx.as_registration().is_some();
            has_complex |= tx.as_complex().is_some();
            if is_carry_forward(&tx) {
                carry_forwards += tx.len();
                fixed_outputs += utxo_outputs(&tx);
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
            fixed_outputs,
            has_registration,
            has_complex,
            sequence: block.sequence(),
            clean_slot: is_clean_slot(block.sequence(), h),
        })
    }

    /// Whether `candidate`, of stored fee `fee`, is under-disseminated against
    /// this block under the build-enforced `limit` and per-block UTXO-output
    /// cap `max_outputs` (DEC-376, DEC-380):
    /// 1. a strictly higher fee-per-byte than the block's cheapest ordinary
    ///    transaction;
    /// 2. its turn in the creator's FR45 greedy fill: the fixed space, the
    ///    block's ordinary transactions of at least its fee-per-byte (an equal
    ///    ratio counts ahead: the creator's tie-break is unknown) and itself
    ///    stay within `limit`;
    /// 3. every reference below the block;
    /// 4. the block's content class admits it (FR6 / FR45: no registration
    ///    beside a complex transaction);
    /// 5. its turn under the per-block UTXO-output cap: the carry-forwards'
    ///    outputs, those of the transactions ahead of it (as in 2) and its own
    ///    stay within `max_outputs`;
    /// 6. at a clean slot, it is clean (FR13 (f), DEC-265: the creator's FR45
    ///    condition (3) skipped it otherwise).
    ///
    /// Whether it is still valid on the post-state is the caller's check
    /// (DEC-379). Pure: [`moonblokz_mempool::Mempool::choose_eligible`] calls
    /// it twice per entry.
    pub(super) fn qualifies(
        &self,
        candidate: &TransactionView<'_>,
        fee: u64,
        limit: usize,
        max_outputs: usize,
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
        if self.clean_slot && !is_clean_transaction(candidate) {
            return false;
        }
        let (mut ahead, mut ahead_outputs) = (0usize, 0usize);
        for tx in self
            .txs
            .iter()
            .filter(|tx| !is_carry_forward(tx))
            .filter(|tx| ratio_at_least(transaction_fee(tx, false), tx.len(), fee, len))
        {
            ahead += tx.len();
            ahead_outputs += utxo_outputs(&tx);
        }
        self.fixed + ahead + len <= limit
            && self.fixed_outputs + ahead_outputs + utxo_outputs(candidate) <= max_outputs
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
    /// qualifies. The chosen one is judged on the post-state and gives way to
    /// another draw when refused ([`Self::draw_valid`]): an ordinary entry was
    /// admissible, not necessarily valid now (DEC-367) — a registration whose
    /// slot the block filled, a balance the block spent. So invalid entries
    /// cannot silence FR13, nor can the node's own ones shadow valid others.
    /// The block's view is the caller's: no read (DEC-136).
    #[inline(never)]
    pub(super) fn choose_redissemination(&mut self, block: &BlockView<'_>) -> Option<[u8; 32]> {
        let bound = Bound::of(block, self.verification_horizon())?;
        let idx = self.blocks.find(block.sequence(), &block.hash())?;
        if !self.blocks.get(idx)?.is_on_active_chain() {
            return None;
        }
        let limit = self.enforceable_block_size_limit() as usize;
        let max_outputs = usize::from(self.enforceable_max_utxo_outputs());
        self.draw_valid(&mut |chain, copy| {
            let stream = &mut chain.redissemination;
            copy_bytes(
                chain.mempool.choose_eligible(
                    true,
                    |candidate, fee, _| bound.qualifies(candidate, fee, limit, max_outputs),
                    || stream.next_u64(),
                )?,
                copy,
            )
        })
    }

    /// The one loop behind FR13 and FR43 (DEC-382, DEC-603): `choose` draws an
    /// ordinary mempool entry and copies its bytes out, with their length; the
    /// drawn one is dry-run on the post-state (DEC-379). The hash of the first
    /// one FR14 would accept now, or `None` once `choose` finds none.
    ///
    /// One FR14 would not accept now is marked Deferred (DEC-366's pattern;
    /// FR15 may promote it again) and `choose` is asked again among the rest;
    /// a dry-run that verified every signature sets the entry's verified bit
    /// either way (DEC-374), so no signature is verified twice per ancestry.
    /// A dry-run that could not read a block has no verdict and marks the entry
    /// too, as FR45's fill does. Each refused entry leaves the candidates, so
    /// the retries cost at most one dry-run per such entry until FR15 looks at
    /// it again.
    ///
    /// `choose` is a `dyn` so that the loop, its buffer and the dry-run below
    /// it are compiled once.
    #[inline(never)]
    pub(super) fn draw_valid(
        &mut self,
        choose: &mut dyn FnMut(&mut Self, &mut [u8; MAX_TRANSACTION_SIZE]) -> Option<usize>,
    ) -> Option<[u8; 32]> {
        let next = self.next_block().ok()?;
        // The chosen bytes are copied: the dry-run takes `&mut self`.
        let mut copy = [0u8; MAX_TRANSACTION_SIZE];
        loop {
            let len = choose(self, &mut copy)?;
            let chosen = TransactionView::from_bytes(&copy[..len])?;
            let judgment = self.judge_on_chain(&chosen, next, false);
            let bytes = chosen.as_bytes();
            // DEC-374: keep the dry-run's report, so that an entry whose bit a
            // switch cleared (DEC-367) is verified once per ancestry, not at
            // every later choice and again in its block.
            if judgment.signatures_verified {
                self.mempool
                    .mark_verified_where(|entry| entry.as_bytes() == bytes);
            }
            if judgment.outcome == LocalTransactionOutcome::Created {
                return Some(chosen.hash());
            }
            // The chosen entry was ordinary, so the mark always lands and the
            // candidates shrink: the loop ends within the pool's size.
            let marked = self.mempool.defer_where(|entry| {
                let chosen = entry.as_bytes() == bytes;
                let cause = cause_of(judgment.cause.as_ref());
                logging::changed(chosen, entry, "deferred", cause, logging::no_name())
            });
            if marked == 0 {
                return None;
            }
        }
    }
}
