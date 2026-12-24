//! FR43 mempool replenishment, the responder's side (Story 10.4; DEC-189,
//! DEC-602, DEC-603, DEC-617).
//!
//! A neighbour below its fill threshold names the transactions it could
//! include in its next block by their `hash_crc32` (FR46,
//! [`Blockchain::replenishment_snapshot`]); this node answers with at most one
//! it did not name, drawn at random from the node's own `exchange` stream, so
//! that neighbours answer with different ones and content spreads evenly.

use super::creation::{Creation, includable};
use super::evidence::is_clean_slot;
use super::redissemination::{copy_bytes, ratio_at_least};
use super::*;
use rand_xoshiro::rand_core::RngCore;

/// How many answers [`RecentAnswers`] remembers (DEC-602).
pub(super) const ANSWER_SLOTS: usize = 32;

/// DEC-189 / DEC-602 — the last [`ANSWER_SLOTS`] answers: whom, and the
/// instant until which that requester gets no other one.
///
/// A ring in answer order. A requester is answered again only after its wait
/// has run out, so an entry is never refreshed, and the one overwritten is
/// always the oldest answer. An unused slot's wait has run out at 0. Two
/// arrays: pairs would be padded from 12 to 16 B.
///
/// Non-durable (FR59), and not cleared by a re-entry to collecting: it holds
/// instants, no chain state.
#[cfg_attr(test, derive(PartialEq))]
pub(super) struct RecentAnswers {
    pub(super) until: [u64; ANSWER_SLOTS],
    pub(super) requesters: [u32; ANSWER_SLOTS],
    next: u8,
}

impl RecentAnswers {
    pub(super) const fn new() -> Self {
        Self {
            until: [0; ANSWER_SLOTS],
            requesters: [0; ANSWER_SLOTS],
            next: 0,
        }
    }

    /// Whether `requester` still waits at `now`.
    fn waits(&self, requester: u32, now: u64) -> bool {
        self.requesters
            .iter()
            .zip(&self.until)
            .any(|(&id, &until)| id == requester && now < until)
    }

    /// Records an answer to `requester` over the oldest one.
    fn record(&mut self, requester: u32, until: u64) {
        let slot = usize::from(self.next);
        self.requesters[slot] = requester;
        self.until[slot] = until;
        self.next = ((slot + 1) % ANSWER_SLOTS) as u8;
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
    /// FR43 — answers the replenishment request of the node `requester` (the
    /// request's radio sender), whose snapshot holds the `hash_crc32` values
    /// of the transactions it could include in its next block, in any order.
    ///
    /// [`ReplenishmentRequestOutcome::SendTransaction`] names one transaction
    /// the snapshot does not; read its bytes with
    /// [`Self::mempool_transaction`] in the same task — `None` there means that
    /// it has left the mempool since, and the answer is dropped. The choice
    /// differs between nodes on purpose, and replays from the node's seed
    /// (FR63).
    ///
    /// The same requester gets the next answer ID 22 after the last one at the
    /// earliest. Only an answer counts: `Nothing` and `NotReady` start no wait.
    /// The requester's id is not signed, so the limit does not stop a sender
    /// that invents ids (AR-011).
    ///
    /// State-changing (DEC-602): the draw moves the stream, the answer is
    /// recorded, and a drawn transaction FR14 would not accept now is marked
    /// Deferred. So it carries the pending deadlines, as every root does (AR4).
    pub fn receive_replenishment_request(
        &mut self,
        requester: u32,
        snapshot_hash_crc32s: &[u32],
        now: u64,
    ) -> CallResult<ReplenishmentRequestOutcome> {
        let before = self.begin_call(now);
        let outcome = if self.is_ready() {
            self.answer_request(requester, snapshot_hash_crc32s, now)
                .map_or(
                    ReplenishmentRequestOutcome::Nothing,
                    ReplenishmentRequestOutcome::SendTransaction,
                )
        } else {
            ReplenishmentRequestOutcome::NotReady
        };
        (
            outcome,
            self.settle_call(before, now, Creation::Open, false, None),
        )
    }

    /// FR43 in Ready: the rate limit first, then the choice among the entries
    /// includable in the next block ([`includable`], the set a snapshot is
    /// made of) that `known` does not name — those above the floor when there
    /// is one, else all of them, own ones without preference — judged by
    /// [`Self::draw_valid`]. The floor is the lowest fee-per-byte among this
    /// node's entries `known` names, Deferred ones included: the requester
    /// holds them as includable. The loop does not move it: an entry it marks
    /// is not in `known`.
    fn answer_request(&mut self, requester: u32, known: &[u32], now: u64) -> Option<[u8; 32]> {
        if self.recent_answers.waits(requester, now) {
            return None;
        }
        let interval = self.replenishment_interval()?;
        let (_, _, s) = self.next_block().ok()?;
        let w = self.active_chain_length()?;
        let clean_slot = is_clean_slot(s, self.verification_horizon());
        let floor = self
            .mempool
            .lowest_fee_per_byte_where(|crc| known.contains(&crc));
        let hash = self.draw_valid(&mut |chain, copy| {
            let stream = &mut chain.exchange;
            let mut choose = |improving: bool| {
                chain.mempool.choose_eligible(
                    false,
                    |tx, fee, crc| {
                        let improves = || {
                            floor.is_some_and(|(floor_fee, floor_len)| {
                                !ratio_at_least(floor_fee, floor_len, fee, tx.len())
                            })
                        };
                        !known.contains(&crc)
                            && (!improving || improves())
                            && includable(tx, s, w, clean_slot)
                    },
                    || stream.next_u64(),
                )
            };
            let chosen = choose(true).or_else(|| choose(false))?;
            copy_bytes(chosen, copy)
        })?;
        self.recent_answers
            .record(requester, now.saturating_add(u64::from(interval)));
        Some(hash)
    }
}
