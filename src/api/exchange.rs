//! FR43 mempool replenishment, the responder's side (Story 10.4; DEC-189,
//! DEC-602, DEC-603, DEC-617, DEC-618).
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
use moonblokz_chain_types::{HASH_SIZE, calculate_hash};
use rand_xoshiro::rand_core::RngCore;

/// How many answers [`RecentAnswers`] remembers (DEC-602).
pub(super) const ANSWER_SLOTS: usize = 32;

/// How many snapshot values one hash of [`RecentAnswers::key`] takes: a whole
/// snapshot on the 2015 B tier ([`REPLENISHMENT_SNAPSHOT_MAX`]).
const KEY_CHUNK: usize = 24;

/// DEC-189, DEC-602, DEC-618 — the last [`ANSWER_SLOTS`] answers: to which
/// request, and the instant until which the same request gets no other one.
///
/// **The key** is the first four bytes of a SHA-256 over the requester's id
/// and its whole snapshot, not the id alone. The id is not signed: with it
/// alone, a request forged in a node's name, with a snapshot that asks for
/// what the node has, would use up the node's answer. With the snapshot in
/// the key such a request is another one. A copy of the node's own request
/// does use up its answer, but what is sent then is a transaction the node
/// lacks, on the radio it hears. The hash starts with this node's secret
/// `salt` ([`exchange_salt`]), so that nobody can compute, off-line, another
/// snapshot with the same key (as [`SupportDedupe`], DEC-230).
///
/// A ring in answer order. A request is answered again only after its wait
/// has run out, so an entry is never refreshed, and the one overwritten is
/// always the oldest answer. An unused slot's wait has run out at 0. Two
/// arrays: pairs would be padded from 12 to 16 B.
///
/// Non-durable (FR59), and not cleared by a re-entry to collecting: it holds
/// instants, no chain state.
///
/// [`exchange_salt`]: super::genesis::exchange_salt
#[cfg_attr(test, derive(PartialEq))]
pub(super) struct RecentAnswers {
    until: [u64; ANSWER_SLOTS],
    keys: [u32; ANSWER_SLOTS],
    salt: [u8; 8],
    next: u8,
}

impl RecentAnswers {
    pub(super) const fn new(salt: u64) -> Self {
        Self {
            until: [0; ANSWER_SLOTS],
            keys: [0; ANSWER_SLOTS],
            salt: salt.to_le_bytes(),
            next: 0,
        }
    }

    /// The key of `requester`'s request with the snapshot `known`: the hash of
    /// the salt and the id, then one more hash for each [`KEY_CHUNK`] values,
    /// over the hash before it and the values, in their order.
    pub(super) fn key(&self, requester: u32, known: &[u32]) -> u32 {
        let mut preimage = [0u8; HASH_SIZE + 4 * KEY_CHUNK];
        preimage[..8].copy_from_slice(&self.salt);
        preimage[8..12].copy_from_slice(&requester.to_le_bytes());
        let mut digest = calculate_hash(&preimage[..12]);
        for chunk in known.chunks(KEY_CHUNK) {
            let (head, values) = preimage.split_at_mut(HASH_SIZE);
            head.copy_from_slice(&digest);
            for (bytes, value) in values.chunks_exact_mut(4).zip(chunk) {
                bytes.copy_from_slice(&value.to_le_bytes());
            }
            digest = calculate_hash(&preimage[..HASH_SIZE + 4 * chunk.len()]);
        }
        u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
    }

    /// Whether the request `key` still waits at `now`.
    fn waits(&self, key: u32, now: u64) -> bool {
        self.keys
            .iter()
            .zip(&self.until)
            .any(|(&held, &until)| held == key && now < until)
    }

    /// Records an answer to the request `key` over the oldest one.
    fn record(&mut self, key: u32, until: u64) {
        let slot = usize::from(self.next);
        self.keys[slot] = key;
        self.until[slot] = until;
        self.next = ((slot + 1) % ANSWER_SLOTS) as u8;
    }
}

/// Why a request got no transaction.
pub(crate) enum NotAnswered {
    NotReady,
    TooSoon,
    NoConfiguration,
    NoNextBlock,
    NothingToSend,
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
    /// The same request — this requester, this snapshot — gets the next answer
    /// ID 22 after the last one at the earliest (DEC-618). Only an answer
    /// counts: `Nothing` and `NotReady` start no wait. The requester's id is
    /// not signed, so the limit does not stop a sender that invents ids or
    /// snapshots (AR-011). A request forged in a node's name uses up that
    /// node's answer only when it repeats the node's own snapshot.
    ///
    /// State-changing (DEC-602): the draw moves the stream, the answer is
    /// recorded, and a drawn transaction FR14 would not accept now is marked
    /// Deferred. So it carries the pending deadlines, as every root does (AR4).
    /// A judgement that meets a corrupt block makes the node leave Ready at the
    /// end of this call (DEC-584); an answer chosen before that is returned,
    /// and its bytes are gone.
    pub fn receive_replenishment_request(
        &mut self,
        requester: u32,
        snapshot_hash_crc32s: &[u32],
        now: u64,
    ) -> CallResult<ReplenishmentRequestOutcome> {
        let before = self.begin_call(now);
        let answer = if self.is_ready() {
            self.answer_request(requester, snapshot_hash_crc32s, now)
        } else {
            Err(NotAnswered::NotReady)
        };
        let next = self.settle_call(before, now, Creation::Open, false, None);
        // The end of the call can leave Ready and empty the mempool.
        match &answer {
            Ok(hash) if self.is_ready() => {
                record!(debug, "exchange state=answered tx={}", logging::Hex(*hash))
            }
            Ok(_) => record!(
                debug,
                "exchange state=not-answered cause={}",
                logging::why(&NotAnswered::NotReady)
            ),
            Err(not) => record!(
                debug,
                "exchange state=not-answered cause={}",
                logging::why(not)
            ),
        }
        let outcome = match answer {
            Ok(hash) => ReplenishmentRequestOutcome::SendTransaction(hash),
            Err(NotAnswered::NotReady) => ReplenishmentRequestOutcome::NotReady,
            Err(_) => ReplenishmentRequestOutcome::Nothing,
        };
        (outcome, next)
    }

    /// FR43 in Ready: the rate limit first, then the choice among the entries
    /// includable in the next block ([`includable`], the set a snapshot is
    /// made of) that `known` does not name — those above the floor when there
    /// is one, else all of them, own ones without preference — judged by
    /// [`Self::draw_valid`]. The floor is the lowest fee-per-byte among this
    /// node's entries `known` names, Deferred ones included: the requester
    /// holds them as includable. The loop does not move it: an entry it marks
    /// is not in `known`.
    fn answer_request(
        &mut self,
        requester: u32,
        known: &[u32],
        now: u64,
    ) -> Result<[u8; 32], NotAnswered> {
        let key = self.recent_answers.key(requester, known);
        if self.recent_answers.waits(key, now) {
            return Err(NotAnswered::TooSoon);
        }
        let interval = self
            .replenishment_interval()
            .ok_or(NotAnswered::NoConfiguration)?;
        let (_, _, s) = self.next_block().map_err(|_| NotAnswered::NoNextBlock)?;
        let w = self
            .active_chain_length()
            .ok_or(NotAnswered::NoConfiguration)?;
        let clean_slot = is_clean_slot(s, self.verification_horizon());
        let floor = self
            .mempool
            .lowest_fee_per_byte_where(|crc| known.contains(&crc));
        let hash = self.draw_valid(&mut |chain, copy| {
            let stream = &mut chain.exchange;
            let mut choose = |above: Option<(u64, usize)>| {
                chain.mempool.choose_eligible(
                    false,
                    |tx, fee, crc| {
                        !known.contains(&crc)
                            && above.is_none_or(|(floor_fee, floor_len)| {
                                !ratio_at_least(floor_fee, floor_len, fee, tx.len())
                            })
                            && includable(tx, s, w, clean_slot)
                    },
                    || stream.next_u64(),
                )
            };
            let chosen = choose(floor).or_else(|| choose(None))?;
            copy_bytes(chosen, copy)
        });
        let hash = hash.ok_or(NotAnswered::NothingToSend)?;
        self.recent_answers
            .record(key, now.saturating_add(u64::from(interval)));
        Ok(hash)
    }
}
