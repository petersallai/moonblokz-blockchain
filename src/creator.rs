//! `creator.rs` — FR44, FR45, FR47.
//!
//! The creator role's pure parts, over the FR38 creator order of a vote
//! projection the caller hands in (accumulated vote descending, ties by
//! ascending node id). Story 8.2 builds the admission rule ([`admitted`]):
//! FR44's local-is-current-creator determination is its `k = 0` case, FR47's
//! grace-period fallback its `k`-th step. Story 8.3 adds ordinary block
//! creation and Story 8.5 the grace-period progression; both call
//! [`admitted`] and nothing else for the rank → count mapping (DEC-408,
//! DEC-440).
//!
//! Validity is not here: I-10 (FR44) is judged in the per-block step
//! (`api/evidence.rs` `check_run_rules`, DEC-437), which reads the parent's
//! `top_creator` directly and never asks [`admitted`] — grace time never
//! enters validity (DEC-183).

use moonblokz_vote::VoteEngine;

/// FR44 / FR47 (DEC-408, DEC-440) — whether `node` is admitted to create at
/// grace step `k` on `engine`'s projection. Ranks count from 0 in the FR38
/// creator order and the `k`-th expiry admits rank `k`, so the admitted set is
/// ranks `0..=k`: `is_creator_within_rank(k + 1, node)`, the count `k + 1`
/// saturating (`k = u32::MAX` admits every node the engine holds). `k = 0` is
/// FR44's binary determination — `node` is the current creator.
///
/// Reads only the projection it is given: Story 8.3 hands the active head
/// (the parent `p − 1` of the block it would create), Story 8.5 the `p − 1`
/// projection of `grace_admits` (`api/proposer.rs` `vote_projection`). It is
/// admission only, never validity (DEC-183): a block's creator is judged by
/// I-10 against the parent's top in the step. Callers make the determination
/// only in Ready; it is not made while collecting (`lifecycle.rs`).
///
/// An id above the registered-node watermark `w` holds no vote on a
/// roster-bounded projection, which every caller hands (they run only in
/// Ready, whose projection is complete): the step's range checks keep every
/// credit off it (DEC-439 for a creator, DEC-441 for a vote target). It ranks in the
/// zero-vote tail behind every registered node, whatever their votes: every
/// registered node is admitted at `k = w`, such an id only from `k = w + 1`.
/// That admission has no effect — an unregistered id cannot sign a valid block
/// (DEC-439) or a support — and the creation paths create only for a
/// registered local node.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn admitted<const MAX_NODES: usize>(
    engine: &VoteEngine<MAX_NODES>,
    node: u32,
    k: u32,
) -> bool {
    let count = usize::try_from(k).map_or(usize::MAX, |k| k.saturating_add(1));
    engine.is_creator_within_rank(count, node)
}

/// FR38 — `node`'s rank in `engine`'s creator order: the nodes ranked above
/// it, counted as [`admitted`]'s band counts them (Story 8.5, DEC-491).
pub(crate) fn rank_of<const MAX_NODES: usize>(engine: &VoteEngine<MAX_NODES>, node: u32) -> u32 {
    (0..MAX_NODES as u32)
        .filter(|&other| engine.ranks_above(other, node))
        .count() as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use moonblokz_chain_types::{BlockBuilder, BlockHeader, NodeInfo, PAYLOAD_TYPE_BALANCE};
    use moonblokz_crypto::{Crypto, CryptoTrait, PRIVATE_KEY_SIZE, PublicKeyTrait, SIGNATURE_SIZE};

    /// An eight-node engine holding `votes[n]` for node `n` (the rest 0),
    /// seeded through a balance block — the engine's own seeding path.
    fn engine(votes: &[u32]) -> VoteEngine<8> {
        let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("key");
        let key = *signer.public_key().serialize();
        let header = BlockHeader {
            version: 1,
            sequence: 2,
            creator: 0,
            mined_amount: 0,
            payload_type: PAYLOAD_TYPE_BALANCE,
            consumed_votes: 0,
            first_voted_node: 0,
            consumed_votes_from_first_voted_node: 0,
            previous_hash: [0u8; 32],
            signature: [0u8; SIGNATURE_SIZE],
        };
        let mut builder = BlockBuilder::new().header(header);
        for (n, &vote) in votes.iter().enumerate() {
            let info = NodeInfo::new(n as u32, 0, vote, &key);
            builder.add_node_info(&info).ok().expect("entry");
        }
        builder
            .set_max_node_id(votes.len() as u32 - 1)
            .ok()
            .expect("max node id");
        let block = builder.build_signed(&signer).ok().expect("built");
        let mut engine = VoteEngine::new();
        engine.seed_from_balance_block(block.view());
        engine
    }

    /// The nodes `admitted` admits at `k` on `engine`, ascending.
    fn admitted_set(engine: &VoteEngine<8>, k: u32) -> std::vec::Vec<u32> {
        (0..8).filter(|&n| admitted(engine, n, k)).collect()
    }

    /// AC4 — `k = 0` admits exactly the top (FR44's determination), on any
    /// projection.
    #[test]
    fn step_zero_admits_exactly_the_top() {
        for votes in [&[0, 0, 0][..], &[5, 9, 2], &[0, 3, 3, 1], &[7]] {
            let engine = engine(votes);
            let top = engine.top_creator().expect("a top");
            assert_eq!(admitted_set(&engine, 0), [top], "{votes:?}");
        }
    }

    /// AC4 — `k = 1` admits exactly the top two: the count is `k + 1`
    /// (DEC-408), not `k`.
    #[test]
    fn step_one_admits_the_top_two() {
        let engine = engine(&[5, 9, 2, 7]);
        assert_eq!(admitted_set(&engine, 1), [1, 3]);
        assert_eq!(admitted_set(&engine, 2), [0, 1, 3]);
    }

    /// AC4 — equal votes rank by ascending id: of the tied nodes 1, 2 and 3
    /// behind node 0, the lower ids are admitted first.
    #[test]
    fn ties_admit_the_lower_id_first() {
        let engine = engine(&[9, 4, 4, 4]);
        assert_eq!(admitted_set(&engine, 1), [0, 1]);
        assert_eq!(admitted_set(&engine, 2), [0, 1, 2]);
        assert_eq!(admitted_set(&engine, 3), [0, 1, 2, 3]);
    }

    /// AC4 — `k = u32::MAX` admits every node (the count saturates), and an
    /// id the engine does not hold is never admitted.
    #[test]
    fn the_last_step_admits_every_node() {
        let engine = engine(&[5, 9, 2]);
        assert_eq!(
            admitted_set(&engine, u32::MAX),
            (0..8).collect::<std::vec::Vec<_>>()
        );
        assert!(!admitted(&engine, 8, u32::MAX), "outside the engine");
    }
}
