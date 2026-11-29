//! Seed derivation (DEC-377; AR11, FR63, NFR26).
//!
//! The blockchain receives **one** 32-byte `node_seed` at construction and
//! derives every sub-seed it manages from it, then keeps none of the root:
//! each consumer owns its own stream, so a draw on one never moves another
//! (DEC-310). The same seed replays a run, which test environments need; a
//! node need not repeat its seed across restarts. In production the seed is a
//! per-node secret, fresh at each boot ([`node_seed`]), so nodes diverge and
//! nobody outside can predict a node's draws or its relay-dedupe salt
//! (DEC-230).
//!
//! Every sub-seed is `SHA-256("MoonBlokz/subseed/v1" ‖ node_seed ‖ label)`:
//! one-way and domain-separated, so recovering one stream's state (Xoshiro is
//! not a cryptographic generator, and FR33 / FR13 draws are visible from
//! outside) reveals neither the root nor a sibling.
//!
//! Labels: `mempool` (FR33 eviction), `support-dedupe` (the FR26 relay-dedupe
//! salt), `redissemination` (FR13), and `exchange` for FR43 when Story 10.4
//! builds it. Consensus never reads a seed: the ADR-015 subgroup, the FR38
//! creator order, the FR50 replay order (DEC-201), the FR45 assembly order and
//! signing are deterministic. The seed is never logged: FR63's initialisation
//! event (Epic 11's log sink) must carry a fingerprint only.

use moonblokz_chain_types::calculate_hash;
use moonblokz_crypto::PRIVATE_KEY_SIZE;

/// The sub-seed domain, `SHA-256(SUBSEED_DOMAIN ‖ node_seed ‖ label)`.
const SUBSEED_DOMAIN: &[u8] = b"MoonBlokz/subseed/v1";
/// The production node-seed domain, see [`node_seed`].
const NODE_SEED_DOMAIN: &[u8] = b"MoonBlokz/node-seed/v1";
/// The longest label a sub-seed takes (`redissemination` is 15 bytes). Every
/// label constant asserts it at compile time, so [`derive_subseed`]'s check
/// cannot fire.
pub(crate) const MAX_LABEL: usize = 32;

/// The sub-seed of `node_seed` for `label` (DEC-377). Pure.
///
/// # Panics
/// If `label` is longer than [`MAX_LABEL`]; unreachable, since every label is a
/// constant checked at compile time where it is defined.
pub(crate) fn derive_subseed(node_seed: &[u8; 32], label: &[u8]) -> [u8; 32] {
    assert!(
        label.len() <= MAX_LABEL,
        "a sub-seed label is at most 32 bytes"
    );
    let mut preimage = [0u8; SUBSEED_DOMAIN.len() + 32 + MAX_LABEL];
    let (domain, rest) = preimage.split_at_mut(SUBSEED_DOMAIN.len());
    domain.copy_from_slice(SUBSEED_DOMAIN);
    rest[..32].copy_from_slice(node_seed);
    rest[32..32 + label.len()].copy_from_slice(label);
    calculate_hash(&preimage[..SUBSEED_DOMAIN.len() + 32 + label.len()])
}

/// A production node's construction seed (DEC-377):
/// `SHA-256("MoonBlokz/node-seed/v1" ‖ private_key ‖ entropy)`. The key gives
/// secrecy and per-node difference even where the hardware entropy (the
/// RP2040's ring oscillator) is weak; the entropy makes the seed fresh at each
/// boot. Neither carries the guarantee alone. Test environments pass a known
/// seed to [`crate::Blockchain::init`] instead, which is what replays a run.
pub fn node_seed(private_key: &[u8; PRIVATE_KEY_SIZE], entropy: &[u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; NODE_SEED_DOMAIN.len() + PRIVATE_KEY_SIZE + 32];
    let (domain, rest) = preimage.split_at_mut(NODE_SEED_DOMAIN.len());
    domain.copy_from_slice(NODE_SEED_DOMAIN);
    rest[..PRIVATE_KEY_SIZE].copy_from_slice(private_key);
    rest[PRIVATE_KEY_SIZE..].copy_from_slice(entropy);
    calculate_hash(&preimage)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8; 32]) -> [u8; 64] {
        let digits = b"0123456789abcdef";
        core::array::from_fn(|i| digits[usize::from(bytes[i / 2] >> (4 * (1 - i % 2))) & 0xF])
    }

    /// Golden vectors pin the derivation: a change of domain, layout or hash
    /// changes every node's streams and must be deliberate.
    #[test]
    fn sub_seeds_are_pinned() {
        let seed = [0x5Au8; 32];
        let golden: [(&[u8], &[u8; 64]); 3] = [
            (
                b"mempool",
                b"746049d1c80add7dec3a67f84bbcd208a4958800287c1dc893c8f779abcaf750",
            ),
            (
                b"support-dedupe",
                b"b2aa74d846d7074d0476da6d727e9910a14c784ce28b594833bf752fe6f57bc6",
            ),
            (
                b"redissemination",
                b"39254e35b0fb62cfcb1b57198d034fff986a452f9d38533524484cf735fc8ffe",
            ),
        ];
        for (label, expected) in golden {
            assert_eq!(&hex(&derive_subseed(&seed, label)), expected);
        }
    }

    #[test]
    fn the_node_seed_is_pinned() {
        assert_eq!(
            &hex(&node_seed(&[0x11; PRIVATE_KEY_SIZE], &[0x22; 32])),
            b"66df20a46953774e2611f84ee6fbe625ac1a3b7d11871ce692f8dbd31a7b6c3a"
        );
    }

    /// The labels of one seed give pairwise different sub-seeds; the same
    /// seed and label always give the same one.
    #[test]
    fn labels_separate_the_streams() {
        let seed = [7u8; 32];
        let m = derive_subseed(&seed, b"mempool");
        let d = derive_subseed(&seed, b"support-dedupe");
        let r = derive_subseed(&seed, b"redissemination");
        assert!(m != d && d != r && m != r);
        assert_eq!(m, derive_subseed(&seed, b"mempool"));
        assert_ne!(m, derive_subseed(&[8u8; 32], b"mempool"));
    }

    /// Either input changes the node seed.
    #[test]
    fn the_key_and_the_entropy_both_count() {
        let base = node_seed(&[1; PRIVATE_KEY_SIZE], &[2; 32]);
        assert_ne!(base, node_seed(&[3; PRIVATE_KEY_SIZE], &[2; 32]));
        assert_ne!(base, node_seed(&[1; PRIVATE_KEY_SIZE], &[4; 32]));
        assert_eq!(base, node_seed(&[1; PRIVATE_KEY_SIZE], &[2; 32]));
    }
}
