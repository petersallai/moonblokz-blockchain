//! Seed derivation (DEC-377; AR11, FR63, NFR26).
//!
//! The blockchain receives **one** 32-byte `node_seed` at construction and
//! derives every sub-seed it manages from it, then keeps none of the root:
//! each consumer owns its own stream, so a draw on one never moves another
//! (DEC-310). The same seed replays a run, which test environments need; a
//! node need not repeat its seed across restarts. In production the board
//! supplies it, through the node runtime, as a per-node secret fresh at each
//! boot — which entropy is good is the hardware's question — so nodes diverge
//! and nobody outside can predict a node's draws or its relay-dedupe salt
//! (DEC-230).
//!
//! Every sub-seed is `SHA-256("MoonBlokz/subseed/v1" ‖ node_seed ‖ label)`:
//! one-way and domain-separated, so recovering one stream's state (Xoshiro is
//! not a cryptographic generator, and FR33 / FR13 draws are visible from
//! outside) reveals neither the root nor a sibling.
//!
//! Labels: `mempool` (FR33 eviction), `support-dedupe` (the FR26 relay-dedupe
//! salt), `redissemination` (FR13), `replenishment` (the FR46 request jitter,
//! DEC-461), `exchange` (the FR43 responder's choice), `exchange-limit` (the salt
//! of its request keys, DEC-618). Consensus never reads a
//! seed: the ADR-015 subgroup, the FR38 creator order, the FR50 replay order
//! (DEC-201), the FR45 assembly order and signing are deterministic. The seed
//! is never logged: its FR64 record carries a fingerprint only (DEC-630).

use moonblokz_chain_types::calculate_hash;

/// The sub-seed domain, `SHA-256(SUBSEED_DOMAIN ‖ node_seed ‖ label)`.
const SUBSEED_DOMAIN: &[u8] = b"MoonBlokz/subseed/v1";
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

/// The domain of the fingerprint, apart from every sub-seed's.
const FINGERPRINT_DOMAIN: &[u8] = b"MoonBlokz/seed-fingerprint/v1";

/// Tells two boots' seeds apart in the log (DEC-630): the first bytes of
/// `SHA-256(FINGERPRINT_DOMAIN ‖ node_seed)`, which reveal nothing of the seed.
pub(crate) fn seed_fingerprint(node_seed: &[u8; 32]) -> [u8; 8] {
    let mut preimage = [0u8; FINGERPRINT_DOMAIN.len() + 32];
    let (domain, seed) = preimage.split_at_mut(FINGERPRINT_DOMAIN.len());
    domain.copy_from_slice(FINGERPRINT_DOMAIN);
    seed.copy_from_slice(node_seed);
    let hash = calculate_hash(&preimage);
    core::array::from_fn(|i| hash[i])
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
        let golden: [(&[u8], &[u8; 64]); 6] = [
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
            (
                b"replenishment",
                b"c586fd02b17a13f302cf6ecbf3fb6a14c3a0a77b60a8b531936b09c673483acc",
            ),
            (
                b"exchange",
                b"9ccd8520299ace05795791440ec83dfa13419f6598cb616a57e6b6dfa1d0bb42",
            ),
            (
                b"exchange-limit",
                b"95d6183b6f3ae552c1c91f062a6819647ba9c2914bbf88332342a8455291a932",
            ),
        ];
        for (label, expected) in golden {
            assert_eq!(&hex(&derive_subseed(&seed, label)), expected);
        }
    }

    /// The labels of one seed give pairwise different sub-seeds; the same
    /// seed and label always give the same one.
    #[test]
    fn labels_separate_the_streams() {
        let seed = [7u8; 32];
        let m = derive_subseed(&seed, b"mempool");
        let d = derive_subseed(&seed, b"support-dedupe");
        let r = derive_subseed(&seed, b"redissemination");
        let p = derive_subseed(&seed, b"replenishment");
        assert!(m != d && d != r && m != r);
        let e = derive_subseed(&seed, b"exchange");
        assert!(p != m && p != d && p != r);
        let l = derive_subseed(&seed, b"exchange-limit");
        assert!(e != m && e != d && e != r && e != p);
        assert!(l != m && l != d && l != r && l != p && l != e);
        assert_eq!(m, derive_subseed(&seed, b"mempool"));
        assert_ne!(m, derive_subseed(&[8u8; 32], b"mempool"));
    }

    /// The fingerprint is pinned: two logs of one seed must agree, and the
    /// domain keeps it apart from every sub-seed.
    #[test]
    fn the_seed_fingerprint_is_pinned() {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut preimage = std::vec::Vec::from(*b"MoonBlokz/seed-fingerprint/v1");
        preimage.extend(seed);
        assert_eq!(seed_fingerprint(&seed), calculate_hash(&preimage)[..8]);
        assert_eq!(
            seed_fingerprint(&seed),
            [148, 88, 60, 88, 89, 139, 157, 182]
        );
    }
}
