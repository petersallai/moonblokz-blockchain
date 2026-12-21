//! Story 9.3 AC11: the `W + H` window-anchored joiner world past genesis
//! ([`joiner_world`]) — the carried items 886, 672, 666's window-anchored
//! parts and 667 N20e (870 has its own chain-info world, `crediting.rs`).

use super::evidence::entry_of;
use super::fact::LongStorage;
use super::*;
use crate::approval::test_seams::{AGGREGATE_VERIFICATIONS, counted};

/// [`joiner_world`]'s `W + H` segment anchored at `a`, `#a ..= #a + W + H −
/// 1`, acquired by a fresh node #5; and a genesis-anchored node holding the
/// world up to the same top.
fn join_at(blocks: &[Block], a: u32) -> (Chain16<LongStorage>, Chain16<LongStorage>) {
    let top = (a + TEST_W + TEST_H - 1) as usize;
    let joiner = join_over(5, &blocks[a as usize..=top]);
    let founder = peer_on(3, long_storage(3), &blocks[..=top]);
    (joiner, founder)
}

/// AC11, deferred-work 886 (7.7 AC8), 666's and 546's window-anchored parts
/// — a joiner over a `W + H` segment past genesis reaches Ready at its top
/// and holds exactly the genesis-anchored node's state: every node's
/// balance, accumulated vote and seed, the vote engine (the late-node hold
/// included: the segment anchored at #12 ends at #35, the exit block of the
/// evidence #27's hold, DEC-346), the active value and the circulating
/// currency. Three anchors: #7 (the evidence's window `p − W = 7` in the
/// segment, the exact zone), #12 (the founder's `W + H` top at #35) and #24
/// (inside node #0's run: `d` below the anchor). By the top of a `W + H`
/// segment every node is vote-seeded (546): the canonical balance replay at
/// #16 or #32 lies in `[a, a + W − 1]`, which AC5's coverage requires at
/// `a + W`, and lists every node (`N ≤ K_max`); the vote seeds from `a + H`
/// on (DEC-177) are reached before the top.
#[test]
fn a_window_anchored_joiner_holds_the_genesis_anchored_state() {
    roomy(|| {
        let (_, blocks, _, _) = joiner_world();
        for a in [7, 12, CONFIG_RUN_P + 1] {
            let (joiner, founder) = join_at(&blocks, a);
            assert!(joiner.is_ready(), "a {a}");
            assert_eq!(head_of(&joiner), head_of(&founder), "a {a}");
            for node in 0..16 {
                assert_eq!(
                    (
                        joiner.node_info.balance_of(node),
                        joiner.vote_engine.accumulated_vote_of(node),
                        joiner.node_info.is_seeded(node),
                    ),
                    (
                        founder.node_info.balance_of(node),
                        founder.vote_engine.accumulated_vote_of(node),
                        founder.node_info.is_seeded(node),
                    ),
                    "a {a}, node {node}"
                );
            }
            assert!(
                joiner.vote_engine == founder.vote_engine,
                "a {a}: the votes"
            );
            assert_eq!(
                joiner.active_branch_value, founder.active_branch_value,
                "a {a}"
            );
            assert_eq!(
                joiner.circulating_currency, founder.circulating_currency,
                "a {a}"
            );
            assert_eq!(
                joiner.node_info.max_known_node_id(),
                founder.node_info.max_known_node_id()
            );
        }
    });
}

/// AC11, deferred-work 672 and 667 N20e — a real window-anchored FR3 pass
/// judges node #0's evidence `e` (#27, `p` = 23) by Story 6.7's D5 zones:
/// - anchored at #7 its window `p − W = 7` lies in the segment: the
///   evidence is judged in full — the aggregate is verified once, so every
///   signer's key was seeded at `p − 1`. N20e: the trusted fallback for a
///   signer without a seeded key (`judge_evidence`) is unreachable on a
///   segment AC5's coverage admits — the window condition puts `p` at or
///   above `a + W`, where coverage has found every registered node seeded,
///   and a later registration seeds its node — so on a valid segment no
///   fixture reaches it (DEC-393); its removal is a DEC-511 decision item,
///   not made here;
/// - anchored at #12 the window lies below the anchor: trusted, never
///   verified;
/// - anchored at #24, inside the run (`d` below the anchor): the run state
///   is unknown, so rules 1–4 are trusted below `run_unknown_below = a + H`
///   (the replays #24..=#26 pass), and the evidence is trusted too.
///
/// Every acceptance marks the evidence's signature checks final (bit 6).
#[test]
fn a_window_anchored_pass_judges_the_evidence_by_its_zones() {
    roomy(|| {
        let (_, blocks, _, e) = joiner_world();
        for (a, verified) in [(7, 1), (12, 0), (CONFIG_RUN_P + 1, 0)] {
            let top = (a + TEST_W + TEST_H - 1) as usize;
            let before = counted(&AGGREGATE_VERIFICATIONS);
            let joiner = join_over(5, &blocks[a as usize..=top]);
            assert_eq!(
                counted(&AGGREGATE_VERIFICATIONS) - before,
                verified,
                "a {a}"
            );
            assert!(joiner.is_ready(), "a {a}");
            let (status, active, accepted, _) = entry_of(&joiner, &e).expect("held");
            assert!(status == BlockStatus::Active && active, "a {a}");
            assert!(accepted, "a {a}: bit 6");
        }
    });
}
