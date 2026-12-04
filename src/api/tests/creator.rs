//! Story 8.2: the admission rule (`creator.rs` `admitted`) on a real chain.

use super::*;
use crate::creator::admitted;

/// AC5 (F6) — an id above the registered-node watermark `w` ranks behind
/// every registered node: on Story 6.4's chain (`w = 5`; nodes 2, 3 and 4
/// hold vote 0) every registered node is admitted at `k = w`, the first id
/// above the watermark is not, and it is admitted only at `k = w + 1`, behind
/// the zero-vote registered nodes too.
#[test]
fn an_unregistered_id_is_admitted_only_behind_every_registered_node() {
    let (g, _, _) = support_chain(3);
    let engine = &g.vote_engine;
    let w = g.node_info.max_known_node_id();
    assert_eq!(w, 5, "precondition: nodes 0..=5 registered");
    for n in [2, 3, 4] {
        assert_eq!(engine.accumulated_vote_of(n), 0, "precondition: node {n}");
    }
    for n in 0..=w {
        assert!(admitted(engine, n, w), "node {n} at k = w");
    }
    assert!(!admitted(engine, w + 1, w), "w + 1 at k = w");
    assert!(admitted(engine, w + 1, w + 1), "w + 1 at k = w + 1");
    assert!(!admitted(engine, w + 2, w + 1), "w + 2 at k = w + 1");
    // The zero-vote registered nodes rank ahead of it at every step.
    for k in 0..=w {
        assert!(!admitted(engine, w + 1, k), "w + 1 at k = {k}");
    }
}
