//! `lifecycle.rs` — FR1–FR8, FR54, FR59.
//!
//! Owns the [`LifecyclePhase`] enum and the legal-transition rules for the
//! Collecting → Processing → Ready state machine. The 1-byte `lifecycle_phase`
//! field itself lives directly on `Blockchain` (architecture Decisions-log
//! row 12: a single field does not justify a separate state struct); this
//! module owns the *type* and the [`is_legal_transition`] predicate that the
//! guarded mutator `Blockchain::set_lifecycle_phase` enforces.
//!
//! Story 5.1 delivers the state machine, the init paths, and the
//! collecting-state not-ready gating. The dominant-chain acquisition (5.2),
//! processing-pass reconstruction (5.3), full-chain validation (5.4), atomic
//! recovery (5.5), chain-config commitment (5.9), and restart-equivalence
//! (5.10) drivers that *cause* the runtime transitions follow in later Epic-5
//! stories. (The commitment and restart story numbers shifted when the
//! configuration stories 5.6–5.8 were inserted; 5.6 is `moonblokz-vm`.) See
//! architecture §4.2.
//!
//! ## Not-ready gating contract (FR1)
//!
//! While the node is not [`LifecyclePhase::Ready`], every Ready-state-only behavior
//! returns a uniform not-ready indication, consulting the single
//! `Blockchain::is_ready()` gate. All follow one shape: read-only queries
//! return `Result<T, E>` with an `E::NotReady` arm (a `Result`, **not**
//! `Option`, so not-ready is distinct from a domain "absent" case — e.g.
//! `NotReady` ≠ `UnknownNode` ≠ zero balance); state-changing entry points
//! return `CallResult<Outcome>` with an `Outcome::NotReady` variant. Each
//! surface's *ready-state body* is built by its owning epic; Story 5.1 builds
//! only the gate. The gated surfaces + owning epic:
//! - transaction intake `receive_transaction` (FR14/FR10) — Epic 7;
//! - local transaction creation `submit_local_transaction` (FR55) — Epic 10;
//! - value/balance query `query_balance` + address-UTXO query (FR41) — Epic 10;
//! - block-retrieval `query_block_by_hash`/`query_block_by_sequence` (FR42) — Epic 10;
//! - transaction-state query (FR40), top-mempool-items exchange (FR43) — Epic 10:
//!   gated with the same `Result`/`NotReady` pattern by the owning epic, which
//!   also defines the method's ready-state return type (`TransactionState`, the
//!   mempool iterator). Introducing those types is part of the owning epic's
//!   body, so their gate lands with it.
//!
//! FR44 creator-role determination is **not** a public query — it is an Epic-8
//! internal input to FR45 block creation (phase-gated inside the FR46 deadline
//! registry, `api/schedule.rs`); any
//! external visibility is feature-gated introspection (architecture §3.5),
//! never a public API method.
//!
//! Not gated as public-method stubs: mempool replenishment (FR46) is gated
//! inside the FR46 deadline registry (its deadline is simply not scheduled
//! outside Ready, Story 8.4), and support emission (FR12) inside Epic 6. Block intake
//! (FR9 Tier 1 / FR10 / FR16) and outbound parent-recovery (FR19) stay
//! **active** in collecting per FR1.

/// Authoritative-interpretation lifecycle phase (FR1–FR4).
///
/// - `Collecting`: empty chain or accumulating tree; Ready-state-only surfaces
///   return not-ready (FR1). Block intake + FR19 parent-recovery stay active.
/// - `Processing`: full-chain reconstruction in progress (FR3).
/// - `Ready`: validated active chain; full intake/query surface available
///   (FR4, FR9 fully active).
///
/// Represented as a bare 1-byte field on `Blockchain` (architecture
/// Decisions-log row 12). `PartialEq`/`Eq` back the gate checks and the
/// transition assertions; deliberately no `Copy`/`Clone` (binary-size
/// discipline — the value is matched/compared by reference, never duplicated),
/// `Debug` only under test.
#[cfg_attr(test, derive(Debug))]
#[derive(PartialEq, Eq)]
pub enum LifecyclePhase {
    Collecting,
    Processing,
    Ready,
}

/// Legal lifecycle transitions (FR1/FR4). The only runtime edges are
/// `Collecting → Processing` (FR2 stopping condition met, Story 5.2),
/// `Processing → Ready` (FR6 validation passed, FR4, Story 5.4),
/// `Processing → Collecting` (FR5 atomic recovery, Story 5.5), and
/// `Ready → Collecting` (a chain switch whose restore failed re-enters
/// collecting, FR23, DEC-205). There is **no** direct `Collecting → Ready`
/// edge, no `Ready → Processing` edge, and no self-loop.
///
/// Genesis (`Blockchain::process_genesis`) establishes the *initial* phase
/// `Ready` directly at bootstrap — that is initialization, not a runtime
/// transition, so it does not route through this predicate (architecture
/// §3.6). Join/restart pass through `Collecting`.
// Consumed by `Blockchain::set_lifecycle_phase`, whose first runtime caller is the
// Story 5.2 FR2 dominant-chain acquisition hook (`Collecting → Processing`); the
// `Processing → Ready` / `Processing → Collecting` drivers land in Stories 5.4/5.5.
pub(crate) fn is_legal_transition(from: &LifecyclePhase, to: &LifecyclePhase) -> bool {
    matches!(
        (from, to),
        (LifecyclePhase::Collecting, LifecyclePhase::Processing)
            | (LifecyclePhase::Processing, LifecyclePhase::Ready)
            | (LifecyclePhase::Processing, LifecyclePhase::Collecting)
            | (LifecyclePhase::Ready, LifecyclePhase::Collecting)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legal_edges_accepted() {
        assert!(is_legal_transition(
            &LifecyclePhase::Collecting,
            &LifecyclePhase::Processing
        ));
        assert!(is_legal_transition(
            &LifecyclePhase::Processing,
            &LifecyclePhase::Ready
        ));
        assert!(is_legal_transition(
            &LifecyclePhase::Processing,
            &LifecyclePhase::Collecting
        ));
        // A chain switch whose restore failed (FR23, DEC-205).
        assert!(is_legal_transition(
            &LifecyclePhase::Ready,
            &LifecyclePhase::Collecting
        ));
    }

    #[test]
    fn illegal_edges_rejected() {
        // No direct Collecting -> Ready edge (the whole point of FR1/FR4).
        assert!(!is_legal_transition(
            &LifecyclePhase::Collecting,
            &LifecyclePhase::Ready
        ));
        // Ready leaves only to Collecting (DEC-205), never to Processing.
        assert!(!is_legal_transition(
            &LifecyclePhase::Ready,
            &LifecyclePhase::Processing
        ));
        // No self-loops.
        assert!(!is_legal_transition(
            &LifecyclePhase::Collecting,
            &LifecyclePhase::Collecting
        ));
        assert!(!is_legal_transition(
            &LifecyclePhase::Processing,
            &LifecyclePhase::Processing
        ));
        assert!(!is_legal_transition(
            &LifecyclePhase::Ready,
            &LifecyclePhase::Ready
        ));
    }
}
