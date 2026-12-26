#![no_std]

//! # moonblokz-blockchain
//!
//! Authoritative MoonBlokz blockchain interpretation crate (`no_std`, no-alloc,
//! embassy-free). The public surface is the [`api`] module; every other
//! internal module is crate-private (FR66, AC5). The chain-configuration seam
//! is `moonblokz_configuration::ChainConfigTrait` — this crate is generic over
//! it and never depends on a concrete configuration implementation (FR56).
//!
//! ## Replay determinism (FR62 / FR63 precondition)
//!
//! The module performs **no internal wall-clock reads and no internal entropy
//! source**. Callers supply one `node_seed: [u8; 32]` at construction, from
//! which every sub-seed derives (AR11, DEC-377; a production seed is the
//! board's, supplied through the node runtime), and `now: u64` to every
//! time-dependent state-changing method (the one-shot `process_genesis`
//! bootstrap needs none). Identical construction inputs + identical event sequence yield
//! identical state and outcomes across runs and across nodes (when seeded
//! identically) — the seam every later replay/simulator story (Epic 11)
//! builds on.

// The AC9 test seams use `std::thread_local!` (Story 6.4); production stays
// `no_std`.
#[cfg(test)]
extern crate std;

pub mod api;

// Internal modules — crate-private; never `pub mod` (FR66 boundary).
pub(crate) mod approval;
pub(crate) mod available_utxo;
pub(crate) mod blocks;
pub(crate) mod branch_value;
pub(crate) mod chain_heads;
pub(crate) mod creator;
pub(crate) mod intake;
pub(crate) mod lifecycle;
pub(crate) mod logging;
pub(crate) mod node_info;
pub(crate) mod prng;
pub(crate) mod reconciliation;
pub(crate) mod snake_chain;
pub(crate) mod staged_validation;
pub(crate) mod uninit;
pub(crate) mod why;

pub use api::{
    AddressUtxo, BalanceQueryError, BlockQueryError, Blockchain, CallResult, GenesisBlocks,
    GenesisRejectReason, HeldReason, InitOutcome, LifecyclePhase, LocalRejectReason,
    LocalTransactionOutcome, NextCall, NodeBalance, ParentRecoveryRequest,
    REPLENISHMENT_SNAPSHOT_MAX, ReceiveBlockOutcome, ReceiveSupportOutcome,
    ReceiveTransactionOutcome, RejectReason, ReplenishmentRequestOutcome, RestartRejectReason,
    StoredBlock, TickOutcome, TransactionState, TxStateQueryError, UtxoQueryError,
};
pub use approval::{SupportMessage, SupportView};

/// A test's 32-byte construction seed from a number (the tests' seeds predate
/// DEC-377's 32-byte seed).
#[cfg(test)]
pub(crate) fn test_seed(n: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&n.to_le_bytes());
    seed
}

#[cfg(test)]
mod tests {
    #[test]
    fn module_skeleton_compiles() {}
}
