//! `blocks.rs` — FR18.
//!
//! Owns the bounded `BlockTable<MAX_BLOCKS, AVAILABLE_UTXO_BYTES>` (31.2 KB at
//! the default `MAX_BLOCKS = 600` and the production 4-byte bitfield, DEC-318) — every retained block with its ancestry metadata,
//! the single authoritative `(sequence, block_hash)` duplicate-detection
//! index, and the co-located ADR-016 available-UTXO bitfields.
//!
//! Story 4.1 scope: the data layer only — `BlockEntry` layout, duplicate
//! detection, ancestry recovery, and bounded full-retention. The FR9 status
//! enum and transition map are Story 4.2's deliverable: `flags` reserves the
//! bits (see below) but this module does not interpret or validate status
//! transitions. `chain_heads.rs` (Story 4.4) owns tip-tracking, eviction,
//! and the chain-head arrival-timestamp retention FR18 requires (see the
//! note on that below); `BlockTable::insert` never evicts or overwrites a
//! non-empty slot — a full table is a terminal [`BlockTableError::Full`].
//!
//! **Ancestry identity is immutable once inserted — only deleted and
//! replaced.** `BlockTable` deliberately exposes no general `get_mut`/
//! update-by-index method (2026-07-04 design decision): a block's `hash`,
//! `sequence`, and (once resolved) `parent_ref` never change under it, so
//! any identity change goes through delete-then-`insert`, not an in-place
//! field write. **Narrow, invariant-preserving exceptions exist for
//! *non-identity* metadata**, each a distinct method (never a raw `get_mut`):
//! `adjust_head_ref_count` / `resolve_parent_ref` (FR19 structural
//! bookkeeping, Story 4.4), and — added in Story 5.4 — the FR6/FR4 value
//! setters `set_status` / `set_on_active_chain` / `set_utxo_available`. The
//! last three are **bidirectional and value-based on purpose**: the FR3 Ready
//! transition promotes `Stored→Active` + `on_active_chain=true`, and the FR6
//! pass sets a UTXO output's bit on derivation and clears it on the spend,
//! while the FR5 recovery (Story 5.5) and the FR23 chain-switch (Epic 6)
//! reverse the very same fields — so a one-way `promote`/`flip` API would be
//! wrong; both directions reuse one setter.
//! The block's `hash`/`sequence` stay immutable throughout; `parent_ref` is
//! only ever resolved (`NONE_REF → idx`) or, since Story 9.1's snake-chain
//! tail release, unlinked (`idx → NONE_REF`) — never re-pointed to another
//! block (`set_parent_ref`).
//! `BlockTable`'s first deletion path lands in Story 4.4 alongside
//! `chain_heads.rs`'s eviction (FR19 chain_heads-eviction).
//!
//! **Chain-head arrival timestamp deferred to Story 4.4.** FR18 requires
//! retaining the local wall-clock arrival timestamp "at least for every
//! chain head block" and permits (but does not require) retaining it "for
//! every block... if its storage budget allows." Story 4.1 initially added
//! an `arrival_timestamp: u64` to every `BlockEntry`, but that widens each
//! entry from 76 B to 88 B padded — at `MAX_BLOCKS = 600` that is +7.2 KB,
//! which is immaterial against the Schnorr backend's ~67-77 KB SRAM margin
//! (architecture §7.3) but eats meaningfully into the BLS backend's already
//! tight ~7-17 KB margin. `chain_heads.rs`'s `ChainHeadEntry` (Story 4.4,
//! architecture §6.3) is a 40-entry table, not 600 — adding the same field
//! there costs ~320 B, not ~7.2 KB. Since FR18's actual minimum is
//! head-scoped, not per-block, Story 4.1 does not add the field at all;
//! Story 4.4 adds it to `ChainHeadEntry` instead.

use crate::staged_validation::BlockStatus;
use moonblokz_chain_types::{BlockView, PAYLOAD_TYPE_TWIN_FACT, TwinFactView};

/// Sentinel value for an unresolved parent reference and for an empty
/// slot's `sequence` (architecture §6.2). `pub(crate)` so the admission path
/// (`api::Blockchain::tier1_admit`) can insert a block with an as-yet-
/// unresolved parent (parent linking / recovery is Story 4.4).
pub(crate) const NONE_REF: u32 = u32::MAX;

/// `flags` bit assignment: bit 0 is `is_on_active_chain` (Story 4.1); bits 1-2
/// carry the FR9 `BlockStatus` (Story 4.2, see [`crate::staged_validation::BlockStatus`]);
/// bits 3-4 carry the block's `payload_type` (Story 5.4 review, see
/// [`FLAG_PAYLOAD_TYPE_MASK`]); bit 5 marks a verified creator signature
/// ([`FLAG_SIGNATURE_VERIFIED`]); bit 6 marks the block's Tier-3 signature
/// checks final ([`FLAG_SIGNATURES_ACCEPTED`]); bit 7 is the payload type's
/// high bit ([`FLAG_PAYLOAD_TYPE_HIGH`]).
const FLAG_ON_ACTIVE_CHAIN: u8 = 0b0000_0001;

/// FR9 status bits (bits 1-2 of `flags`). Story 4.1 reserved these; Story 4.2
/// gives them meaning. Encoding: `Stored = 0b00`, `Connected = 0b01`,
/// `Active = 0b10` (`0b11` unused). Default `flags == 0` therefore decodes to
/// `Stored`, which is exactly the collecting-state default (FR9 / AC4) — no
/// change to `new()` / `new_empty()` is needed. `is_on_active_chain` (bit 0)
/// and the `Active` status (bits 1-2) are deliberately distinct: bit 0 is
/// tree-membership on the active-chain path (FR18/FR19 ancestry), the status
/// is the FR9 validation tier. Never conflate them.
const FLAG_STATUS_SHIFT: u8 = 1;
const FLAG_STATUS_MASK: u8 = 0b0000_0110;

/// Block `payload_type` cached in `flags` bits 3-4 (Story 5.4 review): the four
/// payload types (`transaction = 1`, `balance = 2`, `chain-config = 3`,
/// `approval = 4`) are stored as `payload_type - 1` (a 2-bit `0..=3` code) so the
/// processing-pass backward mark can locate the earliest balance block — the FR3
/// existence-floor seed source (`max_known_node_id` at the window tail) — without
/// a storage read per block. Costs no extra memory (reuses free flag bits).
/// Default `flags == 0` decodes to code 0 ⇒ `transaction`; the admission path
/// stamps the true type via [`BlockEntry::set_payload`] before insertion, so
/// only an explicitly-stamped entry is authoritative (unstamped test entries read
/// as `transaction`, which the balance-only floor scan simply skips).
///
/// Story 6.13 (DEC-278): type 5, the twin fact block, needs a third bit, the
/// last free one, bit 7, as the field's high bit: `type − 1` is bits 3–4 (low)
/// plus bit 7 (high). No flag bit is left free.
const FLAG_PAYLOAD_TYPE_SHIFT: u8 = 3;
const FLAG_PAYLOAD_TYPE_MASK: u8 = 0b0001_1000;
const FLAG_PAYLOAD_TYPE_HIGH: u8 = 0b1000_0000;

/// Bit 5 of `flags` (Story 6.2 D6, DEC-157): the block's creator signature
/// verified against the key derived along the block's own ancestry, so the
/// per-block step never verifies it again (a chain-switch replay or restore,
/// the continuation). A block's ancestry never changes, so the verdict holds
/// for the block's lifetime. RAM-only: a new entry starts with `flags == 0`;
/// the FR3 pass sets it again, with bit 6, for a block whose storage slot
/// carries the signatures-accepted flag (DEC-420).
const FLAG_SIGNATURE_VERIFIED: u8 = 0b0010_0000;

/// Bit 6 of `flags` (Story 6.7 D2): the block's Tier-3 signature checks are
/// final for this node — every transaction signature and the approval
/// evidence check (whose cost is its aggregate signature); Epic 7's UTXO input
/// signatures join it. Set at the block's commit after a successful per-block
/// step, including checks the FR3 pass accepted on trust, so a chain-switch
/// restore or a later walk never judges them again. It implies bit 5: the one
/// marker, [`BlockTable::mark_signatures_accepted`], sets both. Bit 5 stays
/// separate because Tier 1 and the switch prepass verify a creator signature
/// before any Tier-3 check is possible. The verdicts rest on the block's own
/// ancestry, which never changes. Every FR3 pass clears it first, so a pass
/// judges each block itself (a block trusted by one pass's anchor may be exact
/// under the next one's) — except a block whose storage slot carries the
/// signatures-accepted flag: the pass marks it again at its read (DEC-420,
/// DEC-428). That flag is written only with the block, only for a Ready direct
/// extension judged valid and for genesis; this bit is never persisted.
const FLAG_SIGNATURES_ACCEPTED: u8 = 0b0100_0000;

/// Per-block ancestry and status metadata (FR18).
///
/// Fields are private; module-local code (including tests) uses direct
/// field access rather than an accessor surface, keeping the embedded API
/// surface small — the same discipline `moonblokz-mempool`'s `IndexEntry`
/// follows.
///
/// `AVAILABLE_UTXO_BYTES` sizes the ADR-016 available-UTXO bitfield: bit *i*
/// is 1 exactly when the block's *i*-th UTXO output exists and is unspent on
/// the current derived chain (DEC-132). It is the build's const generic in
/// bytes (DEC-318; 4 in the RP2040 profiles, 32 outputs), so the array is sized
/// by it directly and only the bit count `AVAILABLE_UTXO_BYTES · 8` is computed
/// — as a value, `Blockchain::UTXO_BITFIELD_WIDTH`, which is both the capacity
/// stated to the configuration module and the Tier-1 cap on a block's UTXO
/// outputs before the durable lock (Story 6.11).
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct BlockEntry<const AVAILABLE_UTXO_BYTES: usize> {
    hash: [u8; 32],
    parent_ref: u32,
    sequence: u32,
    available_utxo: [u8; AVAILABLE_UTXO_BYTES],
    head_ref_count: u8,
    flags: u8,
    /// The block's exact serialized length in bytes, recorded at intake (Story
    /// 5.4). Durable backends store blocks in fixed-size slots and read them back
    /// zero-padded to the slot size (`MemoryBackend`), so a read-back block is not
    /// byte-identical to the block that was signed; the FR6 byte-exact checks
    /// (block-creator signature, chain-config content-identity) trim the read-back
    /// bytes to this length first. `0` for entries constructed directly in tests
    /// that never round-trip through storage. A `u32` on every block-size tier
    /// (DEC-224): `size_of::<BlockEntry<B>>()` is `48 + B` rounded up to 4 —
    /// 52 B at the production 4-byte bitfield (DEC-318).
    len: u32,
    /// The low 16 bits of the equivocator `c` a twin fact block names (FR72,
    /// Story 6.13 D6 (d), DEC-280), stamped where the block is in hand; 0 for
    /// every other type. A filter, not the id: node ids are `u32`, so a match
    /// is confirmed by reading the block wherever ids can exceed 16 bits
    /// (`MAX_NODES > 65 536`). It fills the entry's 2 B of tail padding, so it
    /// adds nothing to the entry's size. RAM-only: the restart rebuild re-stamps it.
    equivocator: u16,
}

// `new`/`is_on_active_chain`/`set_on_active_chain` are consumed starting
// with Story 4.2/4.3 (Story 4.1's own tests exercise them, but `cargo test`
// dead-code analysis runs against the non-test build too).
#[allow(dead_code)]
impl<const AVAILABLE_UTXO_BYTES: usize> BlockEntry<AVAILABLE_UTXO_BYTES> {
    /// An empty slot: `sequence == NONE_REF` is the sentinel `BlockTable`
    /// scans for.
    const fn new_empty() -> Self {
        Self {
            hash: [0; 32],
            parent_ref: NONE_REF,
            sequence: NONE_REF,
            available_utxo: [0; AVAILABLE_UTXO_BYTES],
            head_ref_count: 0,
            flags: 0,
            len: 0,
            equivocator: 0,
        }
    }

    /// Constructs an occupied entry. `parent_ref == NONE_REF` means no
    /// resolved parent (e.g. genesis, or an as-yet-unrecovered ancestor). `len`
    /// defaults to 0; the admission path stamps the block's true serialized
    /// length via [`Self::set_len`] before insertion (Story 5.4).
    pub(crate) fn new(hash: [u8; 32], parent_ref: u32, sequence: u32) -> Self {
        Self {
            hash,
            parent_ref,
            sequence,
            available_utxo: [0; AVAILABLE_UTXO_BYTES],
            head_ref_count: 0,
            flags: 0,
            len: 0,
            equivocator: 0,
        }
    }

    /// The block's exact serialized length recorded at intake (Story 5.4), or 0
    /// if never stamped (test entries that do not round-trip through storage).
    pub(crate) fn len(&self) -> u32 {
        self.len
    }

    /// Stamps the block's exact serialized length onto a `BlockEntry` value
    /// **before** it is inserted (Story 5.4 — the byte-exact FR6 checks trim a
    /// zero-padded read-back block to this length).
    pub(crate) fn set_len(&mut self, len: u32) {
        self.len = len;
    }

    fn is_empty_slot(&self) -> bool {
        self.sequence == NONE_REF
    }

    /// Stamps the block's `payload_type` (1..=5) into `flags` bits 3-4 and 7
    /// **before** insertion (Story 5.4 review, Story 6.13), stored as
    /// `payload_type - 1`. A value outside 1..=5 is masked to the 3-bit field
    /// (it wraps, it is not clamped); the admission path only ever passes a
    /// Tier-1-validated type. See
    /// [`FLAG_PAYLOAD_TYPE_MASK`].
    pub(crate) fn set_payload_type(&mut self, payload_type: u8) {
        let code = payload_type.wrapping_sub(1) & 0b111;
        self.flags = (self.flags & !(FLAG_PAYLOAD_TYPE_MASK | FLAG_PAYLOAD_TYPE_HIGH))
            | (((code & 0b11) << FLAG_PAYLOAD_TYPE_SHIFT) & FLAG_PAYLOAD_TYPE_MASK)
            | if code & 0b100 != 0 {
                FLAG_PAYLOAD_TYPE_HIGH
            } else {
                0
            };
    }

    /// Stamps everything the entry caches from the block's bytes: the payload
    /// type and, for a twin fact block, its equivocator (DEC-280).
    pub(crate) fn set_payload(&mut self, view: &BlockView<'_>) {
        self.set_payload_type(view.payload_type());
        self.equivocator = if view.payload_type() == PAYLOAD_TYPE_TWIN_FACT {
            TwinFactView::from_payload(view.payload()).map_or(0, |proof| proof.creator() as u16)
        } else {
            0
        };
    }

    /// The cached `payload_type` (1..=5) from `flags` bits 3-4 and 7. An
    /// unstamped entry (default `flags == 0`) reads as `1` (transaction).
    pub(crate) fn payload_type(&self) -> u8 {
        let high = if self.flags & FLAG_PAYLOAD_TYPE_HIGH != 0 {
            0b100
        } else {
            0
        };
        (((self.flags & FLAG_PAYLOAD_TYPE_MASK) >> FLAG_PAYLOAD_TYPE_SHIFT) | high) + 1
    }

    /// The low 16 bits of the equivocator a twin fact block names (DEC-280);
    /// `None` for any other block. A match is a candidate, exact only while
    /// node ids fit 16 bits.
    pub(crate) fn equivocator_filter(&self) -> Option<u16> {
        (self.payload_type() == PAYLOAD_TYPE_TWIN_FACT).then_some(self.equivocator)
    }

    pub(crate) fn is_on_active_chain(&self) -> bool {
        self.flags & FLAG_ON_ACTIVE_CHAIN != 0
    }

    /// See [`FLAG_SIGNATURE_VERIFIED`].
    pub(crate) fn is_signature_verified(&self) -> bool {
        self.flags & FLAG_SIGNATURE_VERIFIED != 0
    }

    /// See [`FLAG_SIGNATURES_ACCEPTED`].
    pub(crate) fn is_signatures_accepted(&self) -> bool {
        self.flags & FLAG_SIGNATURES_ACCEPTED != 0
    }

    /// Marks a not-yet-inserted entry's creator signature verified (the
    /// ready-state intake check, FR9 Tier 1). One-way: nothing unverifies a
    /// block. See [`FLAG_SIGNATURE_VERIFIED`].
    pub(crate) fn set_signature_verified(&mut self) {
        self.flags |= FLAG_SIGNATURE_VERIFIED;
    }

    pub(crate) fn set_on_active_chain(&mut self, value: bool) {
        if value {
            self.flags |= FLAG_ON_ACTIVE_CHAIN;
        } else {
            self.flags &= !FLAG_ON_ACTIVE_CHAIN;
        }
    }

    /// Canonical block identity (FR11 key). Read by `chain_heads.rs` (Story 4.4)
    /// for tip tie-breaks (`head_block_id`) and event (ii) parent matching.
    pub(crate) fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// Block sequence. Read by `chain_heads.rs` for the FR19/FR63 `head_sequence`
    /// tie-break (architecture §6.3: no cached `head_sequence` — derived here).
    pub(crate) fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Resolved parent index into `blocks`, or [`NONE_REF`] if unresolved
    /// (genesis, or an as-yet-unrecovered ancestor). Read by the FR19
    /// ancestry/eviction back-walks.
    pub(crate) fn parent_ref(&self) -> u32 {
        self.parent_ref
    }

    /// FR19 shared-ancestry reference count: the number of distinct child-edges
    /// of this block that lead toward a `chain_heads` entry — a tip counts its
    /// own edge — i.e. the block's out-degree toward heads (PRD FR19, ratified
    /// 2026-07-12; *not* a path-count of "how many heads' ancestry passes
    /// through this block", which the eviction back-walk cannot use — see the
    /// `chain_heads` module doc).
    pub(crate) fn head_ref_count(&self) -> u8 {
        self.head_ref_count
    }

    /// Stamps the FR19 `head_ref_count` onto a `BlockEntry` value **before** it
    /// is inserted (event (i) — a new block's initial count, typically 1).
    /// In-place adjustment of an already-inserted block goes through
    /// [`BlockTable::adjust_head_ref_count`].
    pub(crate) fn set_head_ref_count(&mut self, count: u8) {
        self.head_ref_count = count;
    }

    /// FR9 stored status (bits 1-2 of `flags`). A brand-new entry decodes to
    /// [`BlockStatus::Stored`] (the collecting-state default, AC4).
    pub(crate) fn status(&self) -> BlockStatus {
        match (self.flags & FLAG_STATUS_MASK) >> FLAG_STATUS_SHIFT {
            0b01 => BlockStatus::Connected,
            0b10 => BlockStatus::Active,
            // 0b00 (Stored) and the unused 0b11 both decode to Stored — the
            // module never writes 0b11, and treating a stray bit pattern as
            // the least-promoted status fails safe.
            _ => BlockStatus::Stored,
        }
    }

    /// Writes the FR9 status into bits 1-2 without disturbing bit 0
    /// (`is_on_active_chain`) or the unused high bits.
    ///
    /// Stamps the status onto a `BlockEntry` value; an inserted entry changes
    /// status through the narrow [`BlockTable::set_status`] (no `get_mut`),
    /// which the promotion drivers and the FR23 chain switch use.
    pub(crate) fn set_status(&mut self, status: BlockStatus) {
        let bits: u8 = match status {
            BlockStatus::Stored => 0b00,
            BlockStatus::Connected => 0b01,
            BlockStatus::Active => 0b10,
        };
        self.flags =
            (self.flags & !FLAG_STATUS_MASK) | ((bits << FLAG_STATUS_SHIFT) & FLAG_STATUS_MASK);
    }

    /// ADR-016 available-UTXO bit read (`bit` = 0-based position in this
    /// block's UTXO-output stream). An out-of-range bit reads as `false` (not
    /// available) — a fail-safe so a malformed / oversized reference can never
    /// be treated as spendable.
    pub(crate) fn utxo_available(&self, bit: usize) -> bool {
        let byte = bit / 8;
        if byte >= AVAILABLE_UTXO_BYTES {
            return false;
        }
        self.available_utxo[byte] & (1u8 << (bit % 8)) != 0
    }

    /// Sets available-UTXO bit `bit` to `value` (ADR-016). Value-based and
    /// bidirectional: the FR6 forward pass sets it on deriving the output and
    /// clears it on the spend; a rollback reverses both. An out-of-range `bit`
    /// is ignored (the read side already fails safe).
    pub(crate) fn set_utxo_available(&mut self, bit: usize, value: bool) {
        let byte = bit / 8;
        if byte >= AVAILABLE_UTXO_BYTES {
            return;
        }
        let mask = 1u8 << (bit % 8);
        if value {
            self.available_utxo[byte] |= mask;
        } else {
            self.available_utxo[byte] &= !mask;
        }
    }
}

/// Errors from [`BlockTable::insert`]. Consumed starting with Story 4.3's
/// intake surface; Story 4.1's tests exercise it directly.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockTableError {
    /// No empty slot remains. Capacity-pressure eviction (FR19
    /// chain_heads-eviction) is Story 4.4's concern, not this table's.
    Full,
    /// `entry.sequence == NONE_REF` (`u32::MAX`) — the same sentinel value
    /// [`BlockEntry::is_empty_slot`] uses to mean "this slot is empty".
    /// Inserting such an entry would make an *occupied* slot indistinguishable
    /// from an empty one: `get`/`find` would treat it as absent (data
    /// becomes unreadable) and a later `insert` could silently overwrite it
    /// (data loss) — violating FR20's no-silent-collapse guarantee. FR53 keeps
    /// a real sequence from ever reaching `u32::MAX`: Tier 1 refuses such a
    /// block (`SequenceCeiling`), and [`BlockTable::insert_at`]'s callers
    /// exclude it; `insert` still checks it at runtime because it protects the
    /// table's empty-slot *representation*, not business logic.
    /// (FR11 de-duplication, by contrast, is now the caller's job — a
    /// debug-only assertion, not a runtime `BlockTableError`.)
    ReservedSequence,
}

/// Bounded block-tree (FR18) with the FR11 duplicate-detection index and
/// FR18/FR19 ancestry-walk support, over a fixed-capacity `MAX_BLOCKS`
/// array. `blocks[i] ⟷ storage_index = i` — no separate `storage_index`
/// field (architecture §6.2).
#[allow(dead_code)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct BlockTable<const MAX_BLOCKS: usize, const AVAILABLE_UTXO_BYTES: usize> {
    blocks: [BlockEntry<AVAILABLE_UTXO_BYTES>; MAX_BLOCKS],
}

// `find`/`insert`/`get`/`walks_to_active_chain` are consumed starting with
// Story 4.2/4.3/4.4; `init` is already called from `api/genesis.rs`.
// Story 4.1's tests exercise every method directly.
#[allow(dead_code)]
impl<const MAX_BLOCKS: usize, const AVAILABLE_UTXO_BYTES: usize>
    BlockTable<MAX_BLOCKS, AVAILABLE_UTXO_BYTES>
{
    /// Constructs the empty table in place, inside caller-provided storage,
    /// and hands back a `&mut` to it: each `BlockEntry` is written directly
    /// to its final address, one at a time, so no value the size of the
    /// whole `[BlockEntry; MAX_BLOCKS]` array (31.2 KB at the default
    /// `MAX_BLOCKS = 600` and 4-byte bitfields) ever exists anywhere in this function — and, as a
    /// side effect, no whole-table constant exists for the compiler to bake
    /// into flash either. This is the table's only constructor.
    ///
    /// **An earlier by-value `new()` existed**, backed by a compile-time
    /// `const EMPTY: Self = Self { blocks: [BlockEntry::new_empty(); MAX_BLOCKS] }`.
    /// It was removed once every caller was confirmed able to use this
    /// constructor instead — see [`crate::api::Blockchain::init`]'s doc
    /// comment for why returning `Self` by value can't be made stack-cheap
    /// no matter how it's assembled internally. The const-bake-vs-runtime-loop
    /// stack measurement that justified `EMPTY`'s design while it existed
    /// (111 KiB for a mutated-local loop vs. 66.6 KiB for the const
    /// bulk-copy, both still 11-18× the 6 KiB task stack budget) is preserved
    /// in Story 4.1's code-review discussion / `deferred-work.md` for
    /// reference; it no longer applies to any code path here.
    ///
    /// Safe to call: the `&mut MaybeUninit<Self>` guarantees a valid,
    /// exclusive destination, and the `&mut Self` is only handed out once
    /// every entry has been written. The by-value [`Self::new`] is the
    /// test-only executable specification this is checked against.
    pub(crate) fn init(slot: &mut core::mem::MaybeUninit<Self>) -> &mut Self {
        // SAFETY: `slot.as_mut_ptr()` is derived from a live `&mut
        // MaybeUninit<Self>`; taking the raw address of a field through it
        // neither reads nor creates a reference to uninitialized memory.
        let blocks_ptr = unsafe { &raw mut (*slot.as_mut_ptr()).blocks }
            .cast::<BlockEntry<AVAILABLE_UTXO_BYTES>>();
        for i in 0..MAX_BLOCKS {
            // SAFETY: `blocks_ptr` is derived from a live `&mut
            // MaybeUninit<Self>` and `i < MAX_BLOCKS`, so every write lands
            // inside the `blocks` array; nothing is read or dropped.
            unsafe {
                blocks_ptr.add(i).write(BlockEntry::new_empty());
            }
        }
        // SAFETY: all `MAX_BLOCKS` entries — the table's only field — were
        // written above.
        unsafe { slot.assume_init_mut() }
    }

    /// The by-value constructor, kept as the **executable specification** of
    /// [`Self::init`]: a struct literal the language forces to be exhaustive.
    /// Test-only — it materializes the whole table array by value, which
    /// is exactly what `init` exists to avoid on the embedded stack.
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self {
            blocks: [const { BlockEntry::new_empty() }; MAX_BLOCKS],
        }
    }

    /// FR11 single authoritative duplicate-detection index: a bounded
    /// linear scan over `blocks`. `MAX_BLOCKS` is small (600 default) and
    /// no_std/no-alloc rules out a `HashMap`; this mirrors the O(N) lookup
    /// pattern already used by `moonblokz-vote`'s `top_creator`/
    /// `creator_at_rank` and `moonblokz-mempool`'s `get_by_hash`/
    /// `contains`. Revisit only if profiling shows it matters.
    pub(crate) fn find(&self, sequence: u32, hash: &[u8; 32]) -> Option<u32> {
        self.blocks
            .iter()
            .enumerate()
            .find(|(_, entry)| {
                !entry.is_empty_slot() && entry.sequence == sequence && &entry.hash == hash
            })
            .map(|(idx, _)| idx as u32)
    }

    /// Inserts `entry` into the first empty slot. Never evicts or
    /// overwrites a non-empty slot (FR20 — full retention; no silent
    /// collapse of side branches). Convenience wrapper over
    /// [`Self::next_free_index`] + [`Self::insert_at`] for callers (mainly
    /// tests) that do not run the storage-first two-step; the admission path
    /// uses `next_free_index` + `insert_at` directly to avoid the second scan.
    pub(crate) fn insert(
        &mut self,
        entry: BlockEntry<AVAILABLE_UTXO_BYTES>,
    ) -> Result<u32, BlockTableError> {
        if entry.sequence == NONE_REF {
            return Err(BlockTableError::ReservedSequence);
        }
        match self.next_free_index() {
            Some(idx) => {
                self.insert_at(idx, entry);
                Ok(idx)
            }
            None => Err(BlockTableError::Full),
        }
    }

    /// Writes `entry` at a known-free `idx` (obtained from
    /// [`Self::next_free_index`]), skipping the free-slot re-scan `insert`
    /// performs. Used by the storage-first admission path, which has already
    /// peeked `idx` to persist the block there before mutating the tree.
    ///
    /// **The caller owns FR11 de-duplication.** The intake dispatcher's
    /// authoritative `(sequence, hash)` check runs before admission, so a
    /// duplicate reaching here is a caller bug — asserted in debug, not
    /// re-checked in release (embedded thrift: the public `receive_block`
    /// path establishes the not-a-duplicate invariant exactly once).
    ///
    /// **The caller also keeps `entry.sequence` at most `u32::MAX − 1`**
    /// (FR53, DEC-434), asserted in debug. Every production entry enters here,
    /// from three sites that each exclude `u32::MAX`: `tier1_admit` (after
    /// Tier 1's `SequenceCeiling`), genesis (sequences 0 and 1) and the
    /// restart rebuild (which skips `NONE_REF`). So no entry's `sequence + 1`
    /// overflows, and the code that relates a stored block to its child adds 1
    /// unchecked.
    pub(crate) fn insert_at(&mut self, idx: u32, entry: BlockEntry<AVAILABLE_UTXO_BYTES>) {
        debug_assert!(
            entry.sequence != NONE_REF,
            "insert_at: reserved sentinel sequence"
        );
        debug_assert!(
            self.find(entry.sequence, &entry.hash).is_none(),
            "insert_at: caller must FR11-dedup before admission"
        );
        let slot = &mut self.blocks[idx as usize];
        debug_assert!(slot.is_empty_slot(), "insert_at: target slot must be free");
        *slot = entry;
    }

    /// Test-only: overwrites the cached payload type of the entry at `idx`
    /// (Story 6.5: an approval entry on the active chain without building a
    /// valid evidence block).
    #[cfg(test)]
    pub(crate) fn stamp_payload_type(&mut self, idx: u32, payload_type: u8) {
        let entry = &mut self.blocks[idx as usize];
        assert!(
            !entry.is_empty_slot(),
            "stamp_payload_type: an occupied slot"
        );
        entry.set_payload_type(payload_type);
    }

    /// Returns the entry at `idx`, or `None` if `idx` is out of bounds or
    /// names an empty slot.
    pub(crate) fn get(&self, idx: u32) -> Option<&BlockEntry<AVAILABLE_UTXO_BYTES>> {
        self.blocks
            .get(idx as usize)
            .filter(|entry| !entry.is_empty_slot())
    }

    /// FR18/FR19 ancestry recovery: walks `parent_ref` from `start_idx`
    /// until an entry with `is_on_active_chain() == true` is found
    /// (`true`), or the walk cannot continue — an unresolved parent
    /// (`NONE_REF`), an out-of-bounds/empty slot, or the bounded step
    /// count is exhausted (`false`).
    ///
    /// Bounded by `MAX_BLOCKS` iterations, which is sufficient for two
    /// distinct reasons, not one: (1) a **well-formed** parent chain cannot
    /// visit more than `MAX_BLOCKS` distinct entries, because the table
    /// structurally cannot hold more than that many at once — this holds
    /// regardless of how `MAX_BLOCKS` relates to the active-chain window `W`
    /// (the AC's "bounded by the snake_chain window" language), so this bound is
    /// never tighter than correctness requires. (2) a **malformed/cyclic**
    /// `parent_ref` chain (e.g. a self-loop or a small cycle) revisits the
    /// same few entries repeatedly; `MAX_BLOCKS` iterations is at least one
    /// full lap around any cycle it could contain (a cycle's length can't
    /// exceed the table size either), so the loop is guaranteed to have
    /// already returned `true`/`false` by then rather than spinning forever
    /// — this is why the loop is safe against untrusted/malformed ancestry
    /// data, not merely "coincidentally" bounded. `blocks.rs` does not have
    /// access to `W` — it is chain configuration, read through the handle
    /// `Blockchain` holds, not `BlockTable` — so `MAX_BLOCKS` is used directly
    /// rather than threading the tighter window bound through.
    pub(crate) fn walks_to_active_chain(&self, start_idx: u32) -> bool {
        let mut current = start_idx;
        for _ in 0..MAX_BLOCKS {
            let Some(entry) = self.get(current) else {
                return false;
            };
            if entry.is_on_active_chain() {
                return true;
            }
            if entry.parent_ref == NONE_REF {
                return false;
            }
            current = entry.parent_ref;
        }
        false
    }

    /// Index of the first empty slot, or `None` if the table is full.
    ///
    /// Story 4.2's admission path uses this to write durable storage
    /// *before* mutating the tree: it persists the block at the slot
    /// [`Self::insert`] is about to choose, so a storage-save failure leaves
    /// the tree untouched (no leaked slot, which matters because there is no
    /// deletion path until Story 4.4). Because the module is single-threaded
    /// and nothing mutates the table between the two calls, `next_free_index`
    /// and the subsequent `insert` agree on the same slot.
    pub(crate) fn next_free_index(&self) -> Option<u32> {
        self.blocks
            .iter()
            .enumerate()
            .find(|(_, slot)| slot.is_empty_slot())
            .map(|(idx, _)| idx as u32)
    }

    /// Number of occupied slots. Used by the AC7 footprint invariant test;
    /// the `MAX_BLOCKS` ceiling is already structural (array-bounded), so
    /// this exists to catch a leaked slot (never freed) rather than an
    /// out-of-bounds write.
    pub(crate) fn len(&self) -> usize {
        self.blocks
            .iter()
            .filter(|entry| !entry.is_empty_slot())
            .count()
    }

    // -- Story 4.4 (FR19) chain_heads support: parent resolution, structural
    //    ref-count mutation, and the table's first deletion path. ------------

    /// FR19 event (i) parent resolution. A block's parent has a *known*
    /// sequence — `child_sequence − 1` — and a known hash (`previous_hash`), so
    /// this reuses the `(sequence, hash)` index without needing a
    /// find-by-hash-alone. Returns `None` for `child_sequence == 0` (genesis has
    /// no parent) or when the parent is not (yet) in the tree.
    pub(crate) fn find_parent(&self, previous_hash: &[u8; 32], child_sequence: u32) -> Option<u32> {
        let parent_sequence = child_sequence.checked_sub(1)?;
        self.find(parent_sequence, previous_hash)
    }

    /// FR19 shared-ancestry reference count of the block at `idx`, or `None` for
    /// an empty/out-of-bounds slot. Read by `chain_heads.rs` assertions + the
    /// eviction walk's post-conditions.
    pub(crate) fn head_ref_count(&self, idx: u32) -> Option<u8> {
        self.get(idx).map(|entry| entry.head_ref_count())
    }

    /// FR19 structural `head_ref_count` mutation on an **already-inserted**
    /// block (event (ii) back-walk increment; eviction back-walk decrement).
    /// Returns the new count, or `None` for an empty/out-of-bounds slot.
    ///
    /// **This is a deliberate, narrow exception to this module's "no in-place
    /// mutation — delete-then-`insert`" rule.** That rule is scoped to
    /// *ancestry-identity and status* bits (e.g. flipping `is_on_active_chain`
    /// during an FR23 chain-switch). `head_ref_count` is *structural
    /// bookkeeping* — FR19 defines it as "derived from the block-tree graph" and
    /// mutates it in place on blocks that have children; delete-then-reinsert
    /// would assign a new index and orphan every child's `parent_ref`. So the
    /// count is adjusted in place here, while identity/ancestry remain immutable.
    pub(crate) fn adjust_head_ref_count(&mut self, idx: u32, delta: i8) -> Option<u8> {
        let entry = self.blocks.get_mut(idx as usize)?;
        if entry.is_empty_slot() {
            return None;
        }
        let new_count = if delta >= 0 {
            let inc = delta as u8;
            debug_assert!(
                entry.head_ref_count.checked_add(inc).is_some(),
                "adjust_head_ref_count: head_ref_count overflow"
            );
            entry.head_ref_count.saturating_add(inc)
        } else {
            let dec = delta.unsigned_abs();
            debug_assert!(
                entry.head_ref_count >= dec,
                "adjust_head_ref_count: head_ref_count underflow"
            );
            entry.head_ref_count.saturating_sub(dec)
        };
        entry.head_ref_count = new_count;
        Some(new_count)
    }

    /// FR19 event (ii): resolve a tail-point's previously-missing parent link,
    /// setting `parent_ref` from [`NONE_REF`] to the now-present parent index.
    ///
    /// Same structural-not-identity rationale as [`Self::adjust_head_ref_count`]:
    /// a parent is only ever *resolved* (`NONE_REF → idx`), never *re-pointed*
    /// to a different block (that would be an identity change and is forbidden).
    /// Debug-asserts the current value is `NONE_REF`.
    pub(crate) fn resolve_parent_ref(&mut self, idx: u32, parent_idx: u32) {
        if let Some(entry) = self.blocks.get_mut(idx as usize) {
            debug_assert!(!entry.is_empty_slot(), "resolve_parent_ref: empty slot");
            debug_assert!(
                entry.parent_ref == NONE_REF,
                "resolve_parent_ref: only an unresolved parent may be resolved, never re-pointed"
            );
            entry.parent_ref = parent_idx;
        }
    }

    /// FR48 value setter — `parent_ref` on an **already-inserted** block. Returns
    /// `false` for an empty/out-of-bounds slot.
    ///
    /// Exists for the snake-chain tail release (Story 9.1), the one deletion
    /// that frees a block while a child survives: the new tail is unlinked
    /// `idx → NONE_REF` so no `parent_ref` names the freed slot, which the next
    /// admission reuses. The index self-repair (DEC-134) unlinks a child whose
    /// parent slot was freed by a defect the same way. That is the reverse of
    /// [`Self::resolve_parent_ref`]'s `NONE_REF → idx`, so this is a plain value
    /// setter rather than a second one-way op. The link is never re-pointed to a
    /// *different* block: unlinking makes the child a root; it does not change
    /// which block it extends.
    pub(crate) fn set_parent_ref(&mut self, idx: u32, parent_ref: u32) -> bool {
        match self.blocks.get_mut(idx as usize) {
            Some(entry) if !entry.is_empty_slot() => {
                debug_assert!(
                    parent_ref == NONE_REF || entry.parent_ref == NONE_REF,
                    "set_parent_ref: a resolved parent is unlinked, never re-pointed"
                );
                entry.parent_ref = parent_ref;
                true
            }
            _ => false,
        }
    }

    /// FR6/FR4 value setter — the block's FR9 `BlockStatus` (bits 1-2 of
    /// `flags`) on an **already-inserted** block. Bidirectional and value-based
    /// (Story 5.4): the FR3 Ready transition promotes `Stored→Active`; the FR5
    /// recovery (5.5) / FR23 chain-switch (Epic 6) reverse it. Same
    /// structural-not-identity rationale as [`Self::adjust_head_ref_count`] —
    /// the status bits are non-identity metadata; `hash`/`sequence`/`parent_ref`
    /// stay immutable. Returns `false` for an empty/out-of-bounds slot.
    pub(crate) fn set_status(&mut self, idx: u32, status: BlockStatus) -> bool {
        match self.blocks.get_mut(idx as usize) {
            Some(entry) if !entry.is_empty_slot() => {
                entry.set_status(status);
                true
            }
            _ => false,
        }
    }

    /// Marks the creator signature of an **already-inserted** block verified
    /// (the per-block step, FR9 Tier 3). One-way, non-identity metadata, like
    /// the setters below. Returns `false` for an empty/out-of-bounds slot. See
    /// [`FLAG_SIGNATURE_VERIFIED`].
    pub(crate) fn mark_signature_verified(&mut self, idx: u32) -> bool {
        match self.blocks.get_mut(idx as usize) {
            Some(entry) if !entry.is_empty_slot() => {
                entry.set_signature_verified();
                true
            }
            _ => false,
        }
    }

    /// Marks the block at `idx` with its Tier-3 signature checks final, which
    /// includes its creator signature: bits 6 and 5 together (Story 6.7 D2).
    /// Set at the block's commit. Returns `false` for an empty/out-of-bounds
    /// slot. See [`FLAG_SIGNATURES_ACCEPTED`].
    pub(crate) fn mark_signatures_accepted(&mut self, idx: u32) -> bool {
        match self.blocks.get_mut(idx as usize) {
            Some(entry) if !entry.is_empty_slot() => {
                entry.flags |= FLAG_SIGNATURES_ACCEPTED | FLAG_SIGNATURE_VERIFIED;
                true
            }
            _ => false,
        }
    }

    /// Clears bit 6 on every entry, at the start of an FR3 pass, so the pass
    /// judges each block's signatures itself (see [`FLAG_SIGNATURES_ACCEPTED`]).
    pub(crate) fn clear_signatures_accepted(&mut self) {
        for entry in self.blocks.iter_mut() {
            entry.flags &= !FLAG_SIGNATURES_ACCEPTED;
        }
    }

    /// FR6/FR4 value setter — `is_on_active_chain` (bit 0 of `flags`) on an
    /// **already-inserted** block. Bidirectional (Story 5.4): the Ready
    /// transition sets `true` for every candidate block; the FR23 chain-switch
    /// (Epic 6) flips it both ways. Returns `false` for an empty/out-of-bounds
    /// slot.
    pub(crate) fn set_on_active_chain(&mut self, idx: u32, value: bool) -> bool {
        match self.blocks.get_mut(idx as usize) {
            Some(entry) if !entry.is_empty_slot() => {
                entry.set_on_active_chain(value);
                true
            }
            _ => false,
        }
    }

    /// ADR-016 available-UTXO bit read at `bit` on the block at `idx`, or
    /// `None` for an empty/out-of-bounds slot. Read by the UTXO-input resolver
    /// before any storage read (Story 6.11).
    pub(crate) fn utxo_available(&self, idx: u32, bit: usize) -> Option<bool> {
        self.get(idx).map(|entry| entry.utxo_available(bit))
    }

    /// Whether any UTXO output of the block at `idx` is still available, or
    /// `None` for an empty/out-of-bounds slot. The FR51 tail-drop obligation,
    /// decided without a storage read (Story 6.11).
    pub(crate) fn has_available_utxo(&self, idx: u32) -> Option<bool> {
        self.get(idx)
            .map(|entry| entry.available_utxo.iter().any(|&byte| byte != 0))
    }

    /// ADR-016 available-UTXO bit value setter on an **already-inserted** block.
    /// Bidirectional: the FR6 forward pass sets a bit on deriving the output and
    /// clears it on the spend. Returns `false` for an empty/out-of-bounds slot.
    pub(crate) fn set_utxo_available(&mut self, idx: u32, bit: usize, value: bool) -> bool {
        match self.blocks.get_mut(idx as usize) {
            Some(entry) if !entry.is_empty_slot() => {
                entry.set_utxo_available(bit, value);
                true
            }
            _ => false,
        }
    }

    /// Clears the entire available-UTXO bitfield of the block at `idx` back to
    /// the all-zero construction default, "nothing derived" (ADR-016). Used at
    /// FR3 pass entry and by its aborted-run rollback (the FR5 working-set
    /// rollback UTXO half): a candidate that fails validation must not leave any
    /// bit it set. No-op for an empty/out-of-bounds slot.
    pub(crate) fn clear_available_utxo(&mut self, idx: u32) {
        if let Some(entry) = self.blocks.get_mut(idx as usize)
            && !entry.is_empty_slot()
        {
            entry.available_utxo = [0u8; AVAILABLE_UTXO_BYTES];
        }
    }

    /// FR19 `head_ref_count` **value** setter on an already-inserted block, the
    /// counterpart of the relative [`Self::adjust_head_ref_count`]. Returns
    /// `false` for an empty/out-of-bounds slot.
    ///
    /// Exists for the FR5 recovery's `head_ref_count` **recompute** (Story 5.5):
    /// after a subtree deletion the surviving counts are re-derived from the
    /// post-deletion tree rather than unwound incrementally, which needs an
    /// absolute write (zero, then re-derive). Same structural-not-identity
    /// rationale as `adjust_head_ref_count`.
    pub(crate) fn set_head_ref_count(&mut self, idx: u32, count: u8) -> bool {
        match self.blocks.get_mut(idx as usize) {
            Some(entry) if !entry.is_empty_slot() => {
                entry.head_ref_count = count;
                true
            }
            _ => false,
        }
    }

    /// FR5 (Story 5.5) deletion-target discovery: writes `root` plus **every
    /// transitive descendant** — every occupied slot whose `parent_ref` chain
    /// passes through `root` — into `out`, returning how many entries were
    /// written. Ascending slot order, so the result is a pure function of the
    /// tree (FR63 determinism). Returns `0` for an empty/out-of-bounds `root`.
    ///
    /// `parent_ref` is the tree's only ancestry link and there is **no child
    /// index** in the crate, so descendants are found by walking *upward* from
    /// every candidate slot — the established bounded-walk pattern of
    /// [`Self::walks_to_active_chain`] / `ChainHeadsTable::locate_anchor`. A
    /// child index would cost permanent RAM for a once-per-recovery walk
    /// (embedded minimalism), so it is deliberately not built.
    ///
    /// Each walk is bounded by `MAX_BLOCKS` steps for the same two reasons as
    /// [`Self::walks_to_active_chain`]: a well-formed chain cannot visit more
    /// distinct entries than the table holds, and a malformed/cyclic
    /// `parent_ref` chain is exited by the step bound rather than spinning.
    ///
    /// The caller must collect first and delete second, so every walk runs
    /// against the pre-deletion tree. The result is closed under the
    /// child relation: a *survivor's* parent can never be in the returned set
    /// (if it were, the survivor's own walk would reach `root` too), which is
    /// why deletion leaves no dangling `parent_ref` behind.
    pub(crate) fn mark_subtree(&self, root: u32, out: &mut [u32; MAX_BLOCKS]) -> usize {
        if self.get(root).is_none() {
            return 0;
        }
        let mut count = 0usize;
        for slot in 0..MAX_BLOCKS {
            let idx = slot as u32;
            if self.get(idx).is_none() {
                continue;
            }
            let mut current = idx;
            let mut reaches_root = false;
            let mut terminated = false;
            for _ in 0..MAX_BLOCKS {
                if current == root {
                    reaches_root = true;
                    terminated = true;
                    break;
                }
                let Some(entry) = self.get(current) else {
                    terminated = true;
                    break;
                };
                if entry.parent_ref == NONE_REF {
                    terminated = true;
                    break;
                }
                current = entry.parent_ref;
            }
            // Exhausting the step bound without terminating means a corrupt
            // `parent_ref` cycle: every legal ancestry reaches `root`, an empty
            // slot, or `NONE_REF` within `MAX_BLOCKS - 1` hops (a fully occupied
            // linear chain is the worst case). The block is then treated as
            // *not* in the subtree — the safe direction, since marking on a
            // corrupt walk would widen the deletion beyond the target (Task 3).
            debug_assert!(
                terminated,
                "mark_subtree: parent_ref cycle — ancestry walk exceeded MAX_BLOCKS steps"
            );
            if reaches_root {
                out[count] = idx;
                count += 1;
            }
        }
        count
    }

    /// FR19 eviction: free the slot at `idx` (reset to the empty-slot sentinel),
    /// returning whether an occupied block was removed. This is the block-tree's
    /// **first** deletion path (Story 4.1 deferred it here) — an authorized
    /// removal complementing FR16/FR17 (the FR5 recovery is the second driver,
    /// Story 5.5; FR57 capacity pressure comes with Epic 9). Because
    /// `blocks[i] ⟷ storage_index = i`, freeing the slot releases `storage_index
    /// = idx` for reuse; the durable bytes are overwritten by the next
    /// `save_block(idx, …)` (no eager flash erase — `StorageTrait` exposes no
    /// delete, and lazy overwrite-on-reuse is the sane embedded pattern; see the
    /// Story 4.4 "Eviction walk" Dev Note).
    pub(crate) fn delete(&mut self, idx: u32) -> bool {
        match self.blocks.get_mut(idx as usize) {
            Some(entry) if !entry.is_empty_slot() => {
                *entry = BlockEntry::new_empty();
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    /// The production bitfield bytes (DEC-318).
    const B: usize = 4;
    type Entry = BlockEntry<B>;
    use super::*;

    fn hash_of(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    /// Test-only stand-in for the deleted by-value `BlockTable::new()`: runs
    /// the safe `init` into a local slot and moves the finished table out.
    fn empty_table<const N: usize>() -> BlockTable<N, B> {
        let mut table = core::mem::MaybeUninit::<BlockTable<N, B>>::uninit();
        BlockTable::init(&mut table);
        // SAFETY: `init` returned, so every entry of `table` is initialized.
        unsafe { table.assume_init() }
    }

    /// `init` must produce exactly what the by-value specification `new()`
    /// produces (field-by-field `PartialEq`, never a byte compare — padding
    /// is uninitialized and Miri rejects reading it).
    #[test]
    fn init_is_equivalent_to_new() {
        let mut slot = core::mem::MaybeUninit::<BlockTable<16, B>>::uninit();
        let built = BlockTable::init(&mut slot);
        let spec = BlockTable::<16, B>::new();
        let BlockTable { blocks } = &*built;
        let BlockTable {
            blocks: spec_blocks,
        } = &spec;
        assert!(blocks[..] == spec_blocks[..]);
    }

    /// Story 6.11 — an available-UTXO bit beyond the bitfield reads as not
    /// available and cannot be set: no output outside the bitfield is ever
    /// spendable.
    #[test]
    fn available_utxo_bit_out_of_range_is_never_available() {
        let mut entry = Entry::new([1u8; 32], NONE_REF, 3);
        let width = B * 8;
        entry.set_utxo_available(width - 1, true);
        entry.set_utxo_available(width, true);
        assert!(entry.utxo_available(width - 1));
        assert!(!entry.utxo_available(width));
    }

    #[test]
    fn block_entry_size_is_within_budget() {
        // 32 hash + 4 parent_ref + 4 sequence + `AVAILABLE_UTXO_BYTES`
        // available_utxo + 1 head_ref_count + 1 flags + 4 len + 2 equivocator
        // = 48 + B, 4-byte aligned (largest field is u32): 52 B at the
        // production B = 4 (DEC-318), 80 B at the former fixed 32. `len` is a
        // `u32` on every block-size tier (DEC-224, Story 6.15). Pinned exactly,
        // not just bounded, so a future field addition must consciously update
        // this (same discipline as chain-types'
        // `block_view_size_is_pointer_plus_length`).
        assert_eq!(core::mem::size_of::<BlockEntry<4>>(), 52);
        assert_eq!(core::mem::size_of::<BlockEntry<32>>(), 80);
        assert_eq!(
            core::mem::size_of::<BlockEntry<B>>(),
            (48 + B).next_multiple_of(4)
        );
    }

    #[test]
    fn block_table_empty_slot_sentinel() {
        let table = empty_table::<4>();
        for i in 0..4 {
            assert!(table.get(i).is_none());
        }
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn insert_assigns_index_and_is_findable() {
        let mut table = empty_table::<4>();
        let entry = Entry::new(hash_of(1), NONE_REF, 0);
        let idx = table.insert(entry).unwrap();
        assert_eq!(table.find(0, &hash_of(1)), Some(idx));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn find_returns_none_for_unknown_sequence_hash() {
        let mut table = empty_table::<4>();
        table.insert(Entry::new(hash_of(1), NONE_REF, 0)).unwrap();
        assert_eq!(table.find(1, &hash_of(1)), None);
        assert_eq!(table.find(0, &hash_of(2)), None);
    }

    /// FR11 de-duplication is the caller's responsibility (the intake
    /// dispatcher's authoritative `(sequence, hash)` check). `insert`/
    /// `insert_at` no longer re-check it in release; a duplicate is a caller
    /// bug, caught by a debug assertion. This documents that contract (debug
    /// builds only — the assertion is compiled out under `--release`).
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "FR11-dedup")]
    fn insert_at_debug_asserts_caller_deduplicates() {
        let mut table = empty_table::<4>();
        table.insert(Entry::new(hash_of(1), NONE_REF, 0)).unwrap();
        // A second insert of the same (sequence, hash) trips the debug assert.
        let _ = table.insert(Entry::new(hash_of(1), NONE_REF, 0));
    }

    #[test]
    fn insert_rejects_reserved_sequence_sentinel() {
        // sequence == NONE_REF (u32::MAX) would be indistinguishable from an
        // empty slot once stored — insert must refuse it up front rather
        // than silently creating an unreadable/overwritable occupied slot.
        let mut table = empty_table::<4>();
        let result = table.insert(Entry::new(hash_of(1), NONE_REF, NONE_REF));
        assert_eq!(result, Err(BlockTableError::ReservedSequence));
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn insert_rejects_when_table_full() {
        let mut table = empty_table::<2>();
        table.insert(Entry::new(hash_of(1), NONE_REF, 0)).unwrap();
        table.insert(Entry::new(hash_of(2), NONE_REF, 1)).unwrap();
        let result = table.insert(Entry::new(hash_of(3), NONE_REF, 2));
        assert_eq!(result, Err(BlockTableError::Full));
        assert_eq!(table.len(), 2);
        // Existing entries undisturbed (FR20 — no silent collapse to make room).
        assert!(table.find(0, &hash_of(1)).is_some());
        assert!(table.find(1, &hash_of(2)).is_some());
    }

    #[test]
    fn ancestry_walk_finds_active_chain_through_multiple_hops() {
        let mut table = empty_table::<8>();
        let root = table.insert(Entry::new(hash_of(0), NONE_REF, 0)).unwrap();
        // Mark the root on the active chain.
        table.blocks[root as usize].set_on_active_chain(true);

        let child1 = table.insert(Entry::new(hash_of(1), root, 1)).unwrap();
        let child2 = table.insert(Entry::new(hash_of(2), child1, 2)).unwrap();
        let tip = table.insert(Entry::new(hash_of(3), child2, 3)).unwrap();

        assert!(table.walks_to_active_chain(tip));
    }

    #[test]
    fn ancestry_walk_returns_false_on_unresolved_parent() {
        let mut table = empty_table::<4>();
        let orphan = table.insert(Entry::new(hash_of(1), NONE_REF, 5)).unwrap();
        assert!(!table.walks_to_active_chain(orphan));
    }

    #[test]
    fn ancestry_walk_is_bounded() {
        let mut table = empty_table::<4>();
        let a = table.insert(Entry::new(hash_of(1), NONE_REF, 0)).unwrap();
        let b = table.insert(Entry::new(hash_of(2), a, 1)).unwrap();
        // Introduce a malformed 2-cycle: a's parent_ref now points to b.
        table.blocks[a as usize].parent_ref = b;

        // Neither node is on the active chain; an unbounded walk would loop
        // forever. The bounded walk must terminate and report false.
        assert!(!table.walks_to_active_chain(b));
    }

    #[test]
    fn multiple_branches_all_retained() {
        let mut table = empty_table::<8>();
        let root = table.insert(Entry::new(hash_of(0), NONE_REF, 0)).unwrap();
        let branch_a = table.insert(Entry::new(hash_of(1), root, 1)).unwrap();
        let branch_b = table.insert(Entry::new(hash_of(2), root, 1)).unwrap();

        assert_ne!(branch_a, branch_b);
        assert!(table.find(1, &hash_of(1)).is_some());
        assert!(table.find(1, &hash_of(2)).is_some());
        assert_eq!(table.len(), 3);
    }

    #[test]
    fn status_default_is_stored() {
        // AC1 / AC4: a brand-new entry (and an empty slot) decodes to Stored,
        // the collecting-state default — no explicit set_status needed.
        assert_eq!(
            Entry::new(hash_of(1), NONE_REF, 0).status(),
            BlockStatus::Stored
        );
        assert_eq!(Entry::new_empty().status(), BlockStatus::Stored);
    }

    #[test]
    fn status_round_trips_through_flags() {
        for status in [
            BlockStatus::Stored,
            BlockStatus::Connected,
            BlockStatus::Active,
        ] {
            let mut entry = Entry::new(hash_of(1), NONE_REF, 0);
            entry.set_status(status);
            assert_eq!(entry.status(), status);
        }
    }

    #[test]
    fn status_and_active_chain_bit_are_independent() {
        // The FR9 status (bits 1-2) and is_on_active_chain (bit 0) must not
        // clobber each other — distinct concepts (architecture §6.2).
        let mut entry = Entry::new(hash_of(1), NONE_REF, 0);
        entry.set_on_active_chain(true);
        entry.set_status(BlockStatus::Active);
        assert!(entry.is_on_active_chain());
        assert_eq!(entry.status(), BlockStatus::Active);

        entry.set_status(BlockStatus::Stored);
        assert!(
            entry.is_on_active_chain(),
            "flipping status must not clear the active-chain bit"
        );

        entry.set_status(BlockStatus::Connected);
        entry.set_on_active_chain(false);
        assert_eq!(
            entry.status(),
            BlockStatus::Connected,
            "clearing the active-chain bit must not disturb status"
        );
        assert!(!entry.is_on_active_chain());
    }

    #[test]
    fn block_table_footprint_invariant() {
        let mut table = empty_table::<4>();
        for i in 0..4u32 {
            table
                .insert(Entry::new(hash_of(i as u8), NONE_REF, i))
                .unwrap();
            assert!(table.len() <= 4);
        }
        for entry in table.blocks.iter() {
            assert!(!entry.is_empty_slot());
        }
        assert_eq!(
            table.insert(Entry::new(hash_of(99), NONE_REF, 99)),
            Err(BlockTableError::Full)
        );
    }

    // --- Story 5.5 (FR5): subtree discovery ---------------------------------

    /// Insert a metadata-only block, returning its index (the subtree walk is
    /// over the ancestry graph, so no signed block content is needed).
    fn put<const N: usize>(t: &mut BlockTable<N, B>, byte: u8, parent: u32, seq: u32) -> u32 {
        t.insert(Entry::new(hash_of(byte), parent, seq)).unwrap()
    }

    #[test]
    fn mark_subtree_root_only_when_childless() {
        let mut table = empty_table::<8>();
        let a = put(&mut table, 1, NONE_REF, 5);
        let mut out = [NONE_REF; 8];
        let n = table.mark_subtree(a, &mut out);
        assert_eq!(n, 1, "a childless root marks only itself");
        assert_eq!(out[0], a);
    }

    #[test]
    fn mark_subtree_covers_linear_descendants() {
        let mut table = empty_table::<8>();
        let a = put(&mut table, 1, NONE_REF, 5);
        let b = put(&mut table, 2, a, 6);
        let c = put(&mut table, 3, b, 7);
        let mut out = [NONE_REF; 8];
        let n = table.mark_subtree(b, &mut out);
        assert_eq!(n, 2, "B and its transitive descendant C");
        assert_eq!(&out[..n], &[b, c], "ascending slot order (deterministic)");
        assert!(
            !out[..n].contains(&a),
            "the root's own ancestor is never marked"
        );
    }

    #[test]
    fn mark_subtree_leaves_sibling_subtree_untouched() {
        let mut table = empty_table::<8>();
        // R ← {X ← X2, Y ← Y2}
        let r = put(&mut table, 1, NONE_REF, 5);
        let x = put(&mut table, 2, r, 6);
        let x2 = put(&mut table, 3, x, 7);
        let y = put(&mut table, 4, r, 6);
        let y2 = put(&mut table, 5, y, 7);
        let mut out = [NONE_REF; 8];
        let n = table.mark_subtree(x, &mut out);
        assert_eq!(&out[..n], &[x, x2], "only the X arm");
        for untouched in [r, y, y2] {
            assert!(!out[..n].contains(&untouched));
        }
        // The whole tree from R is the closed set (every block descends from R).
        let n_all = table.mark_subtree(r, &mut out);
        assert_eq!(n_all, 5);
        assert_eq!(&out[..n_all], &[r, x, x2, y, y2]);
    }

    #[test]
    fn mark_subtree_of_empty_or_out_of_range_root_is_empty() {
        let mut table = empty_table::<8>();
        let a = put(&mut table, 1, NONE_REF, 5);
        let b = put(&mut table, 2, a, 6);
        let mut out = [NONE_REF; 8];
        assert_eq!(
            table.mark_subtree(7, &mut out),
            0,
            "an unoccupied slot marks nothing"
        );
        assert_eq!(
            table.mark_subtree(NONE_REF, &mut out),
            0,
            "an out-of-range root marks nothing"
        );
        // A deleted root marks nothing either (idempotent re-run).
        table.delete(a);
        assert_eq!(table.mark_subtree(a, &mut out), 0);
        assert_eq!(
            table.mark_subtree(b, &mut out),
            1,
            "the orphaned child is still its own subtree root"
        );
    }

    /// An unresolved-parent branch (`parent_ref == NONE_REF`) is not a
    /// descendant of anything: FR19 parent recovery has not linked it yet.
    #[test]
    fn mark_subtree_excludes_unresolved_branches() {
        let mut table = empty_table::<8>();
        let a = put(&mut table, 1, NONE_REF, 5);
        let _child = put(&mut table, 2, a, 6);
        let orphan = put(&mut table, 3, NONE_REF, 9);
        let mut out = [NONE_REF; 8];
        let n = table.mark_subtree(a, &mut out);
        assert!(
            !out[..n].contains(&orphan),
            "an orphan is not swept in with the subtree"
        );
    }

    #[test]
    fn set_head_ref_count_writes_absolute_value() {
        let mut table = empty_table::<4>();
        let a = put(&mut table, 1, NONE_REF, 5);
        assert!(table.set_head_ref_count(a, 3));
        assert_eq!(table.head_ref_count(a), Some(3));
        assert!(table.set_head_ref_count(a, 0));
        assert_eq!(table.head_ref_count(a), Some(0));
        assert!(
            !table.set_head_ref_count(2, 1),
            "an empty slot is not written"
        );
        assert!(!table.set_head_ref_count(NONE_REF, 1));
    }
}
