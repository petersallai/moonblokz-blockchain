//! FR59 restart: the block tree rebuilt from durable storage (Story 5.10).

use super::fact::is_lost;
use super::*;
use moonblokz_storage::ControlPlaneData;

/// The lowest block of a waiting branch that could not be read.
pub(super) struct Unread {
    pub(super) tail: u32,
    /// Its content is lost: a corrupt or an empty slot (DEC-616).
    pub(super) lost: bool,
    pub(super) cause: Cause,
}

/// What an FR59 rebuild sweep found beside the tree: how many slots held
/// something that could not be turned into a block, which separates a damaged
/// store from an empty one.
pub(super) struct RebuildStats {
    unusable: usize,
    /// Links cut because the parent was left out after its child was linked.
    unlinked: usize,
    /// The first unusable slot and what was wrong with it, for the record.
    first: Note<Option<(u32, logging::Why)>>,
}

impl RebuildStats {
    fn skip(&mut self, slot: u32, cause: Cause) {
        self.unusable += 1;
        let first = self.first;
        self.first = Note::new(|| {
            first
                .get()
                .flatten()
                .or_else(|| cause.get().map(|cause| (slot, cause)))
        });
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
    /// Join/restart init follow-up (FR1/FR59): the storage-reading counterpart
    /// to the [`Self::init`] constructor. Construction writes the fields in
    /// place and lands the node in `Collecting`; this method then reads durable
    /// storage — the deliberate construction/follow-up split (architecture §3.6
    /// "in-place constructor + role-specific follow-up"), so the raw-pointer
    /// memory init stays isolated from the storage-reading business logic.
    ///
    /// **Without a readable control plane** the node is not initialized: the
    /// restart is refused, whatever the cause and whatever the slots hold, and
    /// no slot is read (DEC-646).
    ///
    /// **An initialized store without blocks** is the fresh-join path: the node
    /// stays `Collecting` and returns `StartedCollecting` (FR1).
    ///
    /// **Durable blocks present** is the FR59 restart. The minimal durable
    /// footprint is the node id, the private key (held by the `Crypto` handle,
    /// never by this module), the chain-config block, and the retained blocks —
    /// no lifecycle marker, no derived projection, no `snake_chain` buffer. The
    /// rebuild therefore:
    ///
    /// 1. reads the control plane **once** and re-establishes the FR8/FR54
    ///    durable lock from it, *before* anything can consult a configuration;
    /// 2. rebuilds the block-tree from the retained slots, then their parent
    ///    linkage, then `chain_heads`;
    /// 3. drives the **same** FR2/FR3/FR6 acquisition spine a fresh join drives
    ///    ([`Self::drive_dominant_chain_acquisition`]), reaching `Ready` or
    ///    staying `Collecting`.
    ///
    /// The phase is `Collecting` unconditionally on entry and is never restored
    /// from storage — FR59 persists no lifecycle marker, and any in-flight
    /// processing state from the previous session is discarded. The pass is
    /// **not resumable**: nothing partial was ever written, so an interrupted
    /// restart simply re-runs from the same footprint.
    ///
    /// **Intake is suspended for the whole rebuild flow** (FR59). The module's
    /// synchronous single-threaded execution model enforces this structurally —
    /// no call can interleave with this one — but it is stated here as a
    /// contract so the radio and local-interface callers may rely on it
    /// independently of any future scheduling reorganization. Ordinary intake
    /// resumes when this method returns.
    ///
    /// The mempool is not durable (FR30) and is not reconstructed; it is empty.
    ///
    /// **Two things do not survive, by construction.** The active head's FR18
    /// local acceptance time `t_accept` is not persisted, so a restart that
    /// reaches Ready takes `now` (DEC-444); and `last_request_timestamp`
    /// restarts at zero, which the FR19 scheduler
    /// reads as "never requested". A restarted node's parent-recovery schedule
    /// therefore **restarts rather than resumes** — callers relying on recovery
    /// pacing across a reboot should expect one immediate round.
    ///
    /// Carries a `NextCall` per AR4 (a state-changing init step). Every
    /// `Rejected(_)` return carries `Idle`: a refused restart is terminal and
    /// its tree empty — nothing to schedule (Story 8.4 AC2); the FR46 term
    /// state (the replenishment schedule, `t_accept`) restarts too: the
    /// first request after a restart waits a fresh jitter (DEC-461).
    pub fn initialize_from_storage(&mut self, now: u64) -> CallResult<InitOutcome> {
        // Step 0 — this is a one-shot boot step (AR6 / architecture §3.6). A
        // second call would rebuild over live state: `insert_at` would overwrite
        // occupied entries and `rebuild_from_blocks` would interleave duplicate
        // head entries, both guarded only by `debug_assert!`s that compile out
        // in exactly the release builds that run on the device. Refused at
        // runtime instead.
        if self.blocks.len() != 0 || !matches!(self.lifecycle_phase, LifecyclePhase::Collecting) {
            self.record_refused_boot(logging::cause("already-initialized"));
            return (
                InitOutcome::Rejected(RestartRejectReason::AlreadyInitialized),
                NextCall::Idle,
            );
        }

        let before = self.begin_call(now);

        // Step 1 — the durable footprint, read exactly once. It is stored three
        // times; if no copy can be read, the node counts as not initialized
        // (DEC-646), and without its private key it could not work.
        let control = match self.load_control_data() {
            Ok(control) => control,
            Err(err) => {
                return self.refuse_restart(
                    RestartRejectReason::ControlPlaneUnreadable,
                    logging::why(&err),
                );
            }
        };

        // Step 2 — re-establish the FR8/FR54 durable lock before the scan.
        //
        // `chain_configuration.is_some()` is the **only** durable evidence of the
        // lock: no boolean is persisted. Ordering matters three ways, all
        // pointing here: the FR19/FR46 cadence is `None` while unconfigured (so
        // the returned `NextCall` would be `Idle`), `enforceable_block_size_limit`
        // answers the structural ceiling until a lock exists, and the FR2 gate
        // below refuses to run the derivation unconfigured.
        let mut restored_durable_config = false;
        if let Some(config_block) = control.chain_configuration.as_ref() {
            let bytes = config_block.serialized_bytes();
            // The control plane stores the block zero-padded to the slot width
            // and records no length, exactly like a block slot, so the payload
            // has to come from the recovered exact length — never from
            // `serialized_bytes().len()`.
            let Some(view) = Self::exact_view(bytes) else {
                return self.refuse_restart(
                    RestartRejectReason::ChainConfigUnusable,
                    logging::cause("configuration-unparsable"),
                );
            };
            // FR7 before an irrevocable commitment (review decision, 2026-09-21).
            // `load_durable` runs the module's structural acceptance and no
            // signature check, so without this the node would take a permanent
            // FR8/FR54 lock on the control plane's word alone — while the
            // *revocable* tentative path below verifies. The control plane's
            // CRC32 is bit-rot detection, explicitly not tamper resistance, and
            // `node_zero_public_key` is a construction parameter precisely so a
            // corrupted store cannot supply its own trust anchor.
            if let Err(failure) =
                tier1_chain_config_block(&view, &self.node_zero_public_key, &self.crypto)
            {
                return self.refuse_restart(
                    RestartRejectReason::ChainConfigUnusable,
                    logging::why(&failure),
                );
            }
            let payload = view.payload();
            if let Err(err) = self.chain_config.load_durable(payload) {
                return self
                    .refuse_restart(RestartRejectReason::ChainConfigUnusable, logging::why(&err));
            }
            self.reset_vote_engine();
            restored_durable_config = true;
        }

        // Step 3 — rebuild the tree, its linkage and its heads.
        let stats = self.rebuild_block_tree_from_storage();
        // By the tree, not by what the scan admitted: bounding the heads and
        // the marks take blocks out too.
        let blocks = self.blocks.len();
        // Before the refusal, whose reason it holds, and before the full check,
        // which can take hours.
        let first = stats.first.get().flatten();
        record!(
            info,
            "boot blocks={} skipped={} first={} cause={} unlinked={} config={} w={} h={}",
            blocks,
            stats.unusable,
            logging::OrNone(first.map(|(slot, _)| slot)),
            logging::OrNone(first.map(|(_, cause)| cause)),
            stats.unlinked,
            if self.chain_config.is_durable_locked() {
                "locked"
            } else if self.chain_config.active_configuration().is_some() {
                "loaded"
            } else {
                "none"
            },
            logging::OrNone(self.active_chain_length()),
            logging::OrNone(self.verification_horizon())
        );
        if blocks == 0 && stats.unusable != 0 {
            // Slots were not empty and the tree is (DEC-651): a damaged store,
            // not an empty one. Going on would present the node as fresh and
            // save new blocks over its chain.
            return self.refuse_restart(
                RestartRejectReason::NoUsableTree,
                logging::cause("no-usable-block"),
            );
        }
        if blocks == 0 {
            let next = self.settle_call(before, now, Creation::Open, false, None);
            let (outcome, result) = if restored_durable_config {
                // No blocks, but a configuration *was* restored from the control
                // plane: something was resumed, and the node is not the pure
                // receiver `StartedCollecting` promises — it will refuse any
                // chain-config that disagrees with the lock it now holds. Keyed
                // on the restore actually having happened, not on
                // `is_durable_locked()`, which is also true for a node
                // constructed already-locked and never restarted.
                (InitOutcome::ResumedCollecting, "resumed")
            } else {
                (InitOutcome::StartedCollecting, "started")
            };
            self.record_boot_end(result);
            return (outcome, next);
        }

        // Step 4 — the identical acquisition spine a fresh join runs.
        if self.chain_config.active_configuration().is_some() {
            if self.drive_dominant_chain_acquisition() {
                self.record_collecting();
            }
        } else {
            self.record_collecting();
        }

        // Step 5 — the FR8 lock-time cleanups, for a lock that was *restored*
        // rather than newly taken (review decision, 2026-09-21).
        //
        // Both cleanups sit behind `if !is_durable_locked()` in the spine, so a
        // restart that restored the lock in step 2 never reaches them — and the
        // FR17 intake gate that would otherwise catch a post-lock mismatching
        // config block is bypassed too, because the rebuild does not go through
        // `tier1_admit_at`. Without this, AC9's convergence argument is only half
        // true: a mismatching config block or an FR9-oversized block that is
        // *off* the candidate chain is never re-condemned and occupies a slot in
        // the bounded table forever. On the candidate chain the FR3/FR6 pass plus
        // FR5 recovery already handle it.
        if self.chain_config.is_durable_locked() {
            self.delete_mismatching_chain_config_blocks();
            self.reevaluate_retained_blocks_against_lock();
        }
        // Story 6.1 AC3: side branches get their Tier 2 and their values after
        // the cleanups, so no retarget lands on a value computed before them.
        // Every head valued here went Stored → Connected, an FR22 trigger
        // (Story 6.2 D1): FR22's comparison follows, with its retry.
        if self.is_ready() && !self.reentry_due {
            let driver_best = self.connect_side_branches();
            self.compare_and_switch([None, driver_best]);
        }
        // DEC-390: a Ready entry whose window walk failed (the active set and
        // the circulating-currency recount share it), or the comparison, asked
        // for the DEC-205 re-entry; a restart consumes it here, as
        // `receive_block` does.
        self.reenter_if_due();
        // DEC-371: a switch here ran FR32 step (3); its FR15 pass belongs to
        // this call (the pool is empty after a restart, FR59).
        self.reevaluate_if_due();

        // The settling can release a corrupt slot and leave Ready (DEC-584).
        let next = self.settle_call(before, now, Creation::Open, false, None);
        self.record_boot_end("resumed");
        let outcome = if self.is_ready() {
            InitOutcome::ResumedReady
        } else {
            InitOutcome::ResumedCollecting
        };
        (outcome, next)
    }

    /// The control plane, a failure told as record 31. The result, which holds
    /// a block, is made in the caller's place and is not copied.
    pub(super) fn load_control_data(&mut self) -> Result<ControlPlaneData, StorageError> {
        let control = self.storage.load_control_data();
        self.slot_faults.tell(NONE_REF, Op::ControlRead, &control);
        control
    }

    /// Ends a restart this node cannot make: it stores nothing from now on.
    fn refuse_restart(
        &mut self,
        reason: RestartRejectReason,
        cause: Cause,
    ) -> CallResult<InitOutcome> {
        self.restart_refused = true;
        self.record_refused_boot(cause);
        (InitOutcome::Rejected(reason), NextCall::Idle)
    }

    fn record_refused_boot(&self, cause: Cause) {
        record!(
            error,
            "boot-end result=refused phase={} head={} cause={}",
            logging::phase(&self.lifecycle_phase),
            self.head_name(),
            cause
        );
    }

    fn record_boot_end(&self, result: &'static str) {
        record!(
            info,
            "boot-end result={} phase={} head={}",
            result,
            logging::phase(&self.lifecycle_phase),
            self.head_name()
        );
    }

    /// Parses `bytes` and trims it to the block's own structurally recovered
    /// length, so hashing and signature verification see the bytes that were
    /// originally signed.
    ///
    /// Durable backends return blocks zero-padded to a fixed slot and record no
    /// length, and `BlockView::len()` reports the slice it was handed — so a
    /// view over the raw slot hashes the padding too. Every restart path goes
    /// through here; `moonblokz_chain_types::BlockView::content_length` explains
    /// why the recovery is a structural walk and not a trailing-zero scan.
    pub(super) fn exact_view(bytes: &[u8]) -> Option<BlockView<'_>> {
        let probe = BlockView::from_bytes(bytes).ok()?;
        let exact = probe.content_length()?;
        BlockView::from_bytes(bytes.get(..exact)?).ok()
    }

    /// Upper bound for a durable scan: the storage's slot capacity, never past
    /// the in-memory table (`blocks[i] <-> storage_index = i` is 1:1, so a slot
    /// the table cannot address could not have been written by this node).
    pub(super) fn durable_scan_limit(&self) -> u32 {
        let capacity = self.storage.capacity();
        let table = MAX_BLOCKS as u32;
        if capacity < table { capacity } else { table }
    }

    /// FR59 step (1): rebuilds the block-tree, the `(sequence, hash)` duplicate
    /// index, parent linkage and `chain_heads` from the retained durable blocks.
    /// Returns what it could not use.
    ///
    /// **Blocks land at their own durable index.** `blocks[i]` and
    /// `storage_index = i` are the same slot by construction, so the rebuild
    /// uses `insert_at(i, ..)` rather than allocating a fresh index — and writes
    /// nothing back to storage, because the bytes are already there.
    ///
    /// **No Tier-1 re-run.** Every byte in a slot got there through
    /// `tier1_admit_at`, which persists only after the gate passes, so each block
    /// was already verified under exactly those rules. Re-verifying N Schnorr
    /// signatures at boot would buy nothing the FR6 pass does not redo for the
    /// candidate it actually adopts.
    ///
    /// **A slot that cannot be understood is skipped, not fatal** — a single bad
    /// slot must not cost the node its chain. That covers an unreadable slot
    /// (`IntegrityFailure`, which the rp2040 backend can produce and the memory
    /// backend cannot) and one whose payload does not frame coherently enough to
    /// recover its exact length. A block whose later read fails is left out the
    /// same way (DEC-647): in the tree without its link or its missing parent's
    /// hash it would keep its branch unusable until the next restart, while its
    /// children name it by hash and the network supplies it again.
    ///
    /// **Blocks deleted before the restart come back** (ratified 2026-09-20).
    /// `StorageTrait` has no delete: freeing a slot releases it, and the durable
    /// bytes survive until the next `save_block` overwrites them. Storage cannot
    /// tell a released slot from a live one, so the durable footprint is simply
    /// what is readable. This is safe because every deletion driver is
    /// deterministic and re-fires — the FR3/FR6 pass re-condemns an invalid
    /// block on the candidate chain, and [`Self::initialize_from_storage`]'s
    /// step 5 re-runs the FR8 lock-time cleanups over everything off it — so the
    /// node still converges. What is **not** claimed is that the rebuilt tree
    /// equals the pre-shutdown tree.
    pub(super) fn rebuild_block_tree_from_storage(&mut self) -> RebuildStats {
        let limit = self.durable_scan_limit();
        let mut stats = RebuildStats {
            unusable: 0,
            unlinked: 0,
            first: Note::new(|| None),
        };
        let mut genesis_admitted = false;

        // Pass 1 — materialize every readable slot at its own index. Parent
        // linkage is deliberately left unresolved: durable slot order is not
        // topological, so a parent may live at a higher index than its child.
        // One read buffer for the whole scan; a successful read overwrites
        // all of it (`read_block_into`), and a failed one is skipped.
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        for idx in 0..limit {
            // A slot that cannot be read (`BlockAbsent` for an empty one;
            // `IntegrityFailure`, which only the rp2040 backend can produce) or
            // whose payload does not frame coherently enough to measure is
            // skipped rather than fatal — one bad slot must not cost the node
            // its chain. `InvalidIndex` cannot occur: the scan is already bounded
            // by `capacity()`. The `boot` record counts them: a dead chip has
            // one error per slot, so none has a record of its own.
            match self.storage.read_block_into(idx, &mut buf) {
                Ok(_) => {}
                // An empty slot is not damage; anything else is.
                Err(StorageError::BlockAbsent) => continue,
                Err(err) => {
                    stats.skip(idx, logging::why(&err));
                    continue;
                }
            }
            let Some(view) = Self::exact_view(&buf) else {
                stats.skip(idx, logging::cause("unparsable"));
                continue;
            };
            let hash = view.hash();
            let sequence = view.sequence();

            // The single-genesis rule, which lives in `tier1_admit_at` and is
            // therefore bypassed by this path. Pass 1 de-duplicates on
            // `(sequence, hash)`, so two *distinct* sequence-0 blocks would both
            // insert and pass 3 would anoint whichever sat at the lower slot —
            // a state live intake can never produce. Reachable exactly through
            // the AC9 resurrection of a condemned genesis whose slot was never
            // reused. First by index wins, matching the live first-come rule.
            if sequence == 0 {
                if genesis_admitted {
                    continue;
                }
                genesis_admitted = true;
            }
            // FR11: the tree must never hold the same (sequence, hash) twice —
            // cheap insurance against a corrupt store, and what `insert_at`
            // debug-asserts.
            if sequence == NONE_REF || self.blocks.find(sequence, &hash).is_some() {
                continue;
            }

            let mut entry = BlockEntry::new(hash, NONE_REF, sequence);
            entry.set_status(BlockStatus::Stored);
            entry.set_len(view.len() as u32);
            entry.set_payload(&view);
            self.blocks.insert_at(idx, entry);
        }

        // Pass 2 — resolve parent linkage now that every block is present.
        for idx in 0..limit {
            let Some(sequence) = self.blocks.get(idx).map(BlockEntry::sequence) else {
                continue;
            };
            let prev_hash = match self.storage.read_block_into(idx, &mut buf) {
                Ok(_) => Self::previous_hash_in(&buf),
                Err(err) => Err(logging::why(&err)),
            };
            match prev_hash {
                Ok(prev_hash) => {
                    if let Some(parent) = self.blocks.find_parent(&prev_hash, sequence) {
                        self.blocks.resolve_parent_ref(idx, parent);
                    }
                }
                Err(cause) => self.leave_out(&mut stats, idx, cause),
            }
        }

        // Pass 3 — re-establish the genesis anchor, the same way the FR5
        // recovery re-establishes it after a deletion: the single surviving
        // sequence-0 block is the active-chain root. `chain_heads` needs this
        // before it classifies heads, because a head is Connected only if it
        // walks to a block flagged on-active-chain.
        self.active_chain_head_idx = NONE_REF;
        self.snake_chain_tail_idx = NONE_REF;
        self.active_branch_value = 0;
        for idx in 0..limit {
            if self
                .blocks
                .get(idx)
                .is_some_and(|entry| entry.sequence() == 0)
            {
                self.blocks.set_on_active_chain(idx, true);
                self.active_chain_head_idx = idx;
                break; // the single-genesis guard admits at most one block #0
            }
        }

        // Pass 4 — FR8 tentative re-establishment.
        //
        // A node that shut down before the durable lock held its configuration
        // only tentatively, and the tentative is not persisted. Nothing in the
        // rebuild path re-loads it, because the rebuild deliberately does not go
        // through `tier1_admit_at`. Without this the restarted node would hold no
        // configuration at all, the FR2 gate would refuse, and it could not
        // converge until some *new* chain-config block happened to arrive —
        // while a fresh node fed the same blocks would adopt one immediately.
        // That gap would break the FR59 equivalence the whole story is about.
        // Before the heads: FR2's pick, which bounding them keeps, needs `W`
        // and `H` (Story 9.6).
        if self.chain_config.active_configuration().is_none() {
            self.reestablish_tentative_chain_config();
        }

        // Pass 5 — heads and branch bookkeeping from the finished graph, and
        // each Stored head's missing-parent cache.
        //
        // This is the one `chain_heads` cache field a rebuild cannot derive from
        // the tree: `BlockEntry` holds a block's own hash and its parent *index*,
        // never its `previous_hash`. Left unseeded, every Stored head keeps the
        // all-zero sentinel and `select_parent_recovery` emits FR19 requests for
        // a hash that can never resolve — for the lifetime of the node. The
        // crate warns about exactly that state twice already.
        self.rebuild_readable_heads(Some(&mut stats));

        stats
    }

    /// Builds `chain_heads` from the block table. The lowest block of a waiting
    /// branch leaves the tree when it cannot be read: nobody would know which
    /// parent the branch waits for (DEC-647, DEC-653). Its child, now the
    /// lowest, asks for it.
    ///
    /// `restart` counts these blocks. In a running node a block in a corrupt
    /// slot stays: the end of the call releases it (DEC-584), after the one
    /// noted before it if there is one, and comes back here.
    pub(super) fn rebuild_readable_heads(&mut self, mut restart: Option<&mut RebuildStats>) {
        while let Some(Unread { tail, lost, cause }) = self.rebuild_chain_heads() {
            if lost && restart.is_none() {
                return;
            }
            let config = self.config_source();
            let block = logging::name(self.blocks.get(tail));
            if let Some(stats) = &mut restart {
                self.leave_out(stats, tail, cause);
            } else {
                self.delete_alone(tail);
                record!(debug, "deleted first={} count=1 cause=unreadable", block);
            }
            self.reload_lost_configuration(config, "unreadable");
        }
    }

    /// Takes the block at `idx`, whose later read failed, out of the rebuilt
    /// tree (DEC-647).
    fn leave_out(&mut self, stats: &mut RebuildStats, idx: u32, cause: Cause) {
        stats.unlinked += self.delete_alone(idx);
        // Its read noted a corrupt slot; the note would hide the next one, and
        // no block is left to release for it.
        if self.slot_faults.corrupt.get() == idx {
            self.slot_faults.corrupt.set(NONE_REF);
        }
        stats.skip(idx, cause);
    }

    /// Seeds every Stored head's missing-parent cache from its tail-point's
    /// durable `previous_hash` — the one `chain_heads` field the tree cannot
    /// derive. One read per Stored head; an unreadable tail keeps its value,
    /// and the first one is returned. Used by the FR59 rebuild and the index
    /// self-repair.
    pub(super) fn seed_missing_parent_hashes(&mut self) -> Option<Unread> {
        let mut unread = None;
        for slot in 0..MAX_BRANCH_COUNT {
            let Some(tail_idx) = self.chain_heads.stored_head_tail(slot) else {
                continue;
            };
            match self.previous_hash_of(tail_idx) {
                Ok(prev_hash) => self.chain_heads.set_missing_parent_hash(slot, &prev_hash),
                Err((lost, cause)) => {
                    unread = unread.or(Some(Unread {
                        tail: tail_idx,
                        lost,
                        cause,
                    }))
                }
            }
        }
        unread
    }

    /// Index self-repair after a `MissingBlock` failure (DEC-134): every block
    /// whose `parent_ref` names a freed slot is unlinked, becoming the
    /// tail-point of a Stored fragment that FR19 parent recovery asks for
    /// again. The tree is then classified afresh and the new tail-points' missing
    /// parents read from storage. Nothing is deleted but a tail-point that
    /// cannot be read ([`Self::rebuild_readable_heads`]); no deletion path leaves
    /// such a reference (every deletion is child-closed and the tail release
    /// unlinks the new tail), so this only guards against a defect.
    /// O(`MAX_BLOCKS`), plus one read per Stored head when anything changed.
    pub(super) fn unlink_dangling_parents(&mut self) {
        let mut unlinked = false;
        for idx in 0..MAX_BLOCKS as u32 {
            let Some(parent) = self.blocks.get(idx).map(|entry| entry.parent_ref()) else {
                continue;
            };
            if parent != NONE_REF && self.blocks.get(parent).is_none() {
                self.blocks.set_parent_ref(idx, NONE_REF);
                unlinked = true;
            }
        }
        if unlinked {
            // The event-(iv) follow-up with nothing deleted: caches
            // re-derived from the repaired tree. The counts stand: the missing
            // parents hold none.
            self.chain_heads
                .on_blocks_deleted(&mut self.blocks, &[], NONE_REF);
            if self.seed_missing_parent_hashes().is_some() {
                self.rebuild_readable_heads(None);
            }
        }
    }

    /// The `previous_hash` of the block in durable slot `idx`, trimmed to its
    /// recovered exact length; whether the content is lost and why, when the
    /// slot cannot be read or measured.
    fn previous_hash_of(&self, idx: u32) -> Result<[u8; 32], (bool, Cause)> {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        self.read_slot(idx, &mut buf)
            .map_err(|err| (is_lost(&err), logging::why(&err)))?;
        Self::previous_hash_in(&buf).map_err(|cause| (false, cause))
    }

    /// The `previous_hash` in a slot's bytes.
    fn previous_hash_in(buf: &[u8; MAX_BLOCK_SIZE]) -> Result<[u8; 32], Cause> {
        Self::exact_view(buf)
            .and_then(|view| <[u8; 32]>::try_from(view.previous_hash()).ok())
            .ok_or_else(|| logging::cause("unparsable"))
    }

    /// FR8 tentative re-establishment after a restart that found no durable
    /// configuration.
    ///
    /// The tentative phase is not persisted, so a node that shut down while
    /// still collecting comes back holding nothing — yet its retained tree may
    /// already carry the chain-config block it had adopted. Re-adopting keeps
    /// the restart equivalent to a fresh node fed the same blocks, which is the
    /// FR59 guarantee; without it the node could not run the FR3 derivation at
    /// all until another config block happened to arrive.
    ///
    /// FR8 defines the tentative as "the first chain-config block whose
    /// signature verifies and whose content is accepted", which is an
    /// arrival-ordered fact — and arrival order is exactly what a restart has
    /// lost. The lowest durable index is used instead: deterministic, and enough
    /// for the property that is actually required, since Story 5.9 already
    /// recorded that convergence on the same end state, not identity of the
    /// intermediate tentative, is what FR8 can guarantee across orderings.
    #[inline(never)]
    pub(super) fn reestablish_tentative_chain_config(&mut self) {
        let limit = self.durable_scan_limit();
        // One read buffer for the whole scan; a successful read overwrites
        // all of it (`read_block_into`), and a failed one is skipped.
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        for idx in 0..limit {
            let is_config = self
                .blocks
                .get(idx)
                .is_some_and(|entry| entry.payload_type() == PAYLOAD_TYPE_CHAIN_CONFIG);
            if !is_config {
                continue;
            }
            if self.read_slot(idx, &mut buf).is_err() {
                continue;
            }
            let Some(view) = Self::exact_view(&buf) else {
                continue;
            };
            // The same state-free FR7 gate the intake path uses, so the two
            // cannot drift.
            if tier1_chain_config_block(&view, &self.node_zero_public_key, &self.crypto).is_err() {
                continue;
            }
            if self.chain_config.load_tentative(view.payload()).is_ok() {
                self.tentative_config_block_idx = idx;
                self.reset_vote_engine();
                self.record_config("loaded", self.config_source(), "held");
                return;
            }
        }
    }
}
