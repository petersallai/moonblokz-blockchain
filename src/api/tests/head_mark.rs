//! Tests of `api/head_mark.rs` (Story 9.9): the marks of the active heads, the
//! rule they put on FR2, their rewrite and the release of a corrupt slot. The
//! named scenarios of the formal model (`moonblokz-model`, `blocktree.qnt`,
//! modules `markLate`, `markLateEvict`, `slotLost`) run here with real blocks.
//!
//! The mapping from the model to these fixtures: the model's `W = 4`, `H = 2`
//! are 6 and 3 here, so its chain `#0 #1 #2 #3` is `a[0] ..= a[5]` and its
//! heavier, shorter rival `#4` is `r[1]`, two blocks above the fork; `disk` is
//! every readable slot, `store` the block table, `marked` the marked slots,
//! `mark` the end of a call, `reenter` an admission or `reenter_collecting`,
//! `finals` [`finals`]. Three scenarios differ: `everySlotTest` loses #0 too
//! and ends on a joiner, where the model keeps #0; `passFailsTest` is
//! [`the_old_head_survives_the_bound_on_the_tips`], in which the pick fails;
//! `restoreFailTest` starts at the re-entry, the failing restore itself is
//! tested in `switch.rs`.

use super::switch::assert_same_projection;
use super::*;
use core::cell::RefCell;
use std::vec::Vec;

/// A [`W6Storage`] with faults per slot and a count of its writes.
pub(super) struct Slots {
    pub(super) inner: W6Storage,
    /// Slots whose content is lost until they are written again.
    corrupt: RefCell<Vec<u32>>,
    /// A lost slot reads as empty, mark included (DEC-616), instead of failing
    /// its integrity check.
    blank: bool,
    /// Slots that cannot be read.
    pub(super) unreadable: Vec<u32>,
    /// A slot that cannot be read any more after so many reads.
    pub(super) fuse: core::cell::Cell<(u32, u32)>,
    /// Whether it then fails its integrity check, and whether one read met it.
    pub(super) fuse_corrupts: bool,
    /// A second slot that fails its integrity check after so many reads.
    pub(super) late: core::cell::Cell<(u32, u32)>,
    /// Reads until no block can be read any more.
    pub(super) reads_left: core::cell::Cell<u32>,
    fused: core::cell::Cell<bool>,
    pub(super) fail_marks: bool,
    /// No mark can be read.
    pub(super) marks_unreadable: bool,
    /// The configuration lock cannot be written.
    pub(super) fail_lock: bool,
    /// Saves that still succeed.
    pub(super) saves_left: u32,
    saved: Vec<u32>,
    pub(super) reads: core::cell::Cell<u32>,
    /// What every read of the control plane fails with.
    pub(super) control_fault: Option<fn() -> StorageError>,
}

pub(super) fn slots() -> Slots {
    Slots {
        inner: w6_storage(),
        corrupt: RefCell::default(),
        blank: false,
        unreadable: Vec::new(),
        fuse: core::cell::Cell::new((NONE_REF, 0)),
        fuse_corrupts: false,
        late: core::cell::Cell::new((NONE_REF, 0)),
        reads_left: core::cell::Cell::new(u32::MAX),
        fused: core::cell::Cell::new(false),
        fail_marks: false,
        marks_unreadable: false,
        fail_lock: false,
        saves_left: u32::MAX,
        saved: Vec::new(),
        reads: core::cell::Cell::new(0),
        control_fault: None,
    }
}

impl Slots {
    fn lost(&self) -> StorageError {
        if self.blank {
            StorageError::BlockAbsent
        } else {
            StorageError::IntegrityFailure
        }
    }
}

impl StorageTrait for Slots {
    fn init(
        &mut self,
        private_key: [u8; PRIVATE_KEY_SIZE],
        own_node_id: u32,
        init_params: [u8; INIT_PARAMS_SIZE],
    ) -> Result<(), StorageError> {
        self.inner.init(private_key, own_node_id, init_params)
    }

    fn save_block(&mut self, idx: u32, block: &Block, flag: bool) -> Result<(), StorageError> {
        if self.saves_left == 0 {
            return Err(StorageError::BackendIo { code: 7 });
        }
        self.saves_left -= 1;
        self.saved.push(idx);
        self.corrupt.borrow_mut().retain(|slot| *slot != idx);
        if self.fuse.get().0 == idx {
            self.fuse.set((NONE_REF, 0));
        }
        self.inner.save_block(idx, block, flag)
    }

    fn read_block_into(
        &self,
        idx: u32,
        out: &mut [u8; MAX_BLOCK_SIZE],
    ) -> Result<bool, StorageError> {
        self.reads.set(self.reads.get() + 1);
        if self.corrupt.borrow().contains(&idx) {
            return Err(self.lost());
        }
        if self.unreadable.contains(&idx) {
            return Err(StorageError::BackendIo { code: 9 });
        }
        let Some(left) = self.reads_left.get().checked_sub(1) else {
            return Err(self.lost());
        };
        self.reads_left.set(left);
        let (late, left) = self.late.get();
        if late == idx {
            let Some(left) = left.checked_sub(1) else {
                return Err(self.lost());
            };
            self.late.set((late, left));
        }
        let (fused, left) = self.fuse.get();
        if fused == idx {
            if left == 0 {
                self.fused.set(true);
                if self.fuse_corrupts {
                    return Err(self.lost());
                }
                return Err(StorageError::BackendIo { code: 9 });
            }
            self.fuse.set((fused, left - 1));
        }
        self.inner.read_block_into(idx, out)
    }

    fn mark_block(&mut self, idx: u32) -> Result<(), StorageError> {
        if self.fail_marks {
            return Err(StorageError::BackendIo { code: 8 });
        }
        self.inner.mark_block(idx)
    }

    fn is_marked(&self, idx: u32) -> Result<bool, StorageError> {
        if self.marks_unreadable {
            return Err(StorageError::BackendIo { code: 5 });
        }
        if self.blank && self.corrupt.borrow().contains(&idx) {
            return Ok(false);
        }
        self.inner.is_marked(idx)
    }

    fn capacity(&self) -> u32 {
        self.inner.capacity()
    }

    fn set_chain_configuration(&mut self, block: &Block) -> Result<(), StorageError> {
        if self.fail_lock {
            return Err(StorageError::BackendIo { code: 6 });
        }
        self.inner.set_chain_configuration(block)
    }

    fn load_control_data(&mut self) -> Result<ControlPlaneData, StorageError> {
        if let Some(fault) = self.control_fault {
            return Err(fault());
        }
        self.inner.load_control_data()
    }
}

pub(super) type Node = Chain16<Slots>;

fn hash(block: &Block) -> [u8; 32] {
    block.view().hash()
}

/// The active chain #0..=#5 of this file: every block of node #0's, worth 0.
pub(super) fn active() -> [Block; 6] {
    let a0 = genesis_zero_block(CURRENCY);
    let a1 = chain_config_block_from(1, hash(&a0), &mut window_config_builder(W6));
    let a2 = transfer(2, hash(&a1), 0, 7);
    let a3 = transfer(3, hash(&a2), 0, 8);
    let a4 = transfer(4, hash(&a3), 0, 9);
    let a5 = transfer(5, hash(&a4), 0, 10);
    [a0, a1, a2, a3, a4, a5]
}

/// The rival from #2, valid: #3 registers node #1 and votes for it, node #1's
/// #4 is worth 1100, so it outranks the longer [`active`].
pub(super) fn rival(a: &[Block]) -> [Block; 2] {
    let r3 = alt(3, hash(&a[2]), 0, 0, 1, 7, true);
    let r4 = alt(4, hash(&r3), 1, 1, 1, 8, false);
    [r3, r4]
}

/// An invalid block on `parent`: its header claims `value`, which its creator
/// does not have (I-09), so a pass or a switch over it fails there.
pub(super) fn forged(parent: &Block, value: u32) -> Block {
    let view = parent.view();
    revalue(&transfer(view.sequence() + 1, view.hash(), 0, 77), value)
}

/// A block whose parent nobody has.
pub(super) fn orphan(seq: u32, salt: u8) -> Block {
    resign(
        &transfer_vote(seq, [0xA0 + salt; 32], 0, 100 + u64::from(salt), 1),
        0,
        0,
        1,
    )
}

pub(super) fn node() -> Node {
    local_node(5, slots())
}

pub(super) fn take(bc: &mut Node, block: &Block) {
    assert_eq!(
        receive(bc, block),
        ReceiveBlockOutcome::AcceptedSilently,
        "#{}",
        block.view().sequence()
    );
    settled(bc);
}

/// What every call leaves: [`consistent`], and in Ready the head is marked.
fn settled(bc: &Node) {
    consistent(bc);
    if bc.is_ready() && !bc.storage.fail_marks {
        assert!(matches!(
            bc.storage.is_marked(bc.active_chain_head_idx),
            Ok(true)
        ));
    }
}

/// The model's `shorterHeavierLateSetup`: head #5 with the rival #4 beside it.
pub(super) fn world() -> (Node, [Block; 6], [Block; 2]) {
    let mut bc = node();
    let a = active();
    let r = rival(&a);
    for block in a.iter().chain(&r) {
        take(&mut bc, block);
    }
    assert_eq!(head_of(&bc), (5, hash(&a[5])));
    assert!(holds(&bc, &r[1]));
    (bc, a, r)
}

/// [`world`] one block on: #6 is the canonical snapshot, and FR58 reclaimed
/// the rival, whose bytes stay in their freed slots.
fn grown() -> (Node, Vec<Block>, [Block; 2]) {
    let (mut bc, a, r) = world();
    let a6 = balance_snapshot(&bc, 6, hash(&a[5]));
    take(&mut bc, &a6);
    assert_eq!(head_of(&bc), (6, hash(&a6)));
    assert!(!holds(&bc, &r[0]) && !holds(&bc, &r[1]));
    let a = a.into_iter().chain([a6]).collect();
    (bc, a, r)
}

/// The blocks the model counts as `final`: `H` deep on a matured chain.
fn finals(bc: &Node) -> Vec<[u8; 32]> {
    let head = head_of(bc).0;
    if !bc.is_ready() || head < W6 - 1 {
        return Vec::new();
    }
    (0..TEST_MAX_BLOCKS as u32)
        .filter_map(|idx| bc.blocks.get(idx))
        .filter(|entry| entry.is_on_active_chain() && entry.sequence() + 3 <= head)
        .map(|entry| *entry.hash())
        .collect()
}

/// `localFinality`: what was `final` is on the active chain still.
fn stay_final(bc: &Node, before: &[[u8; 32]]) {
    assert!(!before.is_empty());
    for hash in before {
        assert!((0..TEST_MAX_BLOCKS as u32).any(|idx| {
            bc.blocks
                .get(idx)
                .is_some_and(|entry| entry.hash() == hash && entry.is_on_active_chain())
        }));
    }
}

fn holds(bc: &Node, block: &Block) -> bool {
    bc.blocks
        .find(block.view().sequence(), &hash(block))
        .is_some()
}

/// The durable slot that holds `block`'s bytes.
pub(super) fn slot_in(storage: &Slots, block: &Block) -> u32 {
    (0..storage.capacity())
        .find(|idx| {
            storage.inner.read_block(*idx).is_ok_and(|held| {
                Node::exact_view(held.serialized_bytes()).unwrap().hash() == hash(block)
            })
        })
        .expect("on disk")
}

/// Writes `block` to a free slot, as a save whose block then left the tree.
pub(super) fn put(storage: &mut Slots, block: &Block) -> u32 {
    let idx = (0..storage.capacity())
        .find(|idx| storage.inner.read_block(*idx).is_err())
        .expect("a free slot");
    storage
        .inner
        .save_block(idx, block, false)
        .ok()
        .expect("saved");
    idx
}

fn marks(storage: &Slots) -> Vec<u32> {
    (0..storage.capacity())
        .filter(|idx| matches!(storage.is_marked(*idx), Ok(true)))
        .collect()
}

fn marked(storage: &Slots, blocks: &[Block]) -> Vec<bool> {
    blocks
        .iter()
        .map(|block| matches!(storage.is_marked(slot_in(storage, block)), Ok(true)))
        .collect()
}

/// A crash, then FR59 on the same store.
fn restarted(storage: Slots) -> (Node, InitOutcome) {
    let mut bc: Node = local_node(5, storage);
    bc.storage.saved.clear();
    let (outcome, _) = bc.initialize_from_storage(500);
    settled(&bc);
    (bc, outcome)
}

/// One read of `block`'s slot, then the end of a call.
pub(super) fn meet(bc: &mut Node, block: &Block) {
    let idx = bc
        .blocks
        .find(block.view().sequence(), &hash(block))
        .expect("held");
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let _ = bc.view_retained(idx, &mut buf);
    let now = unpaced_now(bc);
    bc.on_tick(now);
    settled(bc);
}

pub(super) fn corrupt(bc: &mut Node, block: &Block) {
    let idx = slot_in(&bc.storage, block);
    bc.storage.corrupt.borrow_mut().push(idx);
}

// -- AC2: the marks -----------------------------------------------------------

/// Every head of the way is marked, and nothing else: the rival, never active,
/// and block #0 of a joining node are not. Genesis marks its head too.
#[test]
fn every_active_head_is_marked() {
    let (bc, a, r) = world();
    // #0 and #1 arrived in Collecting; #1 made the node Ready.
    assert_eq!(
        marked(&bc.storage, &a),
        [false, true, true, true, true, true]
    );
    assert_eq!(marked(&bc.storage, &r), [false; 2]);
    let (bc, _, _) = ready_genesis_w6();
    assert!(matches!(bc.storage.is_marked(0), Ok(false)));
    assert!(matches!(bc.storage.is_marked(1), Ok(true)));
}

/// A call that ends Ready by a tick marks as well: here a held block FR9
/// releases, and the mark a failed program still owes.
#[test]
fn a_tick_marks_the_head_and_retries_a_failed_mark() {
    let mut bc = node();
    let a = active();
    for block in &a[..5] {
        take(&mut bc, block);
    }
    let held = &a[5];
    let now = bc.t_accept;
    let (outcome, _) = bc.receive_block(held.view(), now);
    assert!(matches!(outcome, ReceiveBlockOutcome::Deferred { .. }));
    bc.storage.fail_marks = true;
    let release = unpaced_now(&mut bc);
    logging::listen();
    let (outcome, _) = bc.on_tick(release);
    assert!(matches!(outcome, TickOutcome::RelayReleasedBlock(_)));
    assert_eq!(head_of(&bc), (5, hash(held)), "the outcome is unchanged");
    let head = bc.active_chain_head_idx;
    assert!(matches!(bc.storage.is_marked(head), Ok(false)));
    // Every call tries again and fails, and it is told once.
    let _ = bc.on_tick(release);
    logging::said(
        &["storage-error"],
        &[std::format!(
            "ERROR storage-error slot={head} op=mark kind=backend-io:8"
        )],
    );
    bc.storage.fail_marks = false;
    bc.on_tick(release);
    assert!(matches!(bc.storage.is_marked(head), Ok(true)));
}

/// A block whose commit is refused after its save leaves its bytes in the freed
/// slot, without a mark (AC2.2, DEC-582): here node #0 is one credit below an
/// overflow of its votes, which only the vote step sees.
#[test]
fn a_block_refused_after_its_save_is_not_marked() {
    let mut bc = node();
    let a = active();
    for block in &a[..5] {
        take(&mut bc, block);
    }
    let big = u32::MAX - 1_500;
    bc.vote_engine.set_accumulated_vote_for_test(0, big);
    let refused = resign(
        &tx_block(5, hash(&a[4]), 0, votes_for(5, 0, 1, 7)),
        0,
        vote_snapshot(big),
        1,
    );
    let before = marks(&bc.storage);
    assert_eq!(
        receive(&mut bc, &refused),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert!(!holds(&bc, &refused));
    assert_eq!(
        marked(&bc.storage, core::slice::from_ref(&refused)),
        [false]
    );
    assert_eq!(marks(&bc.storage), before);
}

// -- AC3: the rule at a restart -----------------------------------------------

/// AR-030, first shape (the model's `shorterHeavierTest`): a heavier but
/// shorter branch was not admissible in Ready (FR22), and the restart does not
/// take it either.
#[test]
fn a_restart_keeps_the_head_against_a_heavier_shorter_branch() {
    let (bc, a, r) = world();
    let before = marks(&bc.storage);
    let finals = finals(&bc);
    let (bc, outcome) = restarted(bc.storage);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert_eq!(head_of(&bc), (5, hash(&a[5])));
    stay_final(&bc, &finals);
    assert!(holds(&bc, &r[1]), "a side branch again");
    assert_eq!(marks(&bc.storage), before);
    // Without its marks the same store resumes on the rival: the condition.
    let mut storage = bc.storage;
    clear(&mut storage);
    let (bc, _) = restarted(storage);
    assert_eq!(head_of(&bc), (4, hash(&r[1])));
}

/// Rewrites every slot without a mark.
fn clear(storage: &mut Slots) {
    for idx in marks(storage) {
        let block = storage.inner.read_block(idx).ok().expect("readable");
        storage
            .inner
            .save_block(idx, &block, false)
            .ok()
            .expect("saved");
    }
}

/// AR-030, second shape: a branch FR58 had reclaimed comes back from its freed
/// slots, forks below the bound under the marked top, and is dropped again.
#[test]
fn a_restart_drops_a_branch_that_survived_in_freed_slots() {
    let (bc, a, r) = grown();
    let finals = finals(&bc);
    let (bc, outcome) = restarted(bc.storage);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    stay_final(&bc, &finals);
    assert_eq!(head_of(&bc), (6, hash(&a[6])));
    assert!(!holds(&bc, &r[0]) && !holds(&bc, &r[1]));
    let mut storage = bc.storage;
    clear(&mut storage);
    let (bc, _) = restarted(storage);
    assert_eq!(head_of(&bc), (4, hash(&r[1])), "the condition");
}

/// The bound is exact: under the marked top #6 the branch from #3 stays, the
/// one from #2 goes, also when it is higher than the top. A fragment stays
/// while its gap hides where it forks, and goes once it shows another #3.
#[test]
fn the_marks_drop_what_forks_below_the_bound() {
    let (bc, a, _) = grown();
    let mut storage = bc.storage;
    let at_bound = forged(&a[3], 0);
    let below = forged(&a[2], 1);
    let below_up = forged(&below, 1);
    let hidden = orphan(4, 1);
    let shown = orphan(3, 2);
    let shown_up = forged(&shown, 0);
    let low = orphan(2, 3);
    // The rival's slots are free for them.
    let used: Vec<u32> = a.iter().map(|block| slot_in(&storage, block)).collect();
    let mut free = (0..storage.capacity()).filter(|idx| !used.contains(idx));
    for block in [
        &at_bound, &below, &below_up, &hidden, &shown, &shown_up, &low,
    ] {
        let idx = free.next().expect("room");
        storage
            .inner
            .save_block(idx, block, false)
            .ok()
            .expect("saved");
    }
    let mut bc: Node = local_node(5, storage);
    bc.chain_config
        .load_durable(Node::exact_view(a[1].serialized_bytes()).unwrap().payload())
        .ok()
        .expect("accepted");
    logging::listen();
    bc.rebuild_block_tree_from_storage();
    logging::said(
        &["deleted"],
        &[&below, &shown].map(|first| {
            std::format!(
                "DEBUG deleted first={} count=2 cause=head-marks",
                logging::name(first)
            )
        }),
    );
    for block in &a {
        assert!(holds(&bc, block));
    }
    assert!(holds(&bc, &at_bound));
    assert!(!holds(&bc, &below) && !holds(&bc, &below_up));
    assert!(holds(&bc, &hidden), "its gap #3 hides the fork");
    assert!(!holds(&bc, &shown) && !holds(&bc, &shown_up));
    assert!(
        holds(&bc, &low),
        "a low fragment may lie on the marked chain"
    );
}

/// The rule binds from a marked top at `W − 1`: one block lower the heavier
/// branch wins, as nothing was final (DEC-467).
#[test]
fn a_young_chain_is_not_bound() {
    let mut bc = node();
    let a = active();
    let r = rival(&a);
    for block in a[..5].iter().chain(&r[..1]) {
        take(&mut bc, block);
    }
    put(&mut bc.storage, &r[1]);
    let (bc, _) = restarted(bc.storage);
    assert_eq!(head_of(&bc), (4, hash(&r[1])));
}

/// The model's `crashBeforeMarkTest`: the mark of the last head is missing,
/// the one below it binds, and the node resumes on the last head.
#[test]
fn a_crash_before_the_mark_resumes_on_the_new_head() {
    let (mut bc, a, _) = world();
    bc.storage.fail_marks = true;
    let a6 = balance_snapshot(&bc, 6, hash(&a[5]));
    let now = unpaced_now(&mut bc);
    bc.receive_block(a6.view(), now);
    assert_eq!(head_of(&bc), (6, hash(&a6)));
    let finals = finals(&bc);
    let mut storage = bc.storage;
    storage.fail_marks = false;
    assert_eq!(marked(&storage, core::slice::from_ref(&a6)), [false]);
    let (bc, _) = restarted(storage);
    stay_final(&bc, &finals);
    assert_eq!(head_of(&bc), (6, hash(&a6)));
}

/// The re-entry of a failed restore (DEC-205) keeps the marks and follows the
/// same rule (DEC-485): `restoreFailTest`.
#[test]
fn a_reentry_follows_the_marks() {
    let (mut bc, a, r) = world();
    let before = marks(&bc.storage);
    let finals = finals(&bc);
    bc.reentry_due = true;
    let now = unpaced_now(&mut bc);
    bc.on_tick(now);
    settled(&bc);
    assert_eq!(head_of(&bc), (5, hash(&a[5])));
    stay_final(&bc, &finals);
    assert!(holds(&bc, &r[1]));
    assert_eq!(marks(&bc.storage), before);
}

/// The marks bind every FR2 evaluation in Collecting, not only the first: a
/// rival that arrives there as high as the marked top but from below the bound
/// is not taken, one from inside it is.
#[test]
fn the_marks_bind_a_later_evaluation() {
    let (mut bc, a, _) = grown();
    let idx = slot_in(&bc.storage, &a[2]);
    bc.storage.unreadable.push(idx);
    bc.leave_ready(bc.head_name());
    assert!(!bc.is_ready());
    let top = bc.marked_top().expect("bound");
    let mut parent = Block::from_bytes(a[2].serialized_bytes()).ok().unwrap();
    for _ in 3..=6 {
        parent = forged(&parent, 9);
        take(&mut bc, &parent);
    }
    let below = bc.blocks.find(6, &hash(&parent)).expect("held");
    assert!(!bc.may_follow(below, &top));
    let mut parent = Block::from_bytes(a[3].serialized_bytes()).ok().unwrap();
    for seq in 4..=6 {
        parent = forged(&parent, 9);
        take(&mut bc, &parent);
        let tip = bc.blocks.find(seq, &hash(&parent)).expect("held");
        assert_eq!(bc.may_follow(tip, &top), seq == 6, "#{seq}");
    }
}

// -- AC3.5: the bound on the tips -----------------------------------------------

/// The model's `twoMarkedTopsTest` and `markLostTest`: more tips than entries,
/// FR2's pick invalid, two blocks marked at the marked top. The FR21-best of
/// them, the old head, survives the bound, though the other has the lower hash.
#[test]
fn the_old_head_survives_the_bound_on_the_tips() {
    let mut bc = node();
    let mut a = active();
    let r = rival(&a);
    let r5 = rival_head(&a, &r);
    // The abandoned head takes the lower hash.
    a[5] = (10..200)
        .map(|amount| transfer(5, hash(&a[4]), 0, amount))
        .find(|a5| hash(a5) < hash(&r5))
        .expect("a lower hash");
    for block in a.iter().chain(&r).chain([&r5]) {
        take(&mut bc, block);
    }
    assert_eq!(head_of(&bc), (5, hash(&r5)), "switched at one height");
    let finals = finals(&bc);
    let mut storage = bc.storage;
    assert_eq!(
        [
            marked(&storage, &a[5..]),
            marked(&storage, core::slice::from_ref(&r5))
        ],
        [[true], [true]]
    );
    let bad = forged(&r[1], 9000);
    for block in [&bad, &orphan(9, 1), &orphan(9, 2), &orphan(9, 3)] {
        put(&mut storage, block);
    }
    let before = marks(&storage);
    let (bc, outcome) = restarted(storage);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert_eq!(head_of(&bc), (5, hash(&r5)));
    stay_final(&bc, &finals);
    // The branches FR2 cannot take go first (DEC-655); the pass then deletes the
    // invalid one.
    assert!(!holds(&bc, &bad) && holds(&bc, &a[5]));
    assert_eq!(marks(&bc.storage), before);
}

/// DEC-655, the model's `lateMarkTest`: a switch was saved, the crash came before its
/// mark. The bound then takes the branches FR2 cannot take, not that head,
/// which no mark names; whatever the order of the slots.
#[test]
fn an_unmarked_heavier_head_survives_the_bound_on_the_tips() {
    let a = active();
    let r = rival(&a);
    let r5 = rival_head(&a, &r);
    let bad = forged(&a[5], 9000);
    let orphans = [orphan(9, 1), orphan(9, 2), orphan(9, 3)];
    for first in [&bad, &r5] {
        let mut bc = node();
        for block in a.iter().chain(&r) {
            take(&mut bc, block);
        }
        let mut storage = bc.storage;
        for block in [first, &r5, &bad].iter().copied().chain(&orphans) {
            put(&mut storage, block);
        }
        let (bc, outcome) = restarted(storage);
        assert_eq!(outcome, InitOutcome::ResumedReady);
        assert_eq!(head_of(&bc), (5, hash(&r5)));
        assert!(holds(&bc, &a[5]));
    }
}

/// While no branch is whole, as in a node that still collects, the order of the
/// tips decides as before: by the block, not by its slot.
#[test]
fn among_fragments_the_bound_keeps_its_order() {
    let blocks: Vec<Block> = (1..=8).map(|salt| orphan(9, salt)).collect();
    let kept = |order: &[usize]| {
        let mut storage = slots();
        for at in order {
            put(&mut storage, &blocks[*at]);
        }
        let (bc, _) = restarted(storage);
        blocks.iter().map(|b| holds(&bc, b)).collect::<Vec<_>>()
    };
    let first = kept(&[0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(first, kept(&[7, 2, 5, 0, 3, 6, 1, 4]));
    assert!(
        first.contains(&true) && first.contains(&false),
        "the bound is reached"
    );
}

/// The rival's #5, a clean block of node #0's, with its real value.
fn rival_head(a: &[Block], r: &[Block; 2]) -> Block {
    let mut bc = node();
    for block in a[..3].iter().chain(r) {
        take(&mut bc, block);
    }
    real_on(&bc, &alt(5, hash(&r[1]), 0, 1, 0, 9, false), 0, 1)
}

/// The same without a common ancestor (DEC-588): each branch is valued down to
/// its gap, so the old head stays the better one here.
#[test]
fn a_gap_leaves_the_comparison_to_what_is_held() {
    let mut bc = node();
    let a = active();
    let r = rival(&a);
    let r5 = rival_head(&a, &r);
    for block in a.iter().chain(&r).chain([&r5]) {
        take(&mut bc, block);
    }
    assert_eq!(head_of(&bc), (5, hash(&r5)));
    corrupt(&mut bc, &r[0]);
    meet(&mut bc, &r[0]);
    assert!(!bc.is_ready());
    let [old, abandoned] = [&r5, &a[5]].map(|b| bc.blocks.find(5, &hash(b)).expect("held"));
    assert_eq!(bc.shared_ancestor(old, abandoned), None);
    assert!(abandoned < old, "the first marked one is the other");
    assert_eq!(bc.kept_branches(), [abandoned, old]);
}

/// The same at an arrival in Collecting: an orphan that needs an entry takes
/// neither the marked head's branch nor FR2's pick, here two branches.
#[test]
fn an_arrival_leaves_the_pick_and_the_marked_branch() {
    let mut bc = node();
    let a = active();
    for block in &a {
        take(&mut bc, block);
    }
    // A heavier invalid sibling of the marked #5 is FR2's pick, under a fault
    // that keeps the node from running the pass to its end.
    let idx = slot_in(&bc.storage, &a[2]);
    bc.storage.unreadable.push(idx);
    bc.leave_ready(bc.head_name());
    let pick = forged(&a[4], 9000);
    take(&mut bc, &pick);
    let kept = bc.kept_branches();
    assert_eq!(kept[0], bc.blocks.find(5, &hash(&pick)).expect("held"));
    assert_eq!(kept[1], bc.blocks.find(5, &hash(&a[5])).expect("held"));
    for salt in [1, 2, 3, 4, 5] {
        receive(&mut bc, &orphan(3, salt));
        assert!(holds(&bc, &a[5]) && holds(&bc, &pick), "{salt}");
    }
}

/// With a single branch both are one.
#[test]
fn an_arrival_in_collecting_leaves_the_marked_branch() {
    let (mut bc, a, r) = world();
    let idx = slot_in(&bc.storage, &a[4]);
    bc.storage.unreadable.push(idx);
    bc.leave_ready(bc.head_name());
    // Tips: #5, the rival #4, and two orphans; then a fifth.
    for salt in [1, 2, 3] {
        take(&mut bc, &orphan(9, salt));
    }
    assert!(holds(&bc, &a[5]));
    assert!(!holds(&bc, &r[1]), "the lowest tip went");
    for salt in [4, 5, 6, 7] {
        receive(&mut bc, &orphan(9, salt));
        assert!(holds(&bc, &a[5]), "the marked branch");
    }
}

// -- AC4: when the marks go -----------------------------------------------------

/// The model's `refusedAfterSaveTest` and `invalidRivalTest`: a heavier block
/// that was never active fails the pass. No slot is rewritten, and FR2 picks
/// again under the same marks.
#[test]
fn a_failed_pass_over_an_unmarked_block_keeps_the_marks() {
    let (_, a, _) = world();
    for parent in [&a[5], &a[4]] {
        let (mut bc, a, _) = world();
        put(&mut bc.storage, &forged(parent, 9000));
        let before = marks(&bc.storage);
        let (bc, _) = restarted(bc.storage);
        assert_eq!(head_of(&bc), (5, hash(&a[5])));
        assert_eq!(marks(&bc.storage), before);
        assert!(bc.storage.saved.is_empty());
    }
}

/// A store whose own marked head fails its pass: every mark goes, the freed
/// slot's too, and the node acquires like a joiner — here the heavier rival.
fn condemned() -> (Slots, [Block; 2]) {
    let (mut bc, a, r) = world();
    let idx = put(&mut bc.storage, &forged(&a[4], 9000));
    bc.storage.mark_block(idx).ok().expect("marked");
    (bc.storage, r)
}

#[test]
fn a_failed_pass_over_a_marked_block_rewrites_the_marks() {
    let (storage, r) = condemned();
    let before = marks(&storage);
    let blocks = slots_of(&storage);
    assert!(blocks.iter().flatten().any(|(_, accepted)| *accepted));
    let (bc, _) = restarted(storage);
    assert_eq!(head_of(&bc), (4, hash(&r[1])));
    assert_eq!(slots_of(&bc.storage), blocks, "only the marks change");
    assert_eq!(bc.storage.saved, before, "each marked slot once");
    assert_eq!(marks(&bc.storage), [bc.active_chain_head_idx]);
}

/// A crash after any number of the rewrites: the next restart ends with no
/// mark above the head it resumes on.
#[test]
fn a_crash_between_the_rewrites_leaves_no_higher_mark() {
    let rewrites = marks(&condemned().0).len() as u32;
    for done in 0..=rewrites {
        let (mut storage, _) = condemned();
        storage.saves_left = done;
        storage.fail_marks = true;
        let (bc, _) = restarted(storage);
        let mut storage = bc.storage;
        storage.saves_left = u32::MAX;
        storage.fail_marks = false;
        let (bc, _) = restarted(storage);
        assert!(bc.is_ready(), "{done}");
        let head = head_of(&bc).0;
        for idx in marks(&bc.storage) {
            let held = bc.storage.inner.read_block(idx).ok().expect("readable");
            assert!(held.view().sequence() <= head, "{done}: slot {idx}");
        }
    }
}

/// A slot that cannot be written keeps its mark, and the node goes on to Ready
/// (DEC-589): the valid #5 under the marks left, not the rival. A corrupt slot
/// met by the rewrite is noted.
#[test]
fn a_mark_that_cannot_be_rewritten_stays() {
    let (mut storage, _) = condemned();
    let before = marks(&storage);
    storage.saves_left = 0;
    let (bc, outcome) = restarted(storage);
    assert_eq!(outcome, InitOutcome::ResumedReady);
    assert_eq!(head_of(&bc), (5, hash(&active()[5])));
    assert!(before.iter().all(|idx| marks(&bc.storage).contains(idx)));

    let (mut bc, a, _) = world();
    corrupt(&mut bc, &a[4]);
    bc.clear_marks();
    assert_eq!(bc.slot_faults.corrupt.get(), slot_in(&bc.storage, &a[4]));
}

/// A read that fails for the node's own reasons ends the pass without touching
/// a mark.
#[test]
fn a_local_failure_rewrites_no_mark() {
    let (mut bc, a, _) = world();
    let idx = slot_in(&bc.storage, &a[4]);
    let before = marks(&bc.storage);
    bc.storage.unreadable.push(idx);
    bc.storage.saved.clear();
    bc.reentry_due = true;
    let now = unpaced_now(&mut bc);
    bc.on_tick(now);
    settled(&bc);
    assert!(!bc.is_ready());
    assert_eq!(marks(&bc.storage), before);
    assert!(bc.storage.saved.is_empty());
    assert!(holds(&bc, &a[4]), "AC5.7: an I/O error releases nothing");
}

// -- AC5: a corrupt slot --------------------------------------------------------

/// A node that never lost a slot, fed `blocks`.
fn intact(blocks: &[&Block]) -> Node {
    let mut bc = node();
    for block in blocks {
        take(&mut bc, block);
    }
    bc
}

/// The model's `innerSlotWaitsTest` and `innerSlotTest`, for every block of the
/// active chain below the head — #0 is a seed source: the node is in Collecting
/// when the call returns, waits though the rival is complete, asks for exactly
/// the lost block, and resumes on its old head with the state it had.
#[test]
fn a_lost_inner_slot_waits_for_its_block() {
    for lost in 0..5 {
        let (mut bc, a, r) = world();
        let fresh = intact(&a.iter().chain(&r).collect::<Vec<_>>());
        corrupt(&mut bc, &a[lost]);
        meet(&mut bc, &a[lost]);
        assert!(!bc.is_ready(), "#{lost}");
        assert!(!holds(&bc, &a[lost]));
        assert!(holds(&bc, &a[5]) && holds(&bc, &a[lost + 1]));
        take(&mut bc, &orphan(9, 1));
        assert!(!bc.is_ready(), "#{lost}: the marked top binds");
        assert!(
            bc.chain_heads
                .recovery_of(bc.blocks.find(5, &hash(&a[5])).unwrap())
                .is_some_and(|(missing, _)| missing == hash(&a[lost]))
        );
        take(&mut bc, &a[lost]);
        assert!(bc.is_ready(), "#{lost}");
        assert_eq!(head_of(&bc), (5, hash(&a[5])));
        assert_same_projection(&bc, &fresh, "resumed");
    }
}

/// `headSlotTest`: the head's mark goes with its slot. Here the marked top is
/// then below `W − 1`, so the heavier rival wins; one block higher the rule
/// still binds. No parent is missing and no block arrives: the call that
/// releases the slot asks for the next tick itself, which re-enters (DEC-587).
#[test]
fn a_lost_head_slot_lowers_the_marked_top() {
    let (mut bc, a, r) = world();
    corrupt(&mut bc, &a[5]);
    lost_head_resumes(&mut bc, &a[5]);
    assert_eq!(head_of(&bc), (4, hash(&r[1])));

    let (mut bc, a, _) = grown();
    corrupt(&mut bc, &a[6]);
    lost_head_resumes(&mut bc, &a[6]);
    assert_eq!(head_of(&bc), (5, hash(&a[5])));

    // The block itself comes first: one pass, not one more by the re-entry.
    let (mut bc, a, _) = grown();
    corrupt(&mut bc, &a[6]);
    meet(&mut bc, &a[6]);
    let exits = counted(&READY_EXITS);
    take(&mut bc, &a[6]);
    assert_eq!(head_of(&bc), (6, hash(&a[6])));
    assert_eq!(counted(&READY_EXITS), exits);
    assert!(!bc.reentry_due);

    // Nothing to resume on: no call is asked for.
    let (mut bc, a, _) = world();
    corrupt(&mut bc, &a[3]);
    meet(&mut bc, &a[3]);
    assert!(!bc.is_ready() && !bc.reentry_due);

    let (mut bc, a, _) = grown();
    corrupt(&mut bc, &a[6]);
    meet(&mut bc, &a[6]);
    assert!(!bc.is_ready());
    let (bc, _) = restarted(bc.storage);
    assert_eq!(head_of(&bc), (5, hash(&a[5])), "not the rival on disk");
}

/// The head's slot is read, then two ticks: the first releases it and calls
/// back at once, whatever call comes between; the second is Ready.
fn lost_head_resumes(bc: &mut Node, head: &Block) {
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let _ = bc.view_retained(slot_in(&bc.storage, head), &mut buf);
    let now = unpaced_now(bc);
    let (_, next) = bc.on_tick(now);
    assert!(!bc.is_ready());
    assert!(matches!(next, NextCall::At(at) if at == now));
    let tx = transfer_tx(3, 0, 5);
    let (_, next) = bc.receive_transaction(
        TransactionView::from_bytes(tx.as_bytes()).expect("a transaction"),
        now,
    );
    assert!(matches!(next, NextCall::At(at) if at == now));
    bc.on_tick(now);
    assert!(bc.is_ready() && !bc.reentry_due);
    settled(bc);
}

/// Story 10.5 AC4 (DEC-619) — a call that takes a transaction and then
/// releases a corrupt block of the active chain has lost the mempool: it
/// answers not-ready at both entrances. `scanned` is met by the duplicate scan,
/// which alone would have the transaction held, `paired` only by the twin check
/// at the end of the call, after the admission.
#[test]
fn a_transaction_taken_before_the_node_left_ready_is_answered_not_ready() {
    /// What each entrance answers, and what the node holds then.
    fn ask(prepare: &dyn Fn(&mut Node, &[Block; 6]), tx: &NodeTransfer) -> [(bool, bool, u16); 2] {
        [false, true].map(|local| {
            let (mut bc, a, _) = world();
            prepare(&mut bc, &a);
            let now = unpaced_now(&mut bc);
            let view = TransactionView::from_bytes(tx.as_bytes()).expect("a transaction");
            let (refused, next) = if local {
                let (outcome, next) = bc.submit_local_transaction(view, now);
                let refused =
                    outcome == LocalTransactionOutcome::Rejected(LocalRejectReason::NotReady);
                assert!(refused || outcome == LocalTransactionOutcome::Created);
                (refused, next)
            } else {
                let (outcome, next) = bc.receive_transaction(view, now);
                let refused = outcome == ReceiveTransactionOutcome::NotReady;
                assert!(refused || outcome == ReceiveTransactionOutcome::AcceptedToMempool);
                (refused, next)
            };
            if refused {
                // AC4.2: the lost block is asked for, or the tick re-enters.
                assert!(matches!(next, NextCall::At(_)), "nothing pending");
            }
            (refused, bc.is_ready(), bc.mempool.entry_count())
        })
    }
    /// An unverified second block of #4's creator beside it, in its slot.
    fn pair(bc: &mut Node, a: &[Block; 6]) -> Block {
        let twin = transfer(4, hash(&a[3]), 0, 77);
        let parent = bc.blocks.find(3, &hash(&a[3])).expect("held");
        plant_child(bc, &twin, parent, false, true);
        twin
    }
    let (taken, lost) = ([(false, true, 1); 2], [(true, false, 0); 2]);
    let scanned = transfer_tx(3, 0, 5);
    let paired = transfer_tx(6, 0, 5);

    assert_eq!(ask(&|_, _| (), &scanned), taken);
    assert_eq!(ask(&|bc, a| corrupt(bc, &a[4]), &scanned), lost);

    let sound = |bc: &mut Node, a: &[Block; 6]| {
        pair(bc, a);
    };
    assert_eq!(ask(&sound, &paired), taken);
    let active = |bc: &mut Node, a: &[Block; 6]| {
        pair(bc, a);
        corrupt(bc, &a[4]);
    };
    assert_eq!(ask(&active, &paired), lost);

    // Neither a corrupt block off the active chain nor a read error that can
    // pass takes the node out of Ready.
    let beside = |bc: &mut Node, a: &[Block; 6]| {
        let twin = pair(bc, a);
        corrupt(bc, &twin);
    };
    assert_eq!(ask(&beside, &paired), taken);
    let passing = |bc: &mut Node, a: &[Block; 6]| {
        pair(bc, a);
        let slot = slot_in(&bc.storage, &a[4]);
        bc.storage.unreadable.push(slot);
    };
    assert_eq!(ask(&passing, &paired), taken);
}

/// `everySlotTest`: any number of slots, one after the other; what comes back
/// makes the node a joiner.
#[test]
fn a_node_that_lost_every_slot_joins_again() {
    let (mut bc, a, r) = world();
    let all: Vec<&Block> = a.iter().chain(&r).collect();
    for block in &all {
        corrupt(&mut bc, block);
    }
    for block in &all {
        // A read during an earlier release may have met it already.
        if holds(&bc, block) {
            meet(&mut bc, block);
        }
    }
    assert!(!bc.is_ready());
    assert_eq!(bc.blocks.len(), 0);
    assert_eq!(bc.active_chain_head_idx, NONE_REF);
    for block in &all {
        take(&mut bc, block);
    }
    let fresh = intact(&all);
    assert_eq!(head_of(&bc), head_of(&fresh));
    assert_same_projection(&bc, &fresh, "joined");
}

/// Off the active chain the node stays Ready. The child above the lost block
/// waits for it, and the branch is judged and valued again when it returns.
#[test]
fn a_lost_side_slot_leaves_the_node_ready() {
    let (mut bc, a, r) = world();
    let tip = bc.blocks.find(4, &hash(&r[1])).unwrap();
    let value = bc.chain_heads.branch_value_of(tip);
    assert!(value.is_some_and(|value| value > 0));
    let head = head_of(&bc);
    corrupt(&mut bc, &r[0]);
    logging::listen();
    meet(&mut bc, &r[0]);
    // A lost slot is this record, not a storage error (DEC-645).
    logging::said(
        &["slot-released", "storage-error"],
        &[std::format!(
            "ERROR slot-released slot={} block={} active=false",
            slot_in(&bc.storage, &r[0]),
            logging::name(&r[0])
        )],
    );
    assert!(bc.is_ready());
    assert_eq!(head_of(&bc), head);
    assert!(!holds(&bc, &r[0]) && holds(&bc, &r[1]));
    assert!(
        bc.chain_heads
            .recovery_of(tip)
            .is_some_and(|(missing, _)| missing == hash(&r[0]))
    );
    let now = unpaced_now(&mut bc);
    let (outcome, _) = bc.on_tick(now);
    assert_eq!(
        outcome,
        TickOutcome::SendParentRecoveryRequest(ParentRecoveryRequest::new(hash(&r[0]), 3))
    );
    take(&mut bc, &r[0]);
    assert_eq!(head_of(&bc), head);
    assert_eq!(bc.chain_heads.branch_value_of(tip), value);
    let fresh = intact(&a.iter().chain(&r).collect::<Vec<_>>());
    assert_same_projection(&bc, &fresh, "after the side slot");

    // A lost tip leaves its parent the tip.
    corrupt(&mut bc, &r[1]);
    meet(&mut bc, &r[1]);
    assert!(bc.is_ready());
    let parent = bc.blocks.find(3, &hash(&r[0])).unwrap();
    assert!(bc.chain_heads.is_head(parent));
}

/// In Collecting the pass itself meets the slot: it is released in that call,
/// and the block that comes back completes the candidate.
#[test]
fn a_pass_that_meets_a_corrupt_slot_releases_it() {
    let (mut bc, a, _) = world();
    corrupt(&mut bc, &a[3]);
    bc.reentry_due = true;
    let now = unpaced_now(&mut bc);
    bc.on_tick(now);
    settled(&bc);
    assert!(!bc.is_ready() && !holds(&bc, &a[3]));
    take(&mut bc, &a[3]);
    assert_eq!(head_of(&bc), (5, hash(&a[5])));
}

/// A block that carries unspent outputs comes back with them and with the
/// state above it: one of its two outputs is spent there (AC5.6).
#[test]
fn a_lost_utxo_block_comes_back_with_its_outputs() {
    let spent = || {
        let (mut bc, mint) = faulty_utxo_genesis();
        let spend = utxo_tx(5, &[(4, 0, 60 + CX_FEE)], None, &[Err((1, 60))]);
        let b5 = by_top(&bc, &complex_tx_block(5, hash(&mint), 0, 0, &[&spend]));
        assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
        (bc, mint)
    };
    let (mut bc, mint) = spent();
    let idx = bc.blocks.find(4, &hash(&mint)).unwrap();
    let available = |bc: &Chain16<UtxoStorage>| {
        let idx = bc.blocks.find(4, &hash(&mint)).expect("held");
        [0, 1].map(|bit| bc.blocks.utxo_available(idx, bit))
    };
    assert_eq!(available(&bc), [Some(false), Some(true)]);
    let (fresh, _) = spent();
    bc.storage.failing_read_slot = idx;
    bc.storage.corrupt = true;
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    assert!(bc.view_retained(idx, &mut buf).is_none());
    let now = unpaced_now(&mut bc);
    bc.on_tick(now);
    assert!(!bc.is_ready());
    assert!(bc.blocks.get(idx).is_none());
    bc.storage.failing_read_slot = NONE_REF;
    assert_eq!(
        receive(&mut bc, &mint),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert!(bc.is_ready());
    assert_eq!(available(&bc), [Some(false), Some(true)]);
    assert_same_projection(&bc, &fresh, "the mint is back");
}

/// A slot whose content is lost is noted, the first one of a call; one that an
/// I/O error hides is not (DEC-584, DEC-616).
#[test]
fn a_lost_slot_is_noted_an_io_error_is_not() {
    for blank in [false, true] {
        let (mut bc, a, _) = world();
        bc.storage.blank = blank;
        let [first, second, io] = [&a[2], &a[3], &a[4]].map(|b| slot_in(&bc.storage, b));
        bc.storage.unreadable.push(io);
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        assert!(bc.read_slot(io, &mut buf).is_err());
        assert_eq!(bc.slot_faults.corrupt.get(), NONE_REF);
        bc.storage.corrupt.borrow_mut().extend([first, second]);
        assert!(bc.read_slot(first, &mut buf).is_err());
        assert!(bc.read_slot(second, &mut buf).is_err());
        assert_eq!(bc.slot_faults.corrupt.get(), first);
    }
}

/// DEC-616: an empty slot that holds no block is nobody's loss: the next call
/// drops the note, releases nothing and stays Ready.
#[test]
fn an_empty_slot_without_a_block_releases_nothing() {
    let (mut bc, a, r) = world();
    let free = bc.blocks.next_free_index().expect("room");
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let read = bc.read_slot(free, &mut buf);
    assert!(matches!(read, Err(StorageError::BlockAbsent)));
    let now = unpaced_now(&mut bc);
    bc.on_tick(now);
    settled(&bc);
    assert!(bc.is_ready());
    assert!(a.iter().chain(&r).all(|block| holds(&bc, block)));
}

/// Story 10.1, FR40: a query passes over a corrupt slot, notes it, and leaves
/// the release to the next state-changing call (DEC-588).
#[test]
fn a_query_leaves_the_release_to_the_next_call() {
    let (mut bc, a, _) = world();
    let first = |block: &Block| {
        let view = block.view();
        let txs = view.transactions().expect("transactions");
        txs.iter().next().expect("one").as_bytes().to_vec()
    };
    let (held, absent) = (first(&a[3]), transfer_tx(4, 0, 99));
    let ask = |bc: &Node, bytes: &[u8]| {
        bc.query_transaction_state(&TransactionView::from_bytes(bytes).expect("a transaction"))
    };
    corrupt(&mut bc, &a[4]);
    let blocks = bc.blocks.clone();
    assert_eq!(
        ask(&bc, absent.as_bytes()),
        Err(TxStateQueryError::Unreadable)
    );
    assert!(matches!(
        ask(&bc, &held),
        Ok(TransactionState::Confirmed { depth: 2, .. })
    ));
    assert!(blocks == bc.blocks, "nothing released by a query");
    assert_eq!(bc.slot_faults.corrupt.get(), slot_in(&bc.storage, &a[4]));
    let now = unpaced_now(&mut bc);
    bc.on_tick(now);
    settled(&bc);
    assert!(!holds(&bc, &a[4]));
    assert_eq!(ask(&bc, &held), Err(TxStateQueryError::NotReady));
}

/// Two corrupt slots met in one call: releasing the first reads its child, for
/// the hash of the missing parent, and finds the second.
#[test]
fn a_slot_met_during_a_release_goes_in_the_same_call() {
    let (mut bc, a, _) = world();
    corrupt(&mut bc, &a[2]);
    corrupt(&mut bc, &a[3]);
    meet(&mut bc, &a[2]);
    assert!(!holds(&bc, &a[2]) && !holds(&bc, &a[3]));
}

/// Every slot turning corrupt at every read of a call that extends, holds a
/// block or only ticks: the call leaves nothing noted, and the block is gone
/// exactly when a read met it.
#[test]
fn a_slot_can_turn_corrupt_at_any_read() {
    let (_, a, r) = grown();
    let side = alt(5, hash(&r[1]), 0, 1, 0, 9, false);
    // The last one switches: the walk back and the replay read blocks too.
    let r5 = rival_head(&a, &r);
    let mut met = 0;
    for arriving in [&a[6], &side, &r5] {
        for victim in a[..6].iter().chain(&r) {
            for reads in 0..50 {
                let (mut bc, _, _) = world();
                let idx = slot_in(&bc.storage, victim);
                bc.storage.fuse_corrupts = true;
                bc.storage.fuse.set((idx, reads));
                receive(&mut bc, arriving);
                // Before the check below, which reads the slots as well.
                let fused = bc.storage.fused.get();
                settled(&bc);
                if !fused {
                    let reclaimed = !holds(&bc, &r[0]) && !holds(&bc, &r[1]);
                    assert!(
                        holds(&bc, victim)
                            || reclaimed && r.iter().any(|b| hash(b) == hash(victim))
                    );
                    break;
                }
                met += 1;
                assert!(!holds(&bc, victim), "read {reads}");
            }
        }
    }
    assert!(met >= 6, "{met}");
}

/// DEC-587: every pending re-entry asks for the next tick at once, whatever set
/// it, and that tick consumes it. A slot that goes bad for good at any read, as
/// an I/O error, a failed hash or an empty slot, never makes the ticks repeat at one instant.
#[test]
fn a_bad_slot_never_spins_the_tick() {
    let (_, a, r) = grown();
    let r5 = rival_head(&a, &r);
    let mut met = 0;
    for (corrupts, blank) in [(false, false), (true, false), (true, true)] {
        for arriving in [None, Some(&a[6]), Some(&r5)] {
            for victim in a[..6].iter().chain(&r) {
                for reads in 0..50 {
                    let (mut bc, _, _) = world();
                    let idx = slot_in(&bc.storage, victim);
                    bc.storage.fuse_corrupts = corrupts;
                    bc.storage.blank = blank;
                    bc.storage.fuse.set((idx, reads));
                    let now = unpaced_now(&mut bc);
                    let next = match arriving {
                        Some(block) => bc.receive_block(block.view(), now).1,
                        None => {
                            bc.reentry_due = true;
                            let before = bc.begin_call(now);
                            let open = crate::api::creation::Creation::Open;
                            let next = bc.settle_call(before, now, open, false, None);
                            assert!(matches!(next, NextCall::At(at) if at == now));
                            next
                        }
                    };
                    assert_no_spin(&mut bc, next, now);
                    if !bc.storage.fused.get() {
                        break;
                    }
                    met += 1;
                }
            }
        }
    }
    assert!(met >= 90, "{met}");
}

/// FR59 says Ready only when the node is: block #1 turns corrupt after the pass,
/// at a read of the lock's cleanup or of the settling, and the release leaves
/// Ready in the same call.
#[test]
fn a_restart_answers_for_the_state_it_leaves() {
    let mut left = 0;
    // An earlier read fails the pass itself.
    for reads in 8..12 {
        let (mut bc, a, _) = world();
        let idx = slot_in(&bc.storage, &a[1]);
        bc.storage.fuse_corrupts = true;
        bc.storage.fuse.set((idx, reads));
        let (bc, outcome) = restarted(bc.storage);
        assert_eq!(outcome == InitOutcome::ResumedReady, bc.is_ready());
        left += usize::from(!bc.is_ready());
    }
    assert!(left > 0);
}

/// The block of a joiner's tentative configuration is corrupt: another one
/// supplies it, or none is held. Block #0 is the anchor of a collecting node:
/// released, it is admitted again.
#[test]
fn a_joiner_loses_its_configuration_or_its_anchor() {
    let a = active();
    let other = chain_config_block_from(1, [0xAB; 32], &mut window_config_builder(W6));
    for second in [None, Some(&other)] {
        let mut bc = node();
        for block in [Some(&a[1]), second].into_iter().flatten() {
            take(&mut bc, block);
        }
        assert!(!bc.is_ready() && bc.chain_config.tentative_content().is_some());
        corrupt(&mut bc, &a[1]);
        meet(&mut bc, &a[1]);
        assert_eq!(
            bc.chain_config.tentative_content().is_some(),
            second.is_some()
        );
        assert_eq!(
            bc.tentative_config_block_idx,
            second.map_or(NONE_REF, |block| slot_in(&bc.storage, block))
        );
        // Without a configuration a re-entry asked for earlier evaluates
        // nothing, and asks for no further call.
        bc.reentry_due = true;
        let now = unpaced_now(&mut bc);
        bc.on_tick(now);
        assert!(!bc.reentry_due);
    }
    let mut bc = node();
    take(&mut bc, &a[0]);
    assert_ne!(bc.active_chain_head_idx, NONE_REF);
    corrupt(&mut bc, &a[0]);
    meet(&mut bc, &a[0]);
    assert_eq!(bc.active_chain_head_idx, NONE_REF);
    for block in &a {
        take(&mut bc, block);
    }
    assert_eq!(head_of(&bc), (5, hash(&a[5])));
}

/// Whichever older block an extension has to read is corrupt — its vote step's
/// exit slot (`VoteRun::Unread`, deferred 896) among them: the extension waits
/// no longer than for the lost block. A slot that reads as empty is no
/// different: unnoticed, it stops the head for good (DEC-616).
#[test]
fn a_corrupt_slot_no_longer_blocks_an_extension() {
    for blank in [false, true] {
        an_extension_over_a_lost_slot(blank);
    }
}

fn an_extension_over_a_lost_slot(blank: bool) {
    let (fresh, a, _) = grown();
    let mut met = Vec::new();
    for lost in 0..6 {
        let (mut bc, _, _) = world();
        bc.storage.blank = blank;
        corrupt(&mut bc, &a[lost]);
        receive(&mut bc, &a[6]);
        settled(&bc);
        if bc.is_ready() {
            continue;
        }
        met.push(lost);
        assert!(!holds(&bc, &a[lost]));
        for block in [&a[6], &a[lost]] {
            if !holds(&bc, block) {
                take(&mut bc, block);
            }
        }
        assert_eq!(head_of(&bc), (6, hash(&a[6])), "#{lost}");
        assert_same_projection(&bc, &fresh, "with its extension");
    }
    assert_eq!(met, [1, 3], "the configuration and the exit at `a + H`");
}

/// Deferred 547: an FR3 pass that cannot read the tail block a step drops
/// ends as a local failure, at whichever of its reads: nothing is deleted and
/// no mark goes.
#[test]
fn a_pass_over_an_unreadable_dropped_slot_is_a_local_failure() {
    let (bc, a, _) = grown();
    let mut storage = bc.storage;
    let dropped = slot_in(&storage, &a[0]);
    let before = marks(&storage);
    let mut failed = 0;
    let mut ready = false;
    // The restart's own two reads, for the tree and for the link, come first:
    // a block they cannot read is left out (DEC-647).
    for reads in 2..50 {
        storage.fuse.set((dropped, reads));
        let (bc, _) = restarted(storage);
        assert!(a.iter().all(|block| holds(&bc, block)), "{reads}");
        assert_eq!(marks(&bc.storage), before);
        assert!(bc.storage.saved.is_empty());
        ready = bc.is_ready();
        if ready {
            break;
        }
        failed += 1;
        storage = bc.storage;
    }
    assert!(ready, "once every read succeeds");
    // The block's own step, the read as the dropped block.
    assert!(failed >= 2, "{failed}");
}

/// Deferred 676: over an ancestry it cannot read, Tier 2 still refuses a block
/// that breaks the slot rule, which reads the block alone; a clean one is a
/// local fault.
#[test]
fn tier2_judges_the_slot_rule_over_an_unreadable_ancestry() {
    let (mut bc, _, r) = world();
    let parent = bc.blocks.find(4, &hash(&r[1])).unwrap();
    let unclean = register(5, hash(&r[1]), 2, NODE_ONE_KEY);
    let clean = alt(5, hash(&r[1]), 0, 1, 0, 9, false);
    let head = bc.active_chain_head_idx;
    bc.storage
        .unreadable
        .extend((0..14).filter(|idx| *idx != head));
    let free = bc.blocks.next_free_index().expect("room");
    let mut judge = |block: &Block| {
        let view = block.view();
        bc.blocks
            .insert_at(free, BlockEntry::new(view.hash(), parent, view.sequence()));
        let verdict = bc.tier2_check(&view, free, parent);
        bc.blocks.delete(free);
        verdict
    };
    assert!(matches!(
        judge(&unclean),
        Err(ProcessingError::Invalid {
            reason: ValidationReason::SlotNotClean,
            ..
        })
    ));
    assert!(matches!(judge(&clean), Err(ProcessingError::StorageRead)));
}

// -- AC6: the restart's choice against the formal model -------------------------

/// [`Chain16`] with room for every tip of a corpus case: the model's instance
/// bounds neither table, so FR19 must not take part here.
type Unbound = Blockchain<
    Crypto,
    SupportStorage,
    TestConfig,
    16,
    16,
    TEST_MAX_BLOCKS,
    16,
    TEST_UTXO_BYTES,
    TEST_MEMPOOL_BYTES,
    TEST_MEMPOOL_ENTRIES,
>;

fn unbound(storage: SupportStorage) -> Unbound {
    let mut slot = core::mem::MaybeUninit::uninit();
    Unbound::init(
        &mut slot,
        Crypto::new([key_of(5); PRIVATE_KEY_SIZE])
            .ok()
            .expect("key"),
        storage,
        empty_chain_config(Unbound::BUILD_LIMITS),
        5,
        [0; moonblokz_crypto::PUBLIC_KEY_SIZE],
        crate::test_seed(0),
    );
    // SAFETY: `init` returned, so every field of `slot` is initialized.
    unsafe { slot.assume_init() }
}

/// One block of a corpus case, as the model has it.
struct Modelled {
    id: i32,
    parent: i32,
    seq: u32,
    value: u32,
    size: u32,
    hash: usize,
    marked: bool,
    kept: bool,
}

/// A block for `m` on `parent`: FR21's three keys are the model's — the header
/// value, one or two transfers, and a hash whose first four bits are the `rank`
/// of the model's hash among the case's. Every #1 is a configuration. The salt
/// of the hash is written over the signature, which no restart step before the
/// FR3 pass reads.
fn realised(m: &Modelled, parent: [u8; 32], rank: u8) -> Block {
    let template = if m.seq == 1 {
        chain_config_block_from(1, parent, &mut window_config_builder(W6))
    } else {
        tx_block(m.seq, parent, 0, |b| {
            for entry in 0..m.size {
                let tx = transfer_tx(m.seq, 0, u64::from(1 + entry));
                b.add_node_transfer(&tx).ok().expect("fits");
            }
        })
    };
    let mut bytes = resign(&template, 0, m.value, 1).serialized_bytes().to_vec();
    (0u32..)
        .map(|salt| {
            bytes[HEADER_SIZE - 8..HEADER_SIZE - 4].copy_from_slice(&m.id.to_le_bytes());
            bytes[HEADER_SIZE - 4..HEADER_SIZE].copy_from_slice(&salt.to_le_bytes());
            Block::from_bytes(&bytes).ok().expect("frames")
        })
        .find(|block| hash(block)[0] >> 4 == rank)
        .expect("a salt")
}

/// `restart_corpus.txt`: states of random traces of the model's `markLateW6`
/// (`moonblokz-model`, `corpus/restart_corpus.py`), each a store a restart can
/// find. The rebuilt tree and FR2's pick are the model's.
#[test]
fn the_restarts_choice_matches_the_model() {
    let mut decided = 0;
    for (number, line) in include_str!("restart_corpus.txt").lines().enumerate() {
        let (pick, rest) = line.split_once(' ').expect("a case");
        let pick: i32 = pick.parse().expect("an id");
        let mut case: Vec<Modelled> = rest
            .split(' ')
            .map(|block| {
                let field: Vec<i32> = block.split(':').map(|f| f.parse().unwrap()).collect();
                Modelled {
                    id: field[0],
                    parent: field[1],
                    seq: field[2] as u32,
                    value: field[3] as u32,
                    size: field[4] as u32,
                    hash: field[5] as usize,
                    marked: field[6] == 1,
                    kept: field[7] == 1,
                }
            })
            .collect();
        case.sort_by_key(|m| m.seq);
        decided += usize::from(case.iter().any(|m| !m.kept));

        let mut storage = SupportStorage::new();
        storage
            .init([1u8; PRIVATE_KEY_SIZE], 0, [0u8; INIT_PARAMS_SIZE])
            .ok()
            .expect("the test backend initializes");
        let mut built: Vec<(&Modelled, Block)> = Vec::new();
        for m in &case {
            let parent = built
                .iter()
                .find(|(other, _)| other.id == m.parent)
                // A gap: children of one lost block share its hash.
                .map_or([0xF0 | m.parent as u8; 32], |(_, block)| hash(block));
            let rank = case.iter().filter(|other| other.hash < m.hash).count() as u8;
            let block = if m.seq == 0 {
                genesis_zero_block(CURRENCY)
            } else {
                realised(m, parent, rank)
            };
            let idx = built.len() as u32;
            storage.save_block(idx, &block, false).ok().expect("saved");
            if m.marked {
                storage.mark_block(idx).ok().expect("marked");
            }
            built.push((m, block));
        }
        let mut bc = unbound(storage);
        let config = chain_config_block_from(1, [0; 32], &mut window_config_builder(W6));
        bc.chain_config
            .load_durable(config.view().payload())
            .ok()
            .expect("accepted");
        bc.rebuild_block_tree_from_storage();
        for (idx, (m, _)) in built.iter().enumerate() {
            assert_eq!(
                bc.blocks.get(idx as u32).is_some(),
                m.kept,
                "case {number}, block {}",
                m.id
            );
        }
        let picked = bc
            .evaluate_stopping_condition()
            .map_or(-1, |idx| built[idx as usize].0.id);
        assert_eq!(picked, pick, "case {number}");
    }
    assert!(decided >= 40, "{decided} cases show the marks at work");
}

/// DEC-653: the lowest block of a waiting branch that cannot be read when a
/// running node builds its heads again leaves the tree. The branch above it
/// asks for the hash of that block; before, it asked for an all-zero hash,
/// which no node can answer, and stayed useless until a restart.
#[test]
fn an_unreadable_tail_leaves_the_tree_of_a_running_node() {
    // The slot reads as failed, or fails its integrity check.
    for corrupts in [false, true] {
        let (mut bc, a, r) = world();
        // The active chain ends at #5; #6 is missing, #7 and #8 wait for it.
        let (mut other, _, _) = world();
        let six = balance_snapshot(&other, 6, hash(&a[5]));
        take(&mut other, &six);
        let seven = top_extension(&other, 0, 12);
        take(&mut other, &seven);
        let eight = top_extension(&other, 0, 13);
        take(&mut other, &eight);
        assert_eq!(head_of(&other), (8, hash(&eight)));
        take(&mut bc, &seven);
        take(&mut bc, &eight);
        let wanted = |bc: &mut Node, now| match bc.on_tick(now).0 {
            TickOutcome::SendParentRecoveryRequest(request) => (
                *request.missing_parent_hash(),
                request.claimed_parent_sequence(),
            ),
            _ => panic!("no request at {now}"),
        };
        assert_eq!(wanted(&mut bc, 10_000_000), (hash(&six), 6));

        if corrupts {
            corrupt(&mut bc, &seven);
        } else {
            let slot = slot_in(&bc.storage, &seven);
            bc.storage.unreadable.push(slot);
        }
        // Another slot is lost: its release builds the heads again.
        corrupt(&mut bc, &r[1]);
        meet(&mut bc, &r[1]);
        assert!(bc.is_ready());
        assert!(!holds(&bc, &r[1]) && !holds(&bc, &seven) && holds(&bc, &eight));
        assert_eq!(wanted(&mut bc, 900_000_000), (hash(&seven), 7));

        // The branch comes back to life with the two blocks it lacks.
        bc.storage.unreadable.clear();
        take(&mut bc, &seven);
        take(&mut bc, &six);
        bc.on_tick(1_900_000_000);
        assert_eq!(head_of(&bc), (8, hash(&eight)));
    }
}

/// DEC-653 (FR19) — a head table built while the lowest block of a waiting
/// branch cannot be read: the block leaves the tree, as at a restart, so no
/// request names a parent nobody knows. In Ready, on leaving Ready and in the
/// index repair. The branch is whole again when its blocks come.
#[test]
fn an_unreadable_lowest_block_leaves_a_running_node() {
    const ZERO: [u8; 32] = [0; 32];
    /// The parents asked for until nothing new is.
    fn asked(bc: &mut Node) -> Vec<[u8; 32]> {
        (1..6u64)
            .filter_map(|k| match bc.on_tick(k * 1_000_000_000).0 {
                TickOutcome::SendParentRecoveryRequest(r) => Some(*r.missing_parent_hash()),
                _ => None,
            })
            .collect()
    }
    for case in ["ready", "leaving", "repair"] {
        let (mut bc, a, r) = world();
        let six = balance_snapshot(&bc, 6, hash(&a[5]));
        // #1 drops out there: the configuration is due again.
        let seven = chain_config_block_from(7, hash(&six), &mut window_config_builder(W6));
        let eight = transfer(8, hash(&seven), 0, 13);
        for block in [&seven, &eight] {
            take(&mut bc, block);
        }
        let slot = slot_in(&bc.storage, &seven);
        bc.storage.unreadable.push(slot);
        super::logging::listen();
        match case {
            // Another slot is lost: its release rebuilds the heads.
            "ready" => {
                corrupt(&mut bc, &r[1]);
                meet(&mut bc, &r[1]);
                assert!(bc.is_ready());
            }
            "leaving" => {
                corrupt(&mut bc, &a[4]);
                meet(&mut bc, &a[4]);
                assert!(!bc.is_ready());
            }
            _ => {
                // #r1 names a freed slot: a defect no input makes.
                let low = bc.blocks.find(3, &hash(&r[0])).expect("held");
                assert!(bc.blocks.delete(low));
                bc.unlink_dangling_parents();
            }
        }
        assert!(!holds(&bc, &seven), "{case}: left the tree");
        assert!(holds(&bc, &eight), "{case}: its child stays");
        let line = std::format!(
            "DEBUG deleted first={} count=1 cause=unreadable",
            super::logging::name(&seven)
        );
        assert!(super::logging::heard_of(&line), "{case}");
        bc.storage.unreadable.clear();
        let asked = asked(&mut bc);
        assert!(!asked.contains(&ZERO), "{case}: {asked:02x?}");
        assert!(asked.contains(&hash(&seven)), "{case}: {asked:02x?}");
        if case == "ready" {
            receive(&mut bc, &seven);
            receive(&mut bc, &six);
            // FR9 lets one small block a time onto the head.
            for k in 10..14u64 {
                bc.on_tick(k * 1_000_000_000);
            }
            assert_eq!(head_of(&bc), (8, hash(&eight)), "whole again");
        }
    }

    // A slot found corrupt keeps its own way: record 13, not 11.
    let (mut bc, a, r) = world();
    let seven = transfer(7, [0xAB; 32], 0, 12);
    take(&mut bc, &seven);
    corrupt(&mut bc, &seven);
    corrupt(&mut bc, &r[1]);
    super::logging::listen();
    meet(&mut bc, &r[1]);
    let lines = super::logging::heard();
    assert!(!lines.iter().any(|line| line.contains("cause=unreadable")));
    let released = lines
        .iter()
        .filter(|l| l.contains(" slot-released "))
        .count();
    assert_eq!(released, if cfg!(feature = "logging") { 2 } else { 0 });
    assert!(!holds(&bc, &seven) && bc.is_ready());
    assert_eq!(head_of(&bc), (5, hash(&a[5])));
}
