//! Tests of `api/eviction.rs` (Story 9.6): the victim order, the exceptions
//! and what an eviction leaves behind, in a world whose block table and
//! `chain_heads` both fill.

use super::*;
use crate::api::eviction::Eviction;

/// The window and the horizon of this world (configuration §6 check 21).
const W: u32 = W6;
const H: u32 = 3;
/// The block table: exactly `W + 2·H` (check 16).
const BLOCKS: usize = (W + 2 * H) as usize;
/// The head table of every [`ChainCap`].
const HEADS: usize = 4;
type Small<S> = ChainCap<S, W, BLOCKS>;
const BYTES: usize = BLOCKS * MAX_BLOCK_SIZE + 8000;
type Memory = MemoryBackend<BYTES>;

/// The local node: registered at #3, so its own blocks verify.
const OWN: u32 = 1;

fn memory() -> Memory {
    memory_as(OWN)
}

fn memory_as(local: u32) -> Memory {
    let mut storage = Memory::new();
    storage
        .init(
            [key_of(local); PRIVATE_KEY_SIZE],
            local,
            [0u8; INIT_PARAMS_SIZE],
        )
        .ok()
        .expect("the test backend initializes");
    storage
}

fn failing() -> FailingReadStorage<BYTES> {
    FailingReadStorage {
        inner: memory(),
        failing_slot: NONE_REF,
        reads_left: core::cell::Cell::new(0),
        failures_left: core::cell::Cell::new(u32::MAX),
        attempts: core::cell::Cell::new(0),
        reads: core::cell::Cell::new(0),
    }
}

/// The active chain of this world: #0, #1 (the configuration), a transfer,
/// node #1's registration with a vote for it, and node #1's block, worth
/// `ACTIVE`. Side branches of a lower value never switch.
fn chain() -> [Block; 5] {
    let genesis = genesis_zero_block(CURRENCY);
    let config = chain_config_block_from(1, genesis.view().hash(), &mut window_config_builder(W));
    let two = transfer(2, config.view().hash(), 0, 7);
    let three = alt(3, two.view().hash(), 0, 0, 1, 7, true);
    let four = alt(4, three.view().hash(), 1, 1, 0, 8, false);
    [genesis, config, two, three, four]
}

/// The FR21 value of the active chain.
fn active_value() -> u64 {
    u64::from(vote_snapshot(1000))
}

/// Node #1 on [`chain`], Ready with head #4: five blocks, one entry.
fn world_on<S: StorageTrait>(storage: S) -> (Small<S>, [Block; 5]) {
    world_as(OWN, storage)
}

/// [`world_on`] with the local node `local`.
fn world_as<S: StorageTrait>(local: u32, storage: S) -> (Small<S>, [Block; 5]) {
    let mut bc: Small<S> = local_node_cap(local, storage);
    let blocks = chain();
    for block in &blocks {
        take(&mut bc, block);
    }
    assert!(bc.is_ready());
    assert_eq!(head_of(&bc), (4, blocks[4].view().hash()));
    assert_eq!(bc.active_branch_value, active_value());
    assert_eq!((bc.blocks.len(), bc.chain_heads.count()), (5, 1));
    (bc, blocks)
}

fn world() -> (Small<Memory>, [Block; 5]) {
    world_on(memory())
}

fn take<S: StorageTrait>(bc: &mut Small<S>, block: &Block) {
    let outcome = receive(bc, block);
    assert_eq!(
        outcome,
        ReceiveBlockOutcome::AcceptedSilently,
        "#{}",
        block.view().sequence()
    );
    consistent(bc);
}

fn holds<S: StorageTrait>(bc: &Small<S>, block: &Block) -> bool {
    let view = block.view();
    bc.blocks.find(view.sequence(), &view.hash()).is_some()
}

fn hash(block: &Block) -> [u8; 32] {
    block.view().hash()
}

/// A side block of `creator`, worth `value`.
fn side(seq: u32, prev: [u8; 32], value: u32, creator: u32, salt: u64) -> Block {
    resign(
        &transfer_vote(seq, prev, 0, 100 + salt, 1),
        creator,
        value,
        key_of(creator),
    )
}

/// A one-block branch waiting for a block nobody has, at `seq`.
fn orphan(seq: u32, creator: u32, salt: u64) -> Block {
    side(seq, [0xA0 + salt as u8; 32], 0, creator, salt)
}

/// Everything a refused block must leave as it was.
fn refused<S: StorageTrait>(bc: &mut Small<S>, block: &Block) {
    let blocks = bc.blocks.clone();
    let heads = bc.chain_heads.clone();
    let slots = slots_of(&bc.storage);
    let content = bc.chain_config.tentative_content().map(<[u8]>::to_vec);
    let named = bc.tentative_config_block_idx;
    logging::listen();
    assert_eq!(
        receive(bc, block),
        ReceiveBlockOutcome::Rejected(RejectReason::Unstorable)
    );
    assert!(logging::heard_of("result=refused cause=no-room"));
    assert!(blocks == bc.blocks, "the block table");
    assert!(heads == bc.chain_heads, "chain_heads");
    assert!(slots == slots_of(&bc.storage), "the storage");
    assert_eq!(
        content,
        bc.chain_config.tentative_content().map(<[u8]>::to_vec)
    );
    assert_eq!(named, bc.tentative_config_block_idx);
}

/// Admits `rivals` (three branches: the head table is full), then `new`, which
/// needs an entry; returns which of `rivals` went.
fn gone(rivals: [&Block; 3], new: &Block) -> [bool; 3] {
    let (mut bc, _) = world();
    for block in rivals {
        take(&mut bc, block);
    }
    assert_eq!(bc.chain_heads.count(), HEADS);
    take(&mut bc, new);
    assert!(holds(&bc, new));
    rivals.map(|block| !holds(&bc, block))
}

// -- AC3: the order ----------------------------------------------------------

/// Unconnected branches go first, the farthest from the head before the others
/// on either side of it, whatever the connected ones are worth.
#[test]
fn the_farthest_unconnected_branch_goes_first() {
    let c = chain();
    let light = side(3, hash(&c[2]), 1, 0, 1);
    let (near, far) = (orphan(6, 0, 2), orphan(9, 0, 3));
    let new = side(4, hash(&c[3]), 500, 0, 4);
    assert_eq!(gone([&light, &near, &far], &new), [false, false, true]);
    // Below the head counts as far as above it.
    let (below, above) = (orphan(2, 0, 2), orphan(5, 0, 3));
    assert_eq!(gone([&light, &above, &below], &new), [false, false, true]);
}

/// Equally far: the lower hash goes, not the lower sequence.
#[test]
fn equally_far_unconnected_branches_go_by_hash() {
    let c = chain();
    let light = side(3, hash(&c[2]), 1, 0, 1);
    let new = side(4, hash(&c[3]), 500, 0, 4);
    let mut lower_sequence_went = [false; 2];
    for salt in 2..18 {
        let (low, high) = (orphan(3, 0, salt), orphan(5, 0, salt + 20));
        let expected = hash(&low) < hash(&high);
        assert_eq!(
            gone([&light, &low, &high], &new),
            [false, expected, !expected]
        );
        lower_sequence_went[usize::from(expected)] = true;
    }
    assert_eq!(lower_sequence_went, [true; 2], "both cases occurred");
    // Nor the creator.
    let mut lower_creator_went = [false; 2];
    for salt in 2..18 {
        let (two, three) = (orphan(6, 2, salt), orphan(6, 3, salt + 20));
        let expected = hash(&two) < hash(&three);
        assert_eq!(
            gone([&light, &two, &three], &new),
            [false, expected, !expected]
        );
        lower_creator_went[usize::from(expected)] = true;
    }
    assert_eq!(lower_creator_went, [true; 2], "both cases occurred");
}

/// Connected branches: the value, then the tip sequence, then the tip creator,
/// then the hash — each one decides against the next.
#[test]
fn connected_branches_go_by_value_sequence_creator_and_hash() {
    let c = chain();
    let new = side(4, hash(&c[3]), 900, 0, 40);
    // The value: the lighter one has the higher sequence.
    let heavy = side(3, hash(&c[2]), 60, 0, 1);
    let light = side(4, hash(&c[3]), 50, 2, 2);
    let other = side(4, hash(&c[3]), 70, 2, 3);
    assert_eq!(gone([&heavy, &light, &other], &new), [false, true, false]);
    // The sequence, at equal values: the lower one has the higher creator.
    let low = side(3, hash(&c[2]), 50, 3, 1);
    let high = side(4, hash(&c[3]), 50, 2, 2);
    assert_eq!(gone([&high, &low, &other], &new), [false, true, false]);
    // The creator, in both hash orders; the hash, in both arrival orders.
    let mut creator_orders = [false; 2];
    for salt in 10..26 {
        let two = side(4, hash(&c[3]), 50, 2, salt);
        let three = side(4, hash(&c[3]), 50, 3, salt);
        assert_eq!(gone([&three, &two, &other], &new), [false, true, false]);
        creator_orders[usize::from(hash(&two) < hash(&three))] = true;

        let twin = side(4, hash(&c[3]), 50, 2, salt + 20);
        let first = hash(&two) < hash(&twin);
        assert_eq!(gone([&two, &twin, &other], &new), [first, !first, false]);
    }
    assert_eq!(creator_orders, [true; 2], "both cases occurred");
}

// -- AC3.3, AC10: branches on the active head ---------------------------------

/// `block` received at the active head's acceptance instant: FR9 holds it.
fn hold<S: StorageTrait>(bc: &mut Small<S>, block: &Block) {
    unpaced_now(bc);
    let now = bc.t_accept;
    let (outcome, _) = bc.receive_block(block.view(), now);
    assert!(matches!(outcome, ReceiveBlockOutcome::Deferred { .. }));
    let idx = slot(bc, block);
    assert_eq!(
        bc.blocks.get(idx).map(|e| e.status()),
        Some(BlockStatus::Stored),
        "held"
    );
    consistent(bc);
}

/// A valid extension of the active head #4 by node #0.
fn extension<S: StorageTrait>(bc: &Small<S>, salt: u64) -> Block {
    assert_eq!(head_of(bc).0, 4);
    next_block(bc, salt)
}

/// The branch that starts at a held child of the active head ranks with the
/// active value, though its own entry holds none (DEC-562): the heavier side
/// branches go before it.
#[test]
fn a_held_child_ranks_with_the_active_value() {
    let (mut bc, c) = world();
    let child = extension(&bc, 1);
    hold(&mut bc, &child);
    let sides: std::vec::Vec<Block> = (0..5)
        .map(|n| side(4, hash(&c[3]), 1000 + n, 0, 10 + u64::from(n)))
        .collect();
    for block in &sides {
        take(&mut bc, block);
    }
    assert_eq!(kept(&bc, &sides), [false, false, true, true, true]);
    assert!(holds(&bc, &child));

    // For a slot too, where the child alone could go.
    let (mut bc, c) = world();
    hold(&mut bc, &child);
    let light = run(3, hash(&c[2]), 20, &[0; 3], 1);
    let own = run(3, hash(&c[2]), 1, &[OWN; 3], 10);
    take_all(&mut bc, &light);
    take_all(&mut bc, &own);
    assert_eq!(bc.blocks.len(), BLOCKS);
    take(&mut bc, &side(4, hash(&c[3]), 1, 0, 20));
    assert_eq!(kept(&bc, &light), [false; 3]);
    assert!(holds(&bc, &child));
}

/// The only child branch of the active head goes for an entry only to another
/// child of it (DEC-568); then both facts of DEC-562 show: the second child
/// takes an entry of its own.
#[test]
fn the_only_child_of_the_head_goes_only_to_another_child() {
    let (mut bc, c) = world();
    let first = extension(&bc, 1);
    hold(&mut bc, &first);
    assert_eq!(bc.chain_heads.count(), 1, "it took the head's entry");
    for salt in 1..=3 {
        take(&mut bc, &side(3, hash(&c[2]), 10, OWN, salt));
    }
    assert_eq!(bc.chain_heads.count(), HEADS);
    refused(&mut bc, &side(4, hash(&c[3]), 900, 0, 9));
    let second = extension(&bc, 2);
    hold(&mut bc, &second);
    assert!(holds(&bc, &second) && !holds(&bc, &first));

    // With room both children are held, each with an entry.
    let (mut bc, _) = world();
    hold(&mut bc, &first);
    hold(&mut bc, &second);
    assert_eq!(bc.chain_heads.count(), 2);
}

/// The held child is the last thing left for a slot: the entry returns to the
/// active head (DEC-562).
#[test]
fn a_head_left_childless_takes_its_entry_back() {
    let (mut bc, c) = world();
    let child = extension(&bc, 1);
    hold(&mut bc, &child);
    for salt in 1..=3 {
        let low = side(3, hash(&c[2]), 10, OWN, salt);
        take(&mut bc, &low);
        take(&mut bc, &side(4, hash(&low), 10, OWN, 20 + salt));
    }
    assert_eq!(bc.blocks.len(), BLOCKS);
    // An own fork on an own branch: it needs a slot and an entry, and the
    // head's child frees the slot only.
    let on = slot(&bc, &child);
    let parent = bc.blocks.get(on).expect("held").parent_ref();
    assert_eq!(parent, bc.active_chain_head_idx);
    refused(&mut bc, &side(4, hash(&c[3]), 10, OWN, 30));
    // An extension of one of the own branches needs a slot only.
    let tip = (0..BLOCKS as u32)
        .find(|&i| {
            bc.blocks
                .get(i)
                .is_some_and(|e| e.sequence() == 4 && !e.is_on_active_chain())
        })
        .and_then(|i| bc.blocks.get(i))
        .map(|e| *e.hash())
        .expect("an own tip");
    take(&mut bc, &side(5, tip, 10, OWN, 31));
    assert!(!holds(&bc, &child));
    assert!(bc.chain_heads.is_head(bc.active_chain_head_idx));
}

/// The active head stays when its only child branch goes, also when another
/// node made it.
#[test]
fn a_foreign_active_head_stays_under_its_evicted_child() {
    let (mut bc, c) = world_as(3, memory());
    let child = extension(&bc, 1);
    hold(&mut bc, &child);
    let own = [10, 20, 30].map(|salt| run(6, [salt as u8; 32], 0, &[3, 3], salt));
    for blocks in &own {
        take_all(&mut bc, blocks);
    }
    assert_eq!((bc.blocks.len(), bc.chain_heads.count()), (BLOCKS, HEADS));
    take(&mut bc, &side(8, hash(&own[0][1]), 0, 3, 40));
    assert!(!holds(&bc, &child));
    assert_eq!(head_of(&bc), (4, hash(&c[4])));
}

// -- AC4: own blocks ---------------------------------------------------------

/// A chain of side blocks on `prev`, one per creator, each worth `value`.
fn run(seq: u32, prev: [u8; 32], value: u32, creators: &[u32], salt: u64) -> std::vec::Vec<Block> {
    let mut blocks: std::vec::Vec<Block> = std::vec::Vec::new();
    for (n, creator) in creators.iter().enumerate() {
        let prev = blocks.last().map_or(prev, hash);
        blocks.push(side(seq + n as u32, prev, value, *creator, salt + n as u64));
    }
    blocks
}

fn take_all<S: StorageTrait>(bc: &mut Small<S>, blocks: &[Block]) {
    for block in blocks {
        take(bc, block);
    }
}

/// Which of `blocks` are held.
fn kept<S: StorageTrait>(bc: &Small<S>, blocks: &[Block]) -> std::vec::Vec<bool> {
    blocks.iter().map(|b| holds(bc, b)).collect()
}

/// At the head table a branch with an own block in its unshared part is no
/// victim; when nothing else is left, the block is refused.
#[test]
fn an_own_branch_never_gives_its_entry() {
    let c = chain();
    let own_tip = side(4, hash(&c[3]), 1, OWN, 1);
    let heavier = side(4, hash(&c[3]), 90, 0, 2);
    let other = side(4, hash(&c[3]), 95, 0, 3);
    let new = side(3, hash(&c[2]), 900, 0, 4);
    assert_eq!(
        gone([&own_tip, &heavier, &other], &new),
        [false, true, false]
    );
    let (mut bc, _) = world();
    // An own block below the tip protects the branch as well.
    let low = run(3, hash(&c[2]), 1, &[OWN, 0], 5);
    take_all(&mut bc, &low);
    take(&mut bc, &own_tip);
    take(&mut bc, &side(3, hash(&c[2]), 1, OWN, 8));
    refused(&mut bc, &new);
}

/// Several forks on one own block: all but the last may go for an entry.
#[test]
fn of_several_forks_on_an_own_block_the_last_stays() {
    let (mut bc, c) = world();
    let own = side(3, hash(&c[2]), 1, OWN, 1);
    let forks = [side(4, hash(&own), 1, 0, 2), side(4, hash(&own), 2, 0, 3)];
    take(&mut bc, &own);
    take_all(&mut bc, &forks);
    take(&mut bc, &side(3, hash(&c[2]), 1, OWN, 4));
    assert_eq!(bc.chain_heads.count(), HEADS);
    take(&mut bc, &side(3, hash(&c[2]), 1, OWN, 5));
    assert_eq!(kept(&bc, &forks), [false, true]);
    refused(&mut bc, &side(3, hash(&c[2]), 900, 0, 6));
}

/// For a slot a connected branch gives up the blocks above its topmost own
/// block; the entry moves there with the value of what is left. A branch with
/// an own tip gives nothing.
#[test]
fn for_a_slot_a_branch_goes_down_to_its_own_block() {
    let (mut bc, c) = world();
    let light = run(4, hash(&c[3]), 3, &[OWN, 0, 0], 1);
    let heavy = run(3, hash(&c[2]), 20, &[0, 0, 0, 0], 10);
    take_all(&mut bc, &light);
    take_all(&mut bc, &heavy);
    assert_eq!(bc.blocks.len(), BLOCKS);
    let new = side(4, hash(&c[3]), 900, 0, 20);
    take(&mut bc, &new);
    assert_eq!(kept(&bc, &light), [true, false, false]);
    assert_eq!(kept(&bc, &heavy), [true; 4]);
    let tip = slot(&bc, &light[0]);
    assert_eq!(bc.chain_heads.branch_value_of(tip), Some(3));
    assert_eq!(
        bc.blocks.get(tip).map(|e| e.status()),
        Some(BlockStatus::Connected)
    );
    // One slot is left; then the own tip is passed over and `heavy` goes.
    take(&mut bc, &side(5, hash(&new), 1, 0, 21));
    assert_eq!(bc.blocks.len(), BLOCKS);
    let next = extension(&bc, 22);
    take(&mut bc, &next);
    assert_eq!(head_of(&bc), (5, hash(&next)));
    assert!(holds(&bc, &light[0]));
    assert_eq!(kept(&bc, &heavy), [false; 4]);
}

/// A block whose header cannot be read counts as own.
#[test]
fn an_unreadable_block_counts_as_own() {
    let (mut bc, c) = world_on(failing());
    let light = side(3, hash(&c[2]), 1, 0, 1);
    let next = side(3, hash(&c[2]), 2, 0, 2);
    let last = side(3, hash(&c[2]), 3, 0, 3);
    for block in [&light, &next, &last] {
        take(&mut bc, block);
    }
    bc.storage.failing_slot = slot(&bc, &light);
    take(&mut bc, &side(4, hash(&c[3]), 900, 0, 4));
    assert!(holds(&bc, &light) && !holds(&bc, &next) && holds(&bc, &last));
}

/// A tie whose tip creators cannot both be read falls to the hash.
#[test]
fn an_unreadable_creator_leaves_the_tie_to_the_hash() {
    let mut orders = [[false; 2]; 2];
    for salt in 0..24 {
        let (mut bc, c) = world_on(failing());
        let two = side(4, hash(&c[3]), 50, 2, 10 + salt);
        let three = side(4, hash(&c[3]), 50, 3, 10 + salt);
        for block in [&two, &three, &side(4, hash(&c[3]), 70, 0, 9)] {
            take(&mut bc, block);
        }
        // One failed read: the order's. The own check then reads it.
        bc.storage.failing_slot = slot(&bc, [&two, &three][salt as usize % 2]);
        bc.storage.failures_left.set(1);
        take(&mut bc, &side(4, hash(&c[3]), 900, 0, 8));
        let two_first = hash(&two) < hash(&three);
        assert_eq!(
            (holds(&bc, &two), holds(&bc, &three)),
            (!two_first, two_first)
        );
        orders[salt as usize % 2][usize::from(two_first)] = true;
    }
    assert_eq!(orders, [[true; 2]; 2], "every case occurred");
}

/// A side branch nobody could judge yet ranks among the connected ones with
/// the value its entry holds (DEC-570), not among the unconnected ones.
#[test]
fn an_unjudged_side_branch_ranks_with_its_entry() {
    for (value, expected) in [(50, [true, false]), (30, [false, true])] {
        let (mut bc, c) = world();
        let judged = side(4, hash(&c[3]), 40, 0, 1);
        let unjudged = side(4, hash(&c[3]), value, 0, 2);
        for block in [&judged, &unjudged, &side(4, hash(&c[3]), 70, 0, 3)] {
            take(&mut bc, block);
        }
        // As a read failure at its judgement leaves it.
        let idx = slot(&bc, &unjudged);
        bc.blocks.set_status(idx, BlockStatus::Stored);
        take(&mut bc, &side(4, hash(&c[3]), 900, 0, 4));
        assert_eq!([!holds(&bc, &judged), !holds(&bc, &unjudged)], expected);
    }
}

/// In Ready an own block at or below `S_tail` is no longer exempt.
#[test]
fn an_own_block_below_the_window_may_go() {
    for (below, sequence) in [(true, 2), (false, 3)] {
        let (mut bc, c) = world();
        take(&mut bc, &orphan(sequence, OWN, 1));
        for salt in 2..4 {
            take(&mut bc, &side(3, hash(&c[2]), 10, OWN, salt));
        }
        // White box: the window starts at #2.
        bc.snake_chain_tail_idx = slot(&bc, &c[2]);
        let new = side(4, hash(&c[3]), 900, 0, 9);
        let parent = bc.blocks.find(3, &hash(&c[3]));
        let plan = bc.plan_eviction(&hash(&new), 4, parent);
        assert_eq!(
            matches!(plan, Ok(Eviction::BeforeEntry(_))),
            below,
            "#{sequence}"
        );
    }
}

/// No block is read while both tables have room. Without a tie the own check
/// reads a block off the active chain at most once per table that needs room
/// (AC4.6), and a last resort does not read again what the ordinary choice
/// refused. Each tie in value and tip sequence adds two creator reads.
#[test]
fn a_decision_reads_only_blocks_off_the_active_chain() {
    let (mut bc, c) = world_on(failing());
    let plan = |bc: &Small<FailingReadStorage<BYTES>>, block: &Block, parent: &Block| {
        let before = bc.storage.reads.get();
        let parent = bc.blocks.find(parent.view().sequence(), &hash(parent));
        let plan = bc.plan_eviction(&hash(block), block.view().sequence(), parent);
        (plan, bc.storage.reads.get() - before)
    };
    let new = side(4, hash(&c[3]), 900, 0, 40);
    take_all(&mut bc, &run(3, hash(&c[2]), 1, &[OWN, 0, 0], 1));
    take_all(&mut bc, &run(3, hash(&c[2]), 2, &[OWN, 0], 10));
    let (room, reads) = plan(&bc, &new, &c[3]);
    assert!(matches!(room, Ok(Eviction::None)));
    assert_eq!(reads, 0);
    take_all(&mut bc, &run(3, hash(&c[2]), 3, &[OWN, 0], 20));
    assert_eq!((bc.blocks.len(), bc.chain_heads.count()), (BLOCKS, HEADS));
    // Every branch stands on an own block. For the entry all seven are read
    // and none goes; for the slot the lightest gives its two foreign blocks,
    // which would not free the entry.
    let (both, reads) = plan(&bc, &new, &c[3]);
    assert!(both.is_err());
    assert_eq!(reads, 7 + 3);
    let tip = bc.blocks.get(bc.active_chain_head_idx).expect("head");
    assert_eq!(tip.sequence(), 4);
    let (slot_only, reads) = plan(&bc, &extension(&bc, 1), &c[4]);
    assert!(matches!(slot_only, Ok(Eviction::BeforeSlot(_))));
    assert_eq!(reads, 3);

    let (mut bc, c) = world_on(failing());
    take_all(&mut bc, &run(3, hash(&c[2]), 9, &[0, OWN, 0, OWN], 1));
    take_all(&mut bc, &run(4, hash(&c[3]), 1, &[OWN; 3], 10));
    let stray = orphan(9, 0, 21);
    let (none, reads) = plan(&bc, &stray, &stray);
    assert!(none.is_err());
    assert_eq!(reads, 2, "the two own tips");

    // A side branch as good as the active head: no tie is decided against it.
    let (mut bc, c) = world_on(failing());
    // One that loses the tie for the head, too.
    let twin = (30..)
        .map(|salt| side(4, hash(&c[3]), active_value() as u32, 0, salt))
        .find(|twin| hash(twin) > hash(&c[4]))
        .expect("a higher hash");
    take(&mut bc, &twin);
    take_all(&mut bc, &run(3, hash(&c[2]), 1, &[OWN; 3], 1));
    take_all(&mut bc, &run(3, hash(&c[2]), 2, &[OWN; 3], 10));
    let tie = bc.chain_heads.branch_value_of(slot(&bc, &twin));
    assert_eq!(tie, Some(active_value()));
    let (entry, reads) = plan(&bc, &stray, &stray);
    assert!(matches!(entry, Ok(Eviction::BeforeSlot(_))));
    assert_eq!(reads, 3, "two own tips and the twin");
}

// -- AC5: the arriving block's kin -------------------------------------------

/// For an entry the lightest branch goes down to the arriving block's parent,
/// for a slot it is passed over (DEC-555).
#[test]
fn the_parent_of_the_arriving_block_stays() {
    let (mut bc, c) = world();
    let light = run(3, hash(&c[2]), 1, &[0, 0], 1);
    take_all(&mut bc, &light);
    let others = [
        side(3, hash(&c[2]), 50, 0, 10),
        side(3, hash(&c[2]), 60, 0, 11),
    ];
    take_all(&mut bc, &others);
    assert_eq!(bc.chain_heads.count(), HEADS);
    let fork = side(4, hash(&light[0]), 1, 0, 12);
    take(&mut bc, &fork);
    assert_eq!(kept(&bc, &light), [true, false]);
    assert_eq!(kept(&bc, &others), [true, true]);

    // The block table: eight blocks and a heavier four-block branch.
    let (mut bc, c) = world();
    let light = run(3, hash(&c[2]), 1, &[0, 0, 0], 1);
    let heavy = run(3, hash(&c[2]), 20, &[0, 0, 0, 0], 10);
    take_all(&mut bc, &light);
    take_all(&mut bc, &heavy);
    assert_eq!(bc.blocks.len(), BLOCKS);
    // On the tip (`extendVictimTest`) and on an interior block.
    for (seq, parent) in [(6, &light[2]), (5, &light[1])] {
        let (mut bc, _) = world();
        take_all(&mut bc, &light);
        take_all(&mut bc, &heavy);
        take(&mut bc, &side(seq, hash(parent), 1, 0, 30));
        assert_eq!(kept(&bc, &light), [true; 3], "#{seq}");
        assert_eq!(kept(&bc, &heavy), [false; 4], "#{seq}");
    }
    // Off the condition: an unrelated block takes the light one.
    take(&mut bc, &side(4, hash(&c[3]), 1, 0, 31));
    assert_eq!(kept(&bc, &light), [false; 3]);
    assert_eq!(kept(&bc, &heavy), [true; 4]);
}

/// The blocks #5 and #6 on the head of [`world`] — a transfer and the balance
/// replay the drop of #0 obliges — from a node that saw them in order.
fn ahead() -> [Block; 2] {
    let (mut bc, _) = world();
    let five = extension(&bc, 1);
    take(&mut bc, &five);
    let six = next_block(&bc, 2);
    take(&mut bc, &six);
    assert_eq!(head_of(&bc), (6, hash(&six)));
    [five, six]
}

/// Node #0's valid next block on the active head: at #6 the balance replay the
/// drop of #0 obliges, below it a transfer that leaves node #0 the top.
fn next_block<S: StorageTrait>(bc: &Small<S>, salt: u64) -> Block {
    let (seq, prev) = head_of(bc);
    if bc.next_obligation == Some(TailObligation::Balance) {
        return by_top(bc, &canonical_balance_mined(bc, seq + 1, prev, 0));
    }
    by_top(bc, &alt(seq + 1, prev, 0, 0, 0, 500 + salt, false))
}

/// A branch that waits for the arriving block goes after the connected ones
/// (`waitingChildTest`), and is an ordinary, first victim of any other block.
#[test]
fn a_waiting_branch_stays_while_another_can_go() {
    let next = ahead();
    let c = chain();
    let heavy = run(3, hash(&c[2]), 20, &[0, 0, 0, 0], 10);
    let light = run(3, hash(&c[2]), 1, &[0, 0], 1);
    let fill = |bc: &mut Small<Memory>| {
        take(bc, &next[1]);
        take_all(bc, &heavy);
        take_all(bc, &light);
        assert_eq!(bc.blocks.len(), BLOCKS);
    };
    let (mut bc, _) = world();
    fill(&mut bc);
    take(&mut bc, &next[0]);
    assert_eq!(kept(&bc, &light), [false, false]);
    assert_eq!(head_of(&bc), (6, hash(&next[1])), "linked and taken");

    let (mut bc, _) = world();
    fill(&mut bc);
    let other = extension(&bc, 5);
    take(&mut bc, &other);
    assert!(!holds(&bc, &next[1]));
    assert_eq!(kept(&bc, &light), [true, true]);
}

/// Waiting needs all three: unconnected, the hash, one sequence above.
#[test]
fn waiting_names_the_hash_and_the_sequence() {
    let (mut bc, c) = world();
    let wait = orphan(6, 0, 1);
    take(&mut bc, &wait);
    let connected = side(4, hash(&c[3]), 1, 0, 2);
    take(&mut bc, &connected);
    let missing = [0xA1; 32];
    let heads = &bc.chain_heads;
    let idx = slot(&bc, &wait);
    assert!(heads.waits_for(&bc.blocks, idx, &missing, 5));
    assert!(!heads.waits_for(&bc.blocks, idx, &missing, 4));
    assert!(!heads.waits_for(&bc.blocks, idx, &[0xA2; 32], 5));
    assert!(!heads.waits_for(&bc.blocks, slot(&bc, &connected), &hash(&c[3]), 3));
}

// -- AC6: last resorts -------------------------------------------------------

/// Only branches that wait for the block are left: the farthest gives its tip
/// block, the lower hash of two; an own tip gives nothing.
#[test]
fn a_waiting_branch_gives_its_tip_as_a_last_resort() {
    let mut orders = [false; 2];
    for (far_creator, salts) in [(0, 0..8), (OWN, 0..1)] {
        for salt in salts {
            let (mut bc, _) = world();
            let five = extension(&bc, 1);
            // Seven blocks above the missing #5, with the tips #9, #9, #8.
            let trunk = run(6, hash(&five), 0, &[0, 0], 50);
            let one = run(8, hash(&trunk[1]), 0, &[0, far_creator], 100 + 10 * salt);
            let two = run(8, hash(&trunk[1]), 0, &[0, far_creator], 300 + 10 * salt);
            let short = run(8, hash(&trunk[1]), 0, &[0], 60);
            for blocks in [&trunk, &one, &two, &short] {
                take_all(&mut bc, blocks);
            }
            assert_eq!((bc.blocks.len(), bc.chain_heads.count()), (BLOCKS, HEADS));
            // White box: the plan alone. The taken #6 is no balance replay, so
            // the admission would go on and delete the whole branch.
            let parent = Some(bc.active_chain_head_idx);
            let Ok(Eviction::BeforeSlot(victim)) = bc.plan_eviction(&hash(&five), 5, parent) else {
                panic!("a slot is needed");
            };
            bc.evict(victim, crate::logging::no_name());
            consistent(&bc);
            let first = hash(&one[1]) < hash(&two[1]);
            assert_eq!(kept(&bc, &trunk), [true, true]);
            assert_eq!([holds(&bc, &one[0]), holds(&bc, &two[0])], [true, true]);
            if far_creator == OWN {
                assert_eq!([holds(&bc, &one[1]), holds(&bc, &two[1])], [true, true]);
                assert!(!holds(&bc, &short[0]));
            } else {
                assert_eq!([holds(&bc, &one[1]), holds(&bc, &two[1])], [!first, first]);
                assert!(holds(&bc, &short[0]));
                orders[usize::from(first)] = true;
            }
        }
    }
    assert_eq!(orders, [true; 2], "both cases occurred");
}

/// Own blocks fill every spare slot (`ownFillsTest`): the own branch that
/// forks lowest goes whole for an extension of the active head, and for
/// nothing else.
#[test]
fn the_lowest_own_branch_yields_to_the_active_chain() {
    let (mut bc, c) = world();
    // The lower fork is the heavier and higher one.
    let low = run(3, hash(&c[2]), 9, &[0, OWN, 0, OWN], 1);
    let high = run(4, hash(&c[3]), 1, &[OWN, OWN, OWN], 10);
    take_all(&mut bc, &low);
    take_all(&mut bc, &high);
    assert_eq!(bc.blocks.len(), BLOCKS);
    refused(&mut bc, &side(4, hash(&c[3]), 1, 0, 20));
    refused(&mut bc, &orphan(9, 0, 21));
    let next = extension(&bc, 22);
    take(&mut bc, &next);
    assert_eq!(head_of(&bc), (5, hash(&next)));
    assert_eq!(kept(&bc, &low), [false; 4]);
    assert_eq!(kept(&bc, &high), [true; 3]);
}

/// Equal forks: the lower tip, then the lower hash. A branch that waits for
/// the extension yields last, though the other ones lie higher.
#[test]
fn own_branches_of_one_fork_yield_by_tip_and_hash() {
    let (mut bc, c) = world();
    let long = run(4, hash(&c[3]), 1, &[OWN; 3], 1);
    let short = run(4, hash(&c[3]), 5, &[OWN; 2], 10);
    take_all(&mut bc, &long);
    take_all(&mut bc, &short);
    take_all(&mut bc, &run(8, [0xB1; 32], 0, &[OWN; 2], 60));
    assert_eq!(bc.blocks.len(), BLOCKS);
    let five = extension(&bc, 22);
    take(&mut bc, &five);
    assert_eq!(kept(&bc, &long), [true; 3]);
    assert_eq!(kept(&bc, &short), [false; 2]);

    let mut orders = [false; 2];
    for salt in 0..10 {
        let (mut bc, c) = world();
        let one = run(4, hash(&c[3]), 1, &[OWN; 3], 100 + 10 * salt);
        let two = run(4, hash(&c[3]), 1, &[OWN; 3], 300 + 10 * salt);
        take_all(&mut bc, &one);
        take_all(&mut bc, &two);
        take(&mut bc, &orphan(9, OWN, 1));
        take(&mut bc, &five);
        let first = hash(&one[2]) < hash(&two[2]);
        assert_eq!(kept(&bc, &one), [!first; 3]);
        assert_eq!(kept(&bc, &two), [first; 3]);
        orders[usize::from(first)] = true;
    }
    assert_eq!(orders, [true; 2], "both cases occurred");

    let (mut bc, _) = world();
    let waiting = run(6, hash(&five), 0, &[OWN; 4], 50);
    let higher = run(8, [0xB1; 32], 0, &[OWN; 2], 60);
    take_all(&mut bc, &waiting);
    take_all(&mut bc, &higher);
    take(&mut bc, &orphan(9, OWN, 1));
    assert_eq!(bc.blocks.len(), BLOCKS);
    // White box, as above.
    let parent = Some(bc.active_chain_head_idx);
    let Ok(Eviction::BeforeSlot(victim)) = bc.plan_eviction(&hash(&five), 5, parent) else {
        panic!("a slot is needed");
    };
    bc.evict(victim, crate::logging::no_name());
    consistent(&bc);
    assert_eq!(kept(&bc, &waiting), [true; 4]);
    assert_eq!(kept(&bc, &higher), [false; 2]);
}

// -- AC7: one eviction, chosen before anything changes -----------------------

/// A slot and an entry are missing (`bothFullTest`): one whole branch frees
/// both, though the block table's own victim is only a tip.
#[test]
pub(super) fn one_eviction_frees_the_slot_and_the_entry() {
    let (mut bc, c) = world();
    let near = run(6, [0xB1; 32], 0, &[0, 0], 1);
    let far = run(8, [0xB2; 32], 0, &[0, 0], 10);
    let light = run(3, hash(&c[2]), 1, &[0, 0, 0], 20);
    for blocks in [&near, &far, &light] {
        take_all(&mut bc, blocks);
    }
    assert_eq!((bc.blocks.len(), bc.chain_heads.count()), (BLOCKS, HEADS));
    logging::listen();
    let newcomer = side(4, hash(&c[3]), 1, 0, 30);
    take(&mut bc, &newcomer);
    logging::said(
        &["evicted"],
        &[std::format!(
            "DEBUG evicted tip={} count=2 value=none room_for={}",
            logging::name(&far[1]),
            logging::name(&newcomer)
        )],
    );
    assert_eq!(kept(&bc, &far), [false, false]);
    assert_eq!(kept(&bc, &near), [true, true]);
    assert_eq!(kept(&bc, &light), [true; 3]);
}

/// Without a victim at `chain_heads` the block table's goes, if every tip then
/// has an entry (DEC-566): the own branch that yields to an extension, beside
/// an own held child of the head. A victim that frees the slot only does not
/// serve.
#[test]
fn the_slot_victim_serves_when_it_frees_the_entry_too() {
    // Node #0 is the local node: it made both extensions of the head.
    const OWN: u32 = 0;
    let world = || world_as(OWN, memory_as(OWN));
    let (mut bc, c) = world();
    let (held, five) = (extension(&bc, 1), extension(&bc, 2));
    hold(&mut bc, &held);
    let low = run(3, hash(&c[2]), 1, &[OWN; 2], 1);
    let trimmed = run(4, hash(&c[3]), 1, &[OWN, 2], 10);
    let high = run(4, hash(&c[3]), 9, &[OWN; 2], 20);
    for blocks in [&low, &trimmed, &high] {
        take_all(&mut bc, blocks);
    }
    assert_eq!((bc.blocks.len(), bc.chain_heads.count()), (BLOCKS, HEADS));
    // The slot's ordinary victim is the foreign tip of `trimmed`, whose entry
    // would move to the own block below.
    refused(&mut bc, &five);

    let (mut bc, _) = world();
    hold(&mut bc, &held);
    for blocks in [&low, &high] {
        take_all(&mut bc, blocks);
    }
    let last = run(4, hash(&c[3]), 1, &[OWN; 2], 30);
    take_all(&mut bc, &last);
    assert_eq!((bc.blocks.len(), bc.chain_heads.count()), (BLOCKS, HEADS));
    take(&mut bc, &five);
    assert!(holds(&bc, &five) && holds(&bc, &held));
    assert_eq!(kept(&bc, &low), [false; 2]);
    assert_eq!(kept(&bc, &high), [true; 2]);
    assert_eq!(kept(&bc, &last), [true; 2]);
}

/// A full block table: an invalid extension costs one victim, the next one
/// finds the slot free (AC7.5).
#[test]
fn a_second_invalid_block_costs_nothing() {
    let (mut bc, c) = world();
    let light = run(3, hash(&c[2]), 1, &[0, 0, 0], 1);
    let heavy = run(3, hash(&c[2]), 20, &[0, 0, 0, 0], 10);
    take_all(&mut bc, &light);
    take_all(&mut bc, &heavy);
    for salt in 0..2 {
        // Worth more than its creator's votes (I-09).
        let bad = side(5, hash(&c[4]), 900, 0, 30 + salt);
        assert_eq!(
            receive(&mut bc, &bad),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
        );
        consistent(&bc);
        assert_eq!(kept(&bc, &light), [false; 3]);
        assert_eq!(kept(&bc, &heavy), [true; 4]);
    }
}

/// Only an entry is missing: an invalid block and a failed save cost no
/// branch (AC7.4).
#[test]
fn a_block_that_is_not_stored_costs_no_entry() {
    let storage = FaultyStorage {
        inner: memory(),
        failing_read_slot: NONE_REF,
        corrupt: false,
        fail_saves: false,
    };
    let (mut bc, c) = world_on(storage);
    let five = extension(&bc, 1);
    hold(&mut bc, &five);
    for salt in 1..=3 {
        take(&mut bc, &side(3, hash(&c[2]), salt as u32, 0, salt));
    }
    assert_eq!(bc.chain_heads.count(), HEADS);
    let (blocks, heads) = (bc.blocks.clone(), bc.chain_heads.clone());
    let bad = side(5, hash(&c[4]), 900, 0, 30);
    assert_eq!(
        receive(&mut bc, &bad),
        ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
    );
    assert!(blocks == bc.blocks && heads == bc.chain_heads, "invalid");
    bc.storage.fail_saves = true;
    let good = side(4, hash(&c[3]), 900, 0, 31);
    assert_eq!(
        receive(&mut bc, &good),
        ReceiveBlockOutcome::Rejected(RejectReason::Unstorable)
    );
    assert!(blocks == bc.blocks && heads == bc.chain_heads, "not saved");
    bc.storage.fail_saves = false;
    take(&mut bc, &good);
}

/// An own block has the same policy: with no victim it is not stored either
/// (AC2.2).
#[test]
fn an_own_block_is_refused_like_any_other() {
    let (mut bc, c) = world();
    for salt in 1..=3 {
        take(&mut bc, &side(3, hash(&c[2]), 1, OWN, salt));
    }
    let own = side(4, hash(&c[3]), 1, OWN, 9);
    let parent = slot(&bc, &c[3]);
    let (blocks, heads) = (bc.blocks.clone(), bc.chain_heads.clone());
    assert!(matches!(
        bc.admit_created(&own.view(), &hash(&own), parent),
        Err(AdmitError::TableFull)
    ));
    assert!(blocks == bc.blocks && heads == bc.chain_heads);
}

// -- AC9: after an eviction --------------------------------------------------

/// For a slot a fragment gives one block, its tip (`fragmentTipTest`); its
/// entry moves down with the missing parent and the time of the last request.
#[test]
fn a_trimmed_fragment_keeps_its_recovery_state() {
    let (mut bc, c) = world();
    let fragment = run(7, [0xB1; 32], 0, &[0, 0, 0], 1);
    let sides = run(3, hash(&c[2]), 1, &[0, 0, 0, 0], 10);
    take_all(&mut bc, &fragment);
    take_all(&mut bc, &sides);
    assert_eq!(bc.blocks.len(), BLOCKS);
    let (entry, _) = bc
        .chain_heads
        .select_parent_recovery(&bc.blocks, 5_000_000, 1)
        .expect("the fragment asks for its parent");
    bc.chain_heads.mark_requested(entry, 5_000_000);
    let before = bc.chain_heads.recovery_of(slot(&bc, &fragment[2]));
    assert_eq!(before, Some(([0xB1; 32], 5_000_000)));
    // The second block sits on the first, so it needs a slot only.
    for (new, left) in run(4, hash(&c[3]), 1, &[0, 0], 20).iter().zip([2, 1]) {
        take(&mut bc, new);
        assert!(!holds(&bc, &fragment[left]));
        let tip = slot(&bc, &fragment[left - 1]);
        assert_eq!(bc.chain_heads.recovery_of(tip), before);
    }
    assert_eq!(kept(&bc, &sides), [true; 4]);
}

/// The evicted part cannot be valued: the new tip is judged and valued again
/// by the driver of the same call.
#[test]
fn an_unvalued_tip_is_judged_again() {
    let (mut bc, c) = world_on(failing());
    let light = run(3, hash(&c[2]), 3, &[0, OWN, 0], 1);
    take_all(&mut bc, &light);
    take_all(&mut bc, &run(3, hash(&c[2]), 20, &[0; 4], 10));
    // The own check reads the tip, the valuation fails.
    bc.storage.failing_slot = slot(&bc, &light[2]);
    bc.storage.reads_left.set(1);
    bc.storage.failures_left.set(1);
    let parent = Some(slot(&bc, &c[3]));
    let new = side(4, hash(&c[3]), 900, 0, 30);
    let Ok(Eviction::BeforeSlot(victim)) = bc.plan_eviction(&hash(&new), 4, parent) else {
        panic!("a slot is needed");
    };
    bc.evict(victim, crate::logging::no_name());
    let tip = slot(&bc, &light[1]);
    let status = |bc: &Small<_>| bc.blocks.get(tip).map(|e| e.status());
    assert_eq!(bc.storage.failures_left.get(), 0);
    assert_eq!(status(&bc), Some(BlockStatus::Stored));
    assert_eq!(bc.chain_heads.branch_value_of(tip), Some(0));
    take(&mut bc, &new);
    assert_eq!(status(&bc), Some(BlockStatus::Connected));
    assert_eq!(bc.chain_heads.branch_value_of(tip), Some(6));
}

/// The block of the tentative configuration goes: another retained one
/// supplies it, or none is held (DEC-567).
#[test]
fn an_evicted_tentative_configuration_is_replaced() {
    let config =
        |seq: u32| chain_config_block_from(seq, [seq as u8; 32], &mut window_config_builder(W));
    for second in [true, false] {
        let mut bc: Small<Memory> = local_node_cap(OWN, memory());
        let first = config(100);
        assert_eq!(
            receive(&mut bc, &first),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(bc.active_chain_length(), Some(W));
        let other = config(103);
        if second {
            assert_eq!(
                receive(&mut bc, &other),
                ReceiveBlockOutcome::AcceptedSilently
            );
        } else {
            receive(&mut bc, &orphan(103, 0, 1));
        }
        for salt in 2..4 {
            receive(&mut bc, &orphan(104, 0, salt));
        }
        assert_eq!(bc.chain_heads.count(), HEADS);
        assert_eq!(bc.tentative_config_block_idx, slot(&bc, &first));
        let outcome = receive(&mut bc, &orphan(105, 0, 9));
        assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
        assert!(!holds(&bc, &first));
        if second {
            assert_eq!(bc.active_chain_length(), Some(W));
            assert_eq!(bc.tentative_config_block_idx, slot(&bc, &other));
            assert!(bc.vote_engine.grown(1).is_ok());
            // The replacement goes too, and nothing is left to load.
            receive(&mut bc, &orphan(106, 0, 11));
            assert!(!holds(&bc, &other));
            assert_eq!(bc.tentative_config_block_idx, NONE_REF);
            assert_eq!(bc.active_chain_length(), None);
        } else {
            assert_eq!(bc.active_chain_length(), None);
            assert_eq!(bc.tentative_config_block_idx, NONE_REF);
        }
    }
}

// -- AC3.5, AC4, AC11: Collecting --------------------------------------------

/// [`world`] back in Collecting, where a local read fault keeps it: FR2 picks
/// the chain of #4, whose pass cannot read #2.
fn collecting() -> (Small<FailingReadStorage<BYTES>>, [Block; 5]) {
    let (mut bc, c) = world_on(failing());
    bc.storage.failing_slot = slot(&bc, &c[2]);
    assert!(bc.reenter_collecting().is_none());
    assert_eq!(bc.current_phase(), LifecyclePhase::Collecting);
    assert_eq!(bc.evaluate_stopping_condition(), Some(slot(&bc, &c[4])));
    (bc, c)
}

/// Collecting: the lowest tip goes, then the lowest hash, never FR2's pick —
/// though it is the lowest — and never an own block's branch for an entry.
#[test]
fn in_collecting_the_lowest_tip_goes_and_the_pick_stays() {
    let mut orders = [false; 2];
    for salt in 0..8 {
        let (mut bc, c) = collecting();
        let own = orphan(6, OWN, 40);
        let (one, two) = (orphan(7, 0, salt), orphan(7, 0, 20 + salt));
        for block in [&one, &two, &own] {
            take(&mut bc, block);
        }
        assert_eq!(bc.chain_heads.count(), HEADS);
        take(&mut bc, &orphan(8, 0, 50));
        let first = hash(&one) < hash(&two);
        assert_eq!([holds(&bc, &one), holds(&bc, &two)], [!first, first]);
        take(&mut bc, &orphan(9, 0, 51));
        assert!(!holds(&bc, &one) && !holds(&bc, &two), "#7 before #8");
        assert!(holds(&bc, &own) && holds(&bc, &c[4]));
        orders[usize::from(first)] = true;
    }
    assert_eq!(orders, [true; 2], "both cases occurred");

    let (mut bc, _) = collecting();
    for salt in 1..=3 {
        take(&mut bc, &orphan(6, OWN, salt));
    }
    refused(&mut bc, &orphan(9, 0, 9));
}

/// Collecting, a full block table whose tips all wait for one block: nothing
/// may go, so that block is refused (DEC-571), with a tentative configuration
/// held or not. A block on one of the tips takes the other branch.
#[test]
fn in_collecting_the_awaited_block_may_be_refused() {
    let missing = side(99, [0x55; 32], 0, 0, 77);
    let config = chain_config_block_from(100, hash(&missing), &mut window_config_builder(W));
    let plain = side(100, hash(&missing), 0, 0, 78);
    for (first, held) in [(&config, true), (&plain, false)] {
        let mut bc: Small<Memory> = local_node_cap(OWN, memory());
        let trunk = run(101, hash(first), 0, &[0; 3], 1);
        let one = run(104, hash(&trunk[2]), 0, &[0; 4], 20);
        let two = run(104, hash(&trunk[2]), 0, &[0; 4], 40);
        take(&mut bc, first);
        for blocks in [&trunk, &one, &two] {
            take_all(&mut bc, blocks);
        }
        assert_eq!(bc.blocks.len(), BLOCKS);
        assert_eq!(bc.chain_config.tentative_content().is_some(), held);
        assert_eq!(bc.evaluate_stopping_condition(), None);
        refused(&mut bc, &missing);
        if !held {
            take(&mut bc, &side(108, hash(&one[3]), 0, 0, 60));
            assert_eq!(kept(&bc, &two), [false; 4]);
            take(&mut bc, &missing);
        }
    }
}

/// The slot eviction for a chain-config block takes the block that supplied the
/// tentative configuration: the arriving one supplies it then, so it is looked
/// at after the eviction (AC7.4, AC9.4).
#[test]
fn an_arriving_configuration_replaces_the_evicted_one() {
    let config =
        |seq: u32| chain_config_block_from(seq, [seq as u8; 32], &mut window_config_builder(W));
    let mut bc: Small<Memory> = local_node_cap(OWN, memory());
    let (first, other) = (config(100), config(103));
    take(&mut bc, &first);
    for (seq, count) in [(110, 4), (120, 4), (130, 3)] {
        take_all(&mut bc, &run(seq, [seq as u8; 32], 0, &[0; 4][..count], 1));
    }
    assert_eq!(bc.blocks.len(), BLOCKS);
    take(&mut bc, &other);
    assert!(!holds(&bc, &first));
    assert_eq!(bc.tentative_config_block_idx, slot(&bc, &other));
    assert_eq!(bc.active_chain_length(), Some(W));
}

/// Collecting, a slot: first the foreign blocks above an own block, then an
/// own branch, whole and lowest first; the branch of the arriving block's
/// parent and one that waits for it stay (DEC-555, DEC-563).
#[test]
fn in_collecting_own_branches_go_last_for_a_slot() {
    let (mut bc, _) = collecting();
    let own_tip = run(6, [0xB1; 32], 0, &[0, OWN], 1);
    let mixed = run(7, [0xB2; 32], 0, &[OWN, 0, 0], 10);
    let own_high = run(9, [0xB3; 32], 0, &[OWN, OWN], 20);
    for blocks in [&own_tip, &mixed, &own_high] {
        take_all(&mut bc, blocks);
    }
    assert_eq!(bc.blocks.len(), BLOCKS);
    let on_high = run(11, hash(&own_high[1]), 0, &[OWN, OWN, OWN, OWN], 30);
    take(&mut bc, &on_high[0]);
    assert_eq!(kept(&bc, &mixed), [true, false, false]);
    assert_eq!(kept(&bc, &own_tip), [true; 2]);
    take(&mut bc, &on_high[1]);
    assert_eq!(bc.blocks.len(), BLOCKS);
    // Only own tips are left: #7 of `own_tip` and #7 of `mixed`.
    take(&mut bc, &on_high[2]);
    let low = (kept(&bc, &own_tip), holds(&bc, &mixed[0]));
    let by_hash = hash(&own_tip[1]) < hash(&mixed[0]);
    assert_eq!(low, (std::vec![!by_hash; 2], by_hash));

    // Kin: the lowest branch is the parent's, the next one waits.
    let (mut bc, _) = collecting();
    let five = side(5, [0xC0; 32], 0, 0, 90);
    let parent = run(3, [0xB4; 32], 0, &[0, 0], 40);
    let child = side(5, hash(&parent[1]), 0, 0, 45);
    let waits = run(6, hash(&child), 0, &[0], 50);
    let other = run(6, [0xB5; 32], 0, &[0, 0, 0, 0], 60);
    for blocks in [&parent, &waits, &other] {
        take_all(&mut bc, blocks);
    }
    assert_eq!(bc.blocks.len(), BLOCKS);
    let plan = |bc: &Small<_>, block: &Block, parent: Option<u32>| match bc.plan_eviction(
        &hash(block),
        5,
        parent,
    ) {
        Ok(Eviction::BeforeSlot(victim)) => victim,
        _ => panic!("a slot is needed"),
    };
    let on = Some(slot(&bc, &parent[1]));
    let victim = plan(&bc, &child, on);
    bc.evict(victim, crate::logging::no_name());
    assert_eq!(kept(&bc, &other), [false; 4]);
    assert!(holds(&bc, &parent[1]) && holds(&bc, &waits[0]));
    // Off the condition: an unrelated block takes the lowest branch.
    let (mut bc, _) = collecting();
    for blocks in [&parent, &waits, &other] {
        take_all(&mut bc, blocks);
    }
    let victim = plan(&bc, &five, None);
    bc.evict(victim, crate::logging::no_name());
    assert_eq!(kept(&bc, &parent), [false; 2]);
}

// -- AC1, AC11: the restart --------------------------------------------------

/// A node restarted on `storage` with `extra` blocks written to free slots.
fn restarted(mut storage: Memory, extra: &[&Block]) -> Small<Memory> {
    let mut idx = 0;
    for block in extra {
        while storage.read_block(idx).is_ok() {
            idx += 1;
        }
        storage.save_block(idx, block, false).ok().expect("save");
    }
    let mut bc: Small<Memory> = local_node_cap(OWN, storage);
    bc.initialize_from_storage(500);
    consistent(&bc);
    bc
}

/// More tips than entries on disk: the pick stays though it is the lowest,
/// own branches go last, lowest first, and the bound is hard.
#[test]
fn a_restart_keeps_the_pick_and_then_the_own_branches() {
    let (own, foreign) = (
        [5, 6, 7].map(|seq| orphan(seq, OWN, u64::from(seq))),
        [8, 9].map(|seq| orphan(seq, 0, u64::from(seq))),
    );
    let (bc, c) = world();
    let bc = restarted(
        bc.storage,
        &own.iter().chain(&foreign).collect::<std::vec::Vec<_>>(),
    );
    assert!(bc.is_ready());
    assert_eq!(head_of(&bc), (4, hash(&c[4])));
    assert_eq!(kept(&bc, &own), [true; 3]);
    assert_eq!(kept(&bc, &foreign), [false; 2]);

    let own = [9, 8, 7, 6, 5].map(|seq| orphan(seq, OWN, u64::from(seq)));
    let (bc, c) = world();
    let bc = restarted(bc.storage, &own.iter().collect::<std::vec::Vec<_>>());
    assert_eq!(head_of(&bc), (4, hash(&c[4])));
    assert_eq!(kept(&bc, &own), [true, true, true, false, false]);
}

/// 9.8 F1: the counts come before the first eviction, so the ancestors two
/// tips share stay.
#[test]
fn a_restart_keeps_shared_ancestors() {
    let (bc, c) = world();
    let trunk = run(6, [0xB1; 32], 0, &[0, 0], 1);
    let low = side(8, hash(&trunk[1]), 0, 0, 5);
    let high = run(8, hash(&trunk[1]), 0, &[0, 0], 6);
    let others = [orphan(9, OWN, 8), orphan(9, 0, 9)];
    let extra: std::vec::Vec<&Block> = trunk
        .iter()
        .chain([&low])
        .chain(&high)
        .chain(&others)
        .collect();
    let bc = restarted(bc.storage, &extra);
    assert_eq!(head_of(&bc), (4, hash(&c[4])));
    assert!(!holds(&bc, &low), "the lowest tip besides the pick");
    assert_eq!(kept(&bc, &trunk), [true; 2]);
    assert_eq!(kept(&bc, &high), [true; 2]);
}

/// A store without a durable configuration: the tentative one is found before
/// the bound, so the window-anchored pick is known and stays though it is the
/// lowest tip.
#[test]
fn a_tentative_restart_knows_its_pick() {
    let joined = {
        let (bc, _) = super::window::w6_ready_on_segment_as(5, 100, 105);
        bc.storage
    };
    let mut bc = new_unconfigured_w6_chain();
    let mut idx = 0;
    for slot in 0..joined.capacity() {
        if let Ok(block) = joined.read_block(slot) {
            let exact = W6Chain::exact_view(block.serialized_bytes()).expect("a block");
            let block = Block::from_bytes(exact.serialized_bytes())
                .ok()
                .expect("exact");
            bc.storage
                .save_block(idx, &block, false)
                .ok()
                .expect("save");
            idx += 1;
        }
    }
    assert_eq!(idx, 9, "W + H blocks");
    let orphans = [106, 107, 108, 109].map(|seq| orphan(seq, 0, u64::from(seq - 100)));
    for block in &orphans {
        bc.storage.save_block(idx, block, false).ok().expect("save");
        idx += 1;
    }
    bc.initialize_from_storage(500);
    assert!(bc.is_ready());
    let head = bc.blocks.get(bc.active_chain_head_idx).expect("a head");
    assert_eq!(head.sequence(), 105);
    let held = orphans
        .each_ref()
        .map(|b| bc.blocks.find(b.view().sequence(), &hash(b)).is_some());
    assert_eq!(held, [false, true, true, true]);
}

// -- AC13: a rival chain still arrives ---------------------------------------

/// A longer rival is requested backwards into a full table
/// (`longRivalTest`): it gives up its tip, connects, wins, and the tip arrives
/// again. An unrelated block costs the fragment one block meanwhile
/// (`growingRivalTest`).
#[test]
fn a_rival_requested_backwards_connects_and_wins() {
    // Nodes #0 and #1 make both chains; the local node is a third one.
    const OWN: u32 = 2;
    let world = || world_as(OWN, memory_as(OWN));
    let (_, c) = world();
    let rival = {
        let mut g: Small<Memory> = local_node_cap(0, memory_as(0));
        for block in &c[..4] {
            take(&mut g, block);
        }
        let mut blocks = std::vec::Vec::new();
        for n in 0..6 {
            let (seq, prev) = head_of(&g);
            let block =
                if g.next_obligation == Some(TailObligation::Utxo) || g.next_obligation.is_none() {
                    let top = g.vote_engine.top_creator().expect("a top");
                    by_top(&g, &alt(seq + 1, prev, top, 0, 1, 900 + n, false))
                } else {
                    top_extension(&g, 1, 900 + n)
                };
            take(&mut g, &block);
            assert_eq!(head_of(&g).1, hash(&block));
            blocks.push(block);
        }
        blocks
    };
    let (mut bc, _) = world();
    let own = run(4, hash(&c[3]), 1, &[OWN; 3], 1);
    take_all(&mut bc, &own);
    for block in rival[1..5].iter().rev() {
        take(&mut bc, block);
    }
    assert_eq!(bc.blocks.len(), BLOCKS);
    // An unrelated block takes the fragment's tip only.
    {
        let (mut bc, _) = world();
        take_all(&mut bc, &own);
        for block in rival[1..5].iter().rev() {
            take(&mut bc, block);
        }
        take(&mut bc, &side(4, hash(&c[3]), 1, 0, 9));
        assert_eq!(kept(&bc, &rival[1..5]), [true, true, true, false]);
    }
    // The growing rival (`growingRivalTest`): its new tip, whose parent is not
    // held, takes one block of the fragment; the recovery goes on.
    {
        let (mut bc, _) = world();
        take_all(&mut bc, &run(3, hash(&c[2]), 1, &[OWN; 4], 1));
        for block in rival[1..4].iter().rev() {
            take(&mut bc, block);
        }
        assert_eq!(bc.blocks.len(), BLOCKS);
        take(&mut bc, &rival[5]);
        assert_eq!(kept(&bc, &rival), [false, true, true, false, false, true]);
        take(&mut bc, &rival[0]);
        assert_eq!(head_of(&bc), (6, hash(&rival[2])));
        take_all(&mut bc, &rival[3..]);
        assert_eq!(head_of(&bc), (9, hash(&rival[5])));
    }
    take(&mut bc, &rival[0]);
    assert_eq!(head_of(&bc), (7, hash(&rival[3])));
    assert!(!holds(&bc, &rival[4]));
    take(&mut bc, &rival[4]);
    assert_eq!(head_of(&bc), (8, hash(&rival[4])));
}

/// With no unconnected branch left an unrelated orphan takes a side branch
/// (`fragmentTest`).
#[test]
fn an_orphan_may_take_a_side_branch() {
    let (mut bc, c) = world();
    let light = run(3, hash(&c[2]), 1, &[0, 0, 0], 1);
    let heavy = run(3, hash(&c[2]), 20, &[0, 0, 0, 0], 10);
    take_all(&mut bc, &light);
    take_all(&mut bc, &heavy);
    take(&mut bc, &orphan(9, 0, 1));
    assert_eq!(kept(&bc, &light), [false; 3]);
    assert_eq!(kept(&bc, &heavy), [true; 4]);
}

// -- AC14: the same input, the same tables (FR63) -----------------------------

/// Two nodes with the same local id take the same 400 pseudo-random blocks,
/// with both tables full most of the time: every answer and both tables stay
/// equal, the invariants hold after each, and no own block above `S_tail` is
/// lost while the active chain does not grow.
#[test]
fn the_same_blocks_leave_the_same_tables() {
    let (mut one, c) = world();
    let (mut two, _) = world_on(failing());
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut draw = |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % n
    };
    let mut made = [2, 3].map(|n: usize| (n as u32, hash(&c[n]))).to_vec();
    let (mut both_full, mut refusals, mut owned) = (0, 0, std::vec::Vec::new());
    for salt in 0..400u64 {
        // Own blocks are rare: they never go.
        let creator = if draw(60) == 0 {
            OWN
        } else {
            [0, 2, 3][draw(3) as usize]
        };
        let value = draw(40) as u32;
        // Mostly on a recent block, so the branches grow.
        let recent = [made.len() as u64, 3][usize::from(draw(4) > 0)].min(made.len() as u64);
        let (parent, on) = made[made.len() - 1 - draw(recent) as usize];
        let seq = parent + 1;
        let block = if draw(4) == 0 || seq == 7 || seq > 9 {
            side(
                5 + draw(5) as u32,
                [draw(200) as u8; 32],
                value,
                creator,
                salt,
            )
        } else {
            side(seq, on, value, creator, salt)
        };
        both_full += usize::from(one.blocks.len() == BLOCKS && one.chain_heads.count() == HEADS);
        let outcome = receive(&mut one, &block);
        assert_eq!(outcome, receive(&mut two, &block), "block {salt}");
        consistent(&one);
        assert!(one.blocks == two.blocks, "block {salt}");
        assert!(one.chain_heads == two.chain_heads, "block {salt}");
        assert_eq!(head_of(&one), (4, hash(&c[4])));
        match outcome {
            ReceiveBlockOutcome::AcceptedSilently => {
                if creator == OWN && holds(&one, &block) {
                    owned.push((block.view().sequence(), hash(&block)));
                }
                made.push((block.view().sequence(), hash(&block)));
            }
            ReceiveBlockOutcome::Rejected(RejectReason::Unstorable) => refusals += 1,
            _ => {}
        }
        assert!(
            owned
                .iter()
                .all(|(seq, hash)| one.blocks.find(*seq, hash).is_some()),
            "block {salt}"
        );
    }
    assert!(both_full > 50, "both tables were full {both_full} times");
    assert!(!owned.is_empty() && refusals < 350, "{refusals} refusals");
}

/// An eviction at the restart can replace the tentative configuration, and with
/// it the length FR2 asks for: the pick is looked up again.
#[test]
fn a_restart_follows_the_pick_of_a_reloaded_configuration() {
    let config = |seq: u32, w: u32| {
        chain_config_block_from(
            seq,
            [seq as u8; 32],
            &mut window_horizon_config_builder(w, H),
        )
    };
    let (long, short) = (config(100, 2 * W), config(201, W));
    // `W + H` blocks under the second configuration only.
    let segment = run(202, hash(&short), 0, &[0; (W + H - 1) as usize], 1);
    let orphans = [300, 301, 302, 303].map(|seq| orphan(seq, 0, u64::from(seq - 280)));
    // A build that admits the longer window: `2·W + 2·H` slots.
    let mut storage = MemoryBackend::<{ 18 * MAX_BLOCK_SIZE + 8000 }>::new();
    storage
        .init(
            [key_of(OWN); PRIVATE_KEY_SIZE],
            OWN,
            [0u8; INIT_PARAMS_SIZE],
        )
        .ok()
        .expect("the test backend initializes");
    let mut bc: ChainCap<_, { 2 * W }, 18> = local_node_cap(OWN, storage);
    let blocks = [&long, &short].into_iter().chain(&segment).chain(&orphans);
    for (idx, block) in blocks.enumerate() {
        bc.storage
            .save_block(idx as u32, block, false)
            .ok()
            .expect("save");
    }
    logging::listen();
    bc.rebuild_block_tree_from_storage();
    // No block needs the room at a restart. The first tip took the
    // configuration with it, and another one takes its place.
    logging::said(
        &["evicted", "config"],
        &[
            std::format!(
                "INFO config result=loaded block={} digest={} cause=held",
                logging::name(&long),
                logging::digest(&long)
            ),
            std::format!(
                "DEBUG evicted tip={} count=1 value=none room_for=none",
                logging::name(&long)
            ),
            std::format!(
                "INFO config result=dropped block={} digest={} cause=evicted",
                logging::name(&long),
                logging::digest(&long)
            ),
            std::format!(
                "INFO config result=loaded block={} digest={} cause=held",
                logging::name(&short),
                logging::digest(&short)
            ),
            std::format!(
                "DEBUG evicted tip={} count=1 value=none room_for=none",
                logging::name(&orphans[0])
            ),
        ],
    );
    let held = |block: &Block| {
        bc.blocks
            .find(block.view().sequence(), &hash(block))
            .is_some()
    };
    assert!(!held(&long));
    assert_eq!(bc.active_chain_length(), Some(W));
    assert!(held(&short) && segment.iter().all(held));
    assert_eq!(orphans.each_ref().map(held), [false, true, true, true]);
}

// -- Story 9.9: evictions beside a corrupt slot ------------------------------

fn faulty(local: u32) -> FaultyStorage<Memory> {
    FaultyStorage {
        inner: memory_as(local),
        failing_read_slot: NONE_REF,
        corrupt: false,
        fail_saves: false,
    }
}

/// Reading a victim's block notes its slot as corrupt, the eviction frees it,
/// and the arriving block takes it: the good block stays, and with it Ready.
#[test]
fn a_refilled_slot_is_not_released() {
    let (mut bc, c) = world_on(faulty(OWN));
    let x = side(3, hash(&c[2]), 1, 0, 1);
    take(&mut bc, &x);
    take_all(&mut bc, &run(4, hash(&c[3]), 1, &[OWN; 3], 10));
    take_all(&mut bc, &run(4, hash(&c[3]), 1, &[OWN; 3], 20));
    assert_eq!(bc.blocks.len(), BLOCKS);
    let next = extension(&bc, 22);
    let taken = slot(&bc, &x);
    bc.storage.corrupt = true;
    bc.storage.failing_read_slot = taken;
    let value = bc.known_value(taken).expect("judged");
    logging::listen();
    take(&mut bc, &next);
    logging::said(
        &["evicted", "slot-released"],
        &[std::format!(
            "DEBUG evicted tip={} count=1 value={value} room_for={}",
            logging::name(&x),
            logging::name(&next)
        )],
    );
    assert_eq!(slot(&bc, &next), taken);
    assert!(bc.is_ready());
    assert_eq!(head_of(&bc), (5, hash(&next)));

    // In Collecting too.
    let mut bc: Small<FaultyStorage<Memory>> = local_node_cap(OWN, faulty(OWN));
    let x = orphan(6, OWN, 1);
    take(&mut bc, &x);
    let low = run(20, [0xC1; 32], 0, &[OWN; 6], 30);
    take_all(&mut bc, &low[..5]);
    take_all(&mut bc, &run(30, [0xC2; 32], 0, &[OWN; 6], 50));
    assert_eq!(bc.blocks.len(), BLOCKS);
    let taken = slot(&bc, &x);
    bc.storage.corrupt = true;
    bc.storage.failing_read_slot = taken;
    take(&mut bc, &low[5]);
    assert_eq!(slot(&bc, &low[5]), taken);
}

/// Two held children, one corrupt: the tick's release refuses, the corrupt one
/// goes, and the call asks for the other's release at once.
#[test]
fn a_refusal_ends_with_the_slot_that_caused_it() {
    let (mut bc, _) = world_on(faulty(OWN));
    let [lost, good] = [1, 2].map(|salt| extension(&bc, salt));
    hold(&mut bc, &lost);
    hold(&mut bc, &good);
    bc.storage.corrupt = true;
    bc.storage.failing_read_slot = slot(&bc, &lost);
    let now = unpaced_now(&mut bc);
    let (_, next) = bc.on_tick(now);
    assert!(!holds(&bc, &lost) && holds(&bc, &good));
    assert!(matches!(next, NextCall::At(at) if at <= now));
    let (outcome, _) = bc.on_tick(now);
    assert!(matches!(outcome, TickOutcome::RelayReleasedBlock(_)));
    assert_eq!(head_of(&bc), (5, hash(&good)));
}

/// A release in Ready splits a branch, and one tip more than entries is left
/// with own branches alone: the last resort of a restart applies (DEC-590), so
/// every tip keeps an entry and the active head stays.
#[test]
fn a_release_among_own_branches_evicts_one() {
    let (mut bc, c) = world_on(faulty(OWN));
    let split = run(3, hash(&c[2]), 1, &[OWN; 3], 1);
    take_all(&mut bc, &split);
    for salt in [10, 11] {
        take(&mut bc, &side(4, hash(&c[3]), 1, OWN, salt));
    }
    assert_eq!(bc.chain_heads.count(), HEADS);
    let lost = slot(&bc, &split[1]);
    bc.storage.corrupt = true;
    bc.storage.failing_read_slot = lost;
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    assert!(bc.view_retained(lost, &mut buf).is_none());
    let now = unpaced_now(&mut bc);
    bc.on_tick(now);
    consistent(&bc);
    assert!(bc.is_ready());
    assert_eq!(head_of(&bc), (4, hash(&c[4])));
    assert_eq!(bc.chain_heads.count(), HEADS);
    assert!(!holds(&bc, &split[1]));
}
