//! Story 9.3: the FR50 balance replay — the canonical generator (AC1), the
//! canonical-set check (AC3), the presence rule (AC4) and coverage at
//! `a + W` (AC5).

use super::creation::PARKED;
use super::fact::LongStorage;
use super::*;
use crate::api::balance::balance_k_max;
use crate::api::creation::{CreationError, CreationFault, NotCreated};

// --- The `K_max` cut world ---------------------------------------------------

/// The cut world's `block_size_limit`: the small limit
/// ([`SMALL_BLOCK_SIZE_LIMIT`], the least the configuration accepts with
/// `required_support = 1`), raised to fit block #0 (its registration and
/// self-transfer) and a one-registration block.
pub(super) fn cut_limit() -> u32 {
    let registration = register(2, [0u8; 32], 1, key_of(1));
    let (_, b0, _) = ready_genesis(TEST_W);
    SMALL_BLOCK_SIZE_LIMIT
        .max(registration.len() as u32)
        .max(b0.len() as u32)
}

/// `K_max` under [`cut_limit`]: 6 entries under Schnorr and BLS min-pk, 2
/// under BLS min-sig.
fn cut_k_max() -> usize {
    balance_k_max(cut_limit())
}

/// The cut world's configuration: `TEST_W` (`H` = 8, the clean slots
/// `≡ 3 (mod 4)`), [`cut_limit`], `required_support = 1`.
pub(super) fn cut_config() -> ChainConfigPayloadBuilder {
    let mut builder = window_config_builder(TEST_W);
    builder
        .add_literal(parameter::BLOCK_SIZE_LIMIT, &cut_limit().to_le_bytes())
        .ok()
        .expect("a four-byte literal is well-formed");
    builder
        .add_literal(parameter::REQUIRED_SUPPORT, &[1])
        .ok()
        .expect("a one-byte literal is well-formed");
    builder
}

/// The `K_max` cut world (AC1): node #0 `g` founds a `TEST_W` chain under
/// [`cut_limit`] and registers `K_max` nodes, one per unclean position from
/// #2 (node `n` at the `n`-th), so `N_active = K_max + 1`; every other block
/// up to #15 is a transfer, each block by its parent's top (I-10). #16
/// drops #0, node #0's seed source: it owes the canonical balance replay,
/// whose `K_max` entries leave out the newest seed — node `K_max`'s.
/// Returns `g` at #15, the blocks #0..=#15 and each registered node's seed
/// sequence (index = node; node #0's is 0).
fn cut_world() -> (
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
    std::vec::Vec<u32>,
) {
    cut_world_with(false)
}

/// [`cut_world`]; `free_second_drop` moves node `K_max`'s registration past
/// any position `r` whose second drop's parent `r + W − 1` is a clean slot,
/// so a deviation can stand at the position before the drop that owes its
/// re-seeding (AC6).
fn cut_world_with(
    free_second_drop: bool,
) -> (
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
    std::vec::Vec<u32>,
) {
    let k = cut_k_max();
    assert!(k >= 1, "a balance block holds one entry at least");
    let mut g = local_node(0, long_storage(0));
    let genesis = g
        .process_genesis(CURRENCY, cut_config().content())
        .ok()
        .expect("genesis");
    let mut blocks = std::vec::Vec::from([genesis.block_zero, genesis.block_one]);
    let mut seeds = std::vec::Vec::from([0u32]);
    for seq in 2..TEST_W {
        let prev = blocks.last().expect("a block").view().hash();
        let next = seeds.len() as u32;
        let clean = |s: u32| crate::api::evidence::is_clean_slot(s, Some(TEST_H));
        let held_back = free_second_drop && seeds.len() == k && clean(seq + TEST_W - 1);
        let template = if !clean(seq) && seeds.len() <= k && !held_back {
            seeds.push(seq);
            register(seq, prev, next, key_of(next))
        } else {
            transfer_vote(seq, prev, 0, u64::from(seq), 1)
        };
        let block = by_top(&g, &template);
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently,
            "#{seq}"
        );
        blocks.push(block);
    }
    assert_eq!(seeds.len(), k + 1, "N_active = K_max + 1");
    assert_eq!(g.next_obligation, Some(TailObligation::Balance));
    (g, blocks, seeds)
}

/// The owners of a balance block, in order, and its watermark.
fn owners_of(block: &Block) -> (std::vec::Vec<u32>, u32) {
    let payload = block.balances().expect("a balance payload");
    (
        payload.iter().map(|info| info.owner()).collect(),
        payload.max_node_id(),
    )
}

/// The canonical replay `g`'s top makes on its head, by the production
/// builder on the top's own node (a peer fed `blocks`): the top's normal
/// form, signed with its key.
fn made_by_the_top(g: &Chain16<LongStorage>, blocks: &[Block]) -> (Chain16<LongStorage>, Block) {
    let top = g.vote_engine.top_creator().expect("a top");
    let l = peer_on(top, long_storage(top), blocks);
    let head = l.active_chain_head_idx;
    let s = l.blocks.get(head).expect("head").sequence() + 1;
    let w = l.active_chain_length().expect("a window");
    let dropped = l
        .dropped_by_extension(head, l.snake_chain_tail_idx, w)
        .ok()
        .flatten()
        .expect("a drop");
    let header = l.creation_header(head, s, false).expect("a header");
    let mut out = crate::api::creation::unbuilt_block();
    l.build_replay_into(TailObligation::Balance, dropped, header, &mut out)
        .expect("the replay builds");
    (l, out)
}

/// A genesis-anchored FR3 pass over `blocks` (#0 first) on a probe node
/// holding `config` **durably** (a restarted node's state; a fresh joiner's
/// pass judges the same before its lock, DEC-542). The pass's verdict: `None`
/// when it derives, else the reason of the block it condemns, with that
/// block's sequence.
pub(super) fn locked_pass(
    mut config: ChainConfigPayloadBuilder,
    blocks: &[&Block],
) -> Option<(u32, ValidationReason)> {
    let mut probe = local_node(5, long_storage(5));
    let (crypto, _, _) = test_backends();
    probe
        .chain_config
        .load_durable(config.build_signed(&crypto))
        .ok()
        .expect("the configuration is accepted content");
    let mut last = NONE_REF;
    for block in blocks {
        last = probe
            .tier1_admit(&block.view(), &block.view().hash())
            .expect("admitted");
    }
    match probe.run_processing_pass(last) {
        Ok(_) => None,
        Err(ProcessingError::Invalid { block_idx, reason }) => Some((
            probe.blocks.get(block_idx).expect("held").sequence(),
            reason,
        )),
        Err(other) => panic!("a local failure: {other:?}"),
    }
}

// --- AC1: the canonical generator ---------------------------------------------

/// AC1 — the top's replay at #16 is the canonical prefix: `K_max` entries
/// (`min(N_active, K_max)`), node #0 — whose seed is the dropping block's
/// drop — first, keys strictly ascending, the newest seed (node `K_max`'s)
/// cut, and the watermark the registered range, above the largest listed
/// owner. Each entry is the node's pre-state (FR50 snapshot (i)–(ii): the
/// creator's own entry carries its pre-credit balance and pre-reset vote).
/// A peer admits it and credits the creator `mined_amount +
/// replay_block_reward`. Driven on (every later block by the top, the
/// replays real builder output), node `K_max`'s seed drops at
/// `seed + W`: that replay lists it first — the oldest seed before every
/// lower id (the key is `(seed sequence, node_id)`).
#[test]
fn the_replay_is_the_canonical_prefix_cut_at_k_max() {
    roomy(replay_is_the_canonical_prefix);
}

fn replay_is_the_canonical_prefix() {
    let (mut g, blocks, seeds) = cut_world();
    let k = cut_k_max();
    let (l, replay) = made_by_the_top(&g, &blocks);
    let top = l.local_node_id;
    let (owners, watermark) = owners_of(&replay);
    let expected: std::vec::Vec<u32> = (0..k as u32).collect();
    assert_eq!(owners, expected, "the K_max oldest seeds, node #0 first");
    assert_eq!(
        watermark, k as u32,
        "the registered range, not the largest listed"
    );
    let keys: std::vec::Vec<(u32, u32)> = owners.iter().map(|&n| (seeds[n as usize], n)).collect();
    assert!(
        keys.windows(2).all(|pair| pair[0] < pair[1]),
        "strictly ascending"
    );
    let payload = replay.balances().expect("a balance payload");
    for info in payload.iter() {
        let n = info.owner();
        assert_eq!(
            info.balance(),
            g.node_info.balance_of(n),
            "node {n}'s balance"
        );
        assert_eq!(
            info.vote_count(),
            g.vote_engine.accumulated_vote_of(n),
            "node {n}'s vote"
        );
        assert_eq!(
            info.public_key(),
            &g.node_info.public_key_of(n).expect("a key")[..],
            "node {n}'s key"
        );
    }
    assert!(owners.contains(&top), "the creator is listed");
    assert!(
        g.vote_engine.accumulated_vote_of(top) > 0,
        "the creator's own entry is its pre-reset vote"
    );

    // A peer admits it and credits the creator.
    let reward = g
        .chain_config
        .active_configuration()
        .expect("configured")
        .replay_block_reward();
    let before = g.node_info.balance_of(top);
    assert_eq!(
        receive(&mut g, &replay),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&g), (16, replay.view().hash()), "admitted");
    assert_eq!(
        g.node_info.balance_of(top),
        before + u64::from(replay.view().mined_amount()) + reward,
        "FR36: mined amount plus the replay reward"
    );

    // Node `K_max`'s seed drops at its seed + W: listed first.
    let cut = k as u32;
    let drop_at = seeds[k] + TEST_W;
    while head_of(&g).0 + 1 < drop_at {
        let block = top_extension(&g, 1, u64::from(head_of(&g).0));
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert_eq!(g.next_obligation, Some(TailObligation::Balance));
    let replay = top_extension(&g, 1, 0);
    let (owners, _) = owners_of(&replay);
    assert_eq!(owners.len(), k, "cut at K_max again");
    assert_eq!(owners[0], cut, "the oldest seed first, whatever its id");
    assert_eq!(
        receive(&mut g, &replay),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&g), (drop_at, replay.view().hash()), "admitted");
}

/// DEC-580 (amends DEC-553) — no `W` consecutive blocks of a valid chain miss
/// a node's seed source, also where the balance replay cannot list every
/// node. Node `K_max`, registered at `r`, is left out of #16's replay and
/// listed again only at `r + W`, where its registration drops. A joiner at
/// every anchor around `r`, which holds the registration up to `a = r` and
/// that replay from `a = r + 1`, is Ready on the chain's block; none is
/// refused as uncovered.
#[test]
fn every_window_around_a_cut_registration_is_covered() {
    roomy(|| {
        let (mut g, mut blocks, seeds) = cut_world();
        let r = seeds[cut_k_max()];
        while head_of(&g).0 < r + 1 + TEST_W + TEST_H {
            let block = top_extension(&g, 1, u64::from(head_of(&g).0));
            assert_eq!(
                receive(&mut g, &block),
                ReceiveBlockOutcome::AcceptedSilently
            );
            blocks.push(block);
        }
        let node = cut_k_max() as u32;
        let lists = |s: u32| {
            blocks[s as usize]
                .balances()
                .is_some_and(|payload| payload.iter().any(|info| info.owner() == node))
        };
        assert!((r..r + TEST_W).all(|s| !lists(s)), "only the registration");
        assert!(lists(r + TEST_W), "the replay at its drop");
        for a in [r - 1, r, r + 1, r + 2] {
            let segment = &blocks[a as usize..(a + TEST_W + TEST_H) as usize];
            let mut l = local_node(5, long_storage(5));
            let (lowest, above) = segment.split_first().expect("a segment");
            for block in above.iter().chain([lowest]) {
                assert_eq!(
                    receive(&mut l, block),
                    ReceiveBlockOutcome::AcceptedSilently
                );
            }
            assert!(l.is_ready(), "a = {a}");
            let tip = segment.last().expect("a tip").view();
            assert_eq!(head_of(&l), (tip.sequence(), tip.hash()), "a = {a}");
        }
    });
}

/// AC1 — FR36's pre-sign check: a replay whose reward would overflow the
/// creator's balance is not built (`Creation::Refused`); the node's state
/// is untouched.
#[test]
fn a_replay_whose_reward_overflows_is_refused() {
    let (mut bc, b5) = genesis_owing_balance(u64::MAX - 50);
    let head = bc.active_chain_head_idx;
    let header = bc.creation_header(head, 6, false).expect("a header");
    let mut out = crate::api::creation::unbuilt_block();
    assert_eq!(
        bc.build_balance_replay_into(header, &mut out),
        Err(CreationError::Build(CreationFault::CreditOverflow))
    );
    assert!(matches!(
        bc.emit_replay(head, 6, 0, 0),
        Err(NotCreated::Failed(CreationError::Build(
            CreationFault::CreditOverflow
        )))
    ));
    assert_eq!(head_of(&bc), (5, b5.view().hash()), "nothing made");
}

/// AC1 — the DEC-511 guard: a registered node without a key leaves the
/// canonical order undefined, so no replay is built — released by force
/// (`SEED_SOURCE_RELEASED`) on the W6 two-node world and on the cut world,
/// where `N_active = K_max + 1` (skipping the unkeyed node would still fill
/// `K_max` entries, so only the guard refuses), and unseeded (`NONE_REF`:
/// the watermark raised by force past the last registration) on the cut
/// world. On a valid chain coverage excludes both in a complete projection.
#[test]
fn a_replay_with_an_unkeyed_node_is_refused() {
    roomy(|| {
        let (mut g, _, seeds) = cut_world();
        let head = g.active_chain_head_idx;
        let header = g.creation_header(head, 16, false).expect("a header");
        let mut out = crate::api::creation::unbuilt_block();
        assert!(
            g.build_balance_replay_into(header, &mut out).is_ok(),
            "precondition: built while every node is keyed"
        );
        let unkeyed = seeds.len() as u32 - 2;
        let source = g.node_info.seed_source_of(unkeyed).expect("seeded");
        g.node_info.release_seed_source(source);
        assert!(g.node_info.is_seeded(unkeyed) && g.seed_key(unkeyed).is_none());
        let header = g.creation_header(head, 16, false).expect("a header");
        assert_eq!(
            g.build_balance_replay_into(header, &mut out),
            Err(CreationError::Build(CreationFault::MissingKey))
        );
    });
    roomy(|| {
        let (mut g, _, seeds) = cut_world();
        let head = g.active_chain_head_idx;
        let unseeded = seeds.len() as u32;
        g.node_info.set_max_known_node_id(unseeded);
        assert!(!g.node_info.is_seeded(unseeded) && g.seed_key(unseeded).is_none());
        let header = g.creation_header(head, 16, false).expect("a header");
        let mut out = crate::api::creation::unbuilt_block();
        assert_eq!(
            g.build_balance_replay_into(header, &mut out),
            Err(CreationError::Build(CreationFault::MissingKey)),
            "NONE_REF"
        );
    });
    let (mut bc, _, _) = super::switch::full_w6_genesis_with_node_one();
    let head = bc.active_chain_head_idx;
    let header = bc.creation_header(head, 6, false).expect("a header");
    let mut out = crate::api::creation::unbuilt_block();
    assert!(
        bc.build_balance_replay_into(header, &mut out).is_ok(),
        "precondition: built while every node is keyed"
    );
    let source = bc.node_info.seed_source_of(1).expect("node #1 seeded");
    bc.node_info.release_seed_source(source);
    let header = bc.creation_header(head, 6, false).expect("a header");
    assert_eq!(
        bc.build_balance_replay_into(header, &mut out),
        Err(CreationError::Build(CreationFault::MissingKey))
    );
}

/// AC3 (the canonical check's local failure) — a registered node without a
/// seed key is the checking node's own inconsistency, named for itself: on
/// a Ready replica of the cut world whose node 1 lost its seed source by
/// force, the canonical #16 fails the per-block step with
/// `ProcessingError::MissingSeedKey` — not `MissingBlock`, whose FR3-pass
/// recovery would repair the block-tree's links — and is no evidence.
#[test]
fn a_missing_seed_key_is_its_own_local_failure() {
    roomy(|| {
        let (g, blocks, _) = cut_world();
        let k = cut_k_max() as u32;
        let canonical: std::vec::Vec<u32> = (0..k).collect();
        let block = by_top(
            &g,
            &listed_balance_block(&g, 16, blocks[15].view().hash(), &canonical, k),
        );
        let mut ready = peer_on(0, long_storage(0), &blocks);
        assert_eq!(
            step_reason(&mut ready, &block),
            None,
            "precondition: valid while every node is keyed"
        );
        let source = ready.node_info.seed_source_of(1).expect("node 1 seeded");
        ready.node_info.release_seed_source(source);
        let view = block.view();
        let idx = ready.blocks.next_free_index().expect("a free slot");
        let head = ready.active_chain_head_idx;
        let head_hash = *ready.blocks.get(head).expect("head").hash();
        ready
            .blocks
            .insert_at(idx, BlockEntry::new(view.hash(), head, view.sequence()));
        let mut projection = Projection::COMPLETE;
        let err = ready
            .derive_block(&view, idx, Some(head_hash), &mut projection)
            .err()
            .expect("refused");
        assert_eq!(err, ProcessingError::MissingSeedKey);
        assert!(!super::super::is_evidence(&err));
    });
}

/// AC2 (FR9's pacing exemption, DEC-521; Story 9.3 review P13) — a peer
/// does not pace-hold a made balance replay: the replay the top makes at
/// the cut world's #16 is not held at the instant an ordinary transfer at
/// the same position is.
#[test]
fn a_made_balance_replay_is_not_pace_held() {
    roomy(|| {
        let (g, blocks, _) = cut_world();
        let (_, made) = made_by_the_top(&g, &blocks);
        let transfer = by_top(&g, &transfer_vote(16, blocks[15].view().hash(), 0, 16, 1));
        let now = g.t_accept;
        assert!(
            g.pace_wait(&transfer.view(), now).is_some(),
            "precondition: an ordinary block is held now"
        );
        assert_eq!(g.pace_wait(&made.view(), now), None);
    });
}

// --- AC3: the canonical-set check ---------------------------------------------

/// AC3 — each non-canonical listing at the owed #16 of the cut world is
/// refused with `BalanceNotCanonical` in Ready (the per-block step) and in
/// a genesis-anchored FR3 pass under a durable lock; the canonical block
/// passes both. A fresh joiner's first pass, under the configuration it has
/// not locked yet, judges the same (DEC-542: the preload holds the
/// candidate's own configuration, the one the pass locks): it drops a
/// non-canonical #16 and ends Ready at #15.
/// The listings: a short count (the last entry left out), an omitted
/// eligible node with the node past the cut in its place (count and order
/// hold; the third condition fails), node #0 left out (order and the third
/// condition hold; only the count fails) and node #0 replaced by a second
/// copy of node #1 (count and the third condition hold; only the strict
/// ascent fails) — both from `K_max = 2`, the `bls-min-sig` cut. One entry
/// more than `K_max` does not fit the limit (Tier 1 refuses it first). The order conditions:
/// [`a_reordered_or_duplicated_listing_is_refused`].
#[test]
fn a_non_canonical_listing_is_refused_in_ready_and_in_the_pass() {
    roomy(non_canonical_listing_is_refused);
}

fn non_canonical_listing_is_refused() {
    let (g, blocks, _) = cut_world();
    let k = cut_k_max() as u32;
    let prev = blocks[15].view().hash();
    let canonical: std::vec::Vec<u32> = (0..k).collect();
    let mut short = canonical.clone();
    short.pop();
    let mut swapped = canonical.clone();
    *swapped.last_mut().expect("an entry") = k;
    assert!(k >= 2, "two entries at least (every scheme)");
    let gap: std::vec::Vec<u32> = (1..k).collect();
    let mut doubled = canonical.clone();
    doubled[0] = 1;
    let cases: [(&str, &[u32], Option<ValidationReason>); 5] = [
        ("canonical", &canonical, None),
        ("short", &short, Some(ValidationReason::BalanceNotCanonical)),
        (
            "past the cut",
            &swapped,
            Some(ValidationReason::BalanceNotCanonical),
        ),
        ("gap", &gap, Some(ValidationReason::BalanceNotCanonical)),
        (
            "doubled",
            &doubled,
            Some(ValidationReason::BalanceNotCanonical),
        ),
    ];
    for (what, owners, reason) in cases {
        let block = by_top(&g, &listed_balance_block(&g, 16, prev, owners, k));
        // Ready: the per-block step on a replica.
        let mut ready = peer_on(0, long_storage(0), &blocks);
        assert_eq!(step_reason(&mut ready, &block), reason, "{what}: Ready");
        // The FR3 pass under a durable lock.
        let chain: std::vec::Vec<&Block> = blocks.iter().chain([&block]).collect();
        assert_eq!(
            locked_pass(cut_config(), &chain),
            reason.map(|reason| (16, reason)),
            "{what}: the locked pass"
        );
        // A fresh joiner's first pass, before its lock: judged the same.
        let mut fresh = local_node(0, long_storage(0));
        receive(&mut fresh, &block);
        for b in blocks.iter().rev() {
            receive(&mut fresh, b);
        }
        let expected = match reason {
            None => (16, block.view().hash()),
            Some(_) => (15, blocks[15].view().hash()),
        };
        assert_eq!(head_of(&fresh), expected, "{what}: before the lock");
    }
}

/// AC3 — the order conditions on the W6 two-node world at #6 (node #0
/// seeded at #0, node #1 at #3): the reversed listing and a duplicated
/// owner (the count right, the keys not strictly ascending) are refused,
/// in Ready and in a locked FR3 pass; the canonical `[0, 1]` passes.
#[test]
fn a_reordered_or_duplicated_listing_is_refused() {
    roomy(reordered_or_duplicated_listing_is_refused);
}

fn reordered_or_duplicated_listing_is_refused() {
    let (src, _, b5) = super::switch::full_w6_genesis_with_node_one();
    let prev = b5.view().hash();
    let prefix: std::vec::Vec<Block> = (0..=5).map(|s| active_block_at(&src, s)).collect();
    let cases: [(&str, [u32; 2], Option<ValidationReason>); 3] = [
        ("canonical", [0, 1], None),
        (
            "reversed",
            [1, 0],
            Some(ValidationReason::BalanceNotCanonical),
        ),
        (
            "duplicated",
            [0, 0],
            Some(ValidationReason::BalanceNotCanonical),
        ),
    ];
    for (what, owners, reason) in cases {
        let block = by_top(&src, &listed_balance_block(&src, 6, prev, &owners, 1));
        let (mut ready, _, _) = super::switch::full_w6_genesis_with_node_one();
        assert_eq!(step_reason(&mut ready, &block), reason, "{what}: Ready");
        let chain: std::vec::Vec<&Block> = prefix.iter().chain([&block]).collect();
        assert_eq!(
            locked_pass(window_config_builder(W6), &chain),
            reason.map(|reason| (6, reason)),
            "{what}: the locked pass"
        );
    }
}

/// DEC-541 — the owed W6 replay at #6 with node #1's entry carrying the
/// all-zero key (`NodeInfoState`'s "no key" mark) is refused at intake by a
/// Collecting node, which runs Tier 1 only, and never stored: no pass can
/// floor-seed a node without a key from it. The canonical block is stored.
#[test]
fn a_balance_entry_with_an_all_zero_key_is_refused_at_intake() {
    roomy(|| {
        use moonblokz_chain_types::NodeInfo;
        let (src, _, b5) = super::switch::full_w6_genesis_with_node_one();
        let canonical = listed_balance_block(&src, 6, b5.view().hash(), &[0, 1], 1);
        let header = BlockHeader {
            version: 1,
            sequence: 6,
            creator: 0,
            mined_amount: 0,
            payload_type: PAYLOAD_TYPE_BALANCE,
            consumed_votes: 0,
            first_voted_node: 0,
            consumed_votes_from_first_voted_node: 0,
            previous_hash: b5.view().hash(),
            signature: [0u8; SIGNATURE_SIZE],
        };
        let mut builder = BlockBuilder::new().header(header);
        for (n, key) in [
            (0, *src.node_info.public_key_of(0).expect("node #0")),
            (1, [0u8; PUBLIC_KEY_SIZE]),
        ] {
            let info = NodeInfo::new(
                n,
                src.node_info.balance_of(n),
                src.vote_engine.accumulated_vote_of(n),
                &key,
            );
            builder.add_node_info(&info).ok().expect("add node info");
        }
        builder.set_max_node_id(1).ok().expect("watermark");
        let unsigned = builder
            .build_signed(&Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("key"))
            .ok()
            .expect("built");
        let zero_keyed = by_top(&src, &unsigned);
        // A Collecting node runs Tier 1 only: without DEC-541 it would store
        // the block for a later pass to floor-seed from.
        let mut fresh = local_node(5, long_storage(5));
        assert_eq!(
            receive(&mut fresh, &zero_keyed),
            ReceiveBlockOutcome::Rejected(RejectReason::InvalidEvidence)
        );
        assert_eq!(status_of(&fresh, &zero_keyed), None, "not stored");
        let canonical = by_top(&src, &canonical);
        receive(&mut fresh, &canonical);
        assert_eq!(
            status_of(&fresh, &canonical),
            Some(BlockStatus::Stored),
            "the control is stored"
        );
    });
}

// --- AC4: the presence rule ---------------------------------------------------

/// The cut world carried by its top past the owed #16 (the canonical
/// replay) and #17 (the chain-config replay) to the first position whose
/// drop owes nothing, which is no clean slot (a balance block there would
/// fail the slot rule first) and whose parent is a transfer — each voting for a
/// node other than the top, so the next top holds a vote: a normal-form
/// block there is worth more than a deviation by an unvoted node. Returns `g` at that position's
/// parent and the blocks up to it.
fn cut_world_to_a_free_position() -> (Chain16<LongStorage>, std::vec::Vec<Block>) {
    let (mut g, mut blocks, _) = cut_world();
    loop {
        let parent_votes =
            blocks.last().expect("a block").view().payload_type() == PAYLOAD_TYPE_TRANSACTION;
        let p = head_of(&g).0 + 1;
        if p > TEST_W
            && parent_votes
            && !crate::api::evidence::is_clean_slot(p, Some(TEST_H))
            && g.next_obligation == Some(TailObligation::None)
        {
            return (g, blocks);
        }
        let top = g.vote_engine.top_creator().expect("a top");
        let target = if top == 1 { 2 } else { 1 };
        let block = top_extension(&g, target, u64::from(head_of(&g).0));
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        blocks.push(block);
    }
}

/// AC4 (DEC-519) — the reward-farming case: a canonical balance block at a
/// position past `W` whose drop owes nothing is refused — in Ready (the
/// head extension deletes it; the head stays) and in a locked FR3 pass
/// (`TailDropUnpreserved`, C6) — while the transfer the position allows is
/// accepted.
#[test]
fn a_balance_block_where_nothing_is_owed_is_refused() {
    roomy(balance_block_where_nothing_is_owed_is_refused);
}

fn balance_block_where_nothing_is_owed_is_refused() {
    let (g, blocks) = cut_world_to_a_free_position();
    let parent = blocks.last().expect("a block");
    let p = parent.view().sequence() + 1;
    let farm = by_top(&g, &canonical_balance_mined(&g, p, parent.view().hash(), 0));
    let mut ready = peer_on(0, long_storage(0), &blocks);
    receive(&mut ready, &farm);
    assert_eq!(
        head_of(&ready),
        (p - 1, parent.view().hash()),
        "the head stays"
    );
    assert!(
        ready.blocks.find(p, &farm.view().hash()).is_none(),
        "deleted"
    );
    let chain: std::vec::Vec<&Block> = blocks.iter().chain([&farm]).collect();
    assert_eq!(
        locked_pass(cut_config(), &chain),
        Some((p, ValidationReason::TailDropUnpreserved)),
        "the locked pass"
    );
    let transfer = top_extension(&g, 1, 7);
    assert_eq!(
        receive(&mut ready, &transfer),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&ready), (p, transfer.view().hash()), "the control");
}

/// AC4 / F10 — below `W` nothing drops on a genesis-anchored chain, so a
/// balance block there is owed nothing: the canonical one at #3 is refused
/// in Ready, in a locked FR3 pass, and in a joiner's pass (the presence
/// rule needs only `W`, which the tentative configuration states).
#[test]
fn a_balance_block_below_w_is_refused() {
    let (mut bc, b0, b1) = ready_genesis(W6);
    // #2 is a clean slot (Story 6.7 D8): the balance block goes to #3.
    let b2 = transfer(2, b1.view().hash(), 0, 5);
    assert_eq!(receive(&mut bc, &b2), ReceiveBlockOutcome::AcceptedSilently);
    let balance = by_top(&bc, &canonical_balance_mined(&bc, 3, b2.view().hash(), 0));
    let transfer = by_top(&bc, &transfer(3, b2.view().hash(), 0, 7));
    assert_eq!(
        step_reason(&mut bc, &balance),
        None,
        "precondition: the per-block step accepts it; only the binding refuses"
    );
    receive(&mut bc, &balance);
    assert_eq!(head_of(&bc), (2, b2.view().hash()), "Ready: the head stays");
    assert!(
        bc.blocks.find(3, &balance.view().hash()).is_none(),
        "deleted"
    );
    assert_eq!(
        locked_pass(window_config_builder(W6), &[&b0, &b1, &b2, &balance]),
        Some((3, ValidationReason::TailDropUnpreserved)),
        "the locked pass"
    );
    let mut joiner = new_unconfigured_test_chain();
    logging::listen();
    for block in [&balance, &b2, &b1, &b0] {
        receive(&mut joiner, block);
    }
    assert!(logging::heard_of(
        "from=processing to=collecting cause=pass-failed head="
    ));
    assert!(joiner.is_ready());
    assert_eq!(head_of(&joiner), (2, b2.view().hash()), "the joiner's pass");
    assert_eq!(
        receive(&mut bc, &transfer),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(head_of(&bc), (3, transfer.view().hash()), "the control");
}

/// AC4 — the switch replay: at the free position of the cut world a lower
/// rank's transfer deviation is the active head; the top's canonical
/// balance block in normal form, heavier, is refused on the switch replay
/// (it is owed nothing) — the head stays — while the top's transfer, as
/// heavy, wins the switch (the control).
#[test]
fn an_unowed_balance_block_is_refused_on_the_switch_replay() {
    roomy(unowed_balance_block_is_refused_on_the_switch_replay);
}

fn unowed_balance_block_is_refused_on_the_switch_replay() {
    let (g, blocks) = cut_world_to_a_free_position();
    let parent = blocks.last().expect("a block");
    let p = parent.view().sequence() + 1;
    let top = g.vote_engine.top_creator().expect("a top");
    let farm = by_top(&g, &canonical_balance_mined(&g, p, parent.view().hash(), 0));
    let control = top_extension(&g, if top == 1 { 2 } else { 1 }, 7);
    assert_eq!(v(&farm), v(&control), "precondition: as heavy");
    let active = (0..=cut_k_max() as u32)
        .filter(|&c| c != top)
        .map(|c| deviation_after(&g, parent, c, 3))
        .find(|d| v(d) < v(&farm))
        .expect("a lower rank whose deviation is lighter than the top's block");
    for (what, sibling, switched) in [("balance", &farm, false), ("control", &control, true)] {
        let mut node = peer_on(0, long_storage(0), &blocks);
        assert_eq!(
            receive(&mut node, &active),
            ReceiveBlockOutcome::AcceptedSilently
        );
        assert_eq!(
            head_of(&node),
            (p, active.view().hash()),
            "{what}: d active"
        );
        receive(&mut node, sibling);
        let head = if switched { sibling } else { &active };
        assert_eq!(head_of(&node), (p, head.view().hash()), "{what}");
        assert_eq!(
            node.blocks.find(p, &sibling.view().hash()).is_some(),
            switched,
            "{what}: held"
        );
    }
}

// --- AC5: coverage at `a + W` -------------------------------------------------

/// A W6 node joining the window-anchored segment #97..=#107 of
/// `w6_ready_on_segment` (`a` = 97, `a + W` = 103), with `floor` at #102
/// — its only balance block, below `a + W` (trusted, not judged canonical)
/// — and its acquisition driven. Returns the node and the hashes indexed by
/// `seq − 97`.
fn w6_join_with_floor(floor: Block) -> (W6Chain, [[u8; 32]; 11]) {
    let mut bc = new_w6_chain_as(5);
    let blocks = w6_segment_with_floor(floor);
    let mut hashes = [[0u8; 32]; 11];
    for (i, block) in blocks.iter().enumerate() {
        hashes[i] = block.view().hash();
        bc.tier1_admit(&block.view(), &hashes[i]).expect("admitted");
    }
    bc.drive_dominant_chain_acquisition();
    (bc, hashes)
}

/// [`w6_join_with_floor`]'s segment #97..=#107, #97 first.
fn w6_segment_with_floor(floor: Block) -> std::vec::Vec<Block> {
    let mut blocks: std::vec::Vec<Block> = w6_below_under(100).into_iter().collect();
    for seq in 100..=107u32 {
        let prev = blocks.last().expect("a block").view().hash();
        let block = match seq {
            100 | 106 => w6_config_anchor_block(seq, prev),
            102 => {
                assert_eq!(
                    floor.view().previous_hash(),
                    &prev[..],
                    "the floor's parent"
                );
                Block::from_bytes(floor.view().serialized_bytes())
                    .ok()
                    .expect("a block")
            }
            107 => w6_clean_block(seq, prev, 1),
            _ => linked_transfer_block(seq, prev),
        };
        blocks.push(block);
    }
    blocks
}

/// The floor at #102 on `prev` listing `owners` (balances: nodes #1 and
/// #7 funded, as [`w6_balance_block`]'s), the watermark 9.
fn w6_floor(prev: [u8; 32], owners: &[u32]) -> Block {
    let entries: std::vec::Vec<(u32, u64, u32, u8)> = owners
        .iter()
        .map(|&n| {
            let funds = if n == 1 || n == 7 { NODE_ONE_FUNDS } else { 0 };
            (n, funds, 0, 0)
        })
        .collect();
    balance_block(102, prev, &entries, 9)
}

/// The hash of #101 in [`w6_join_with_floor`]'s segment (the floor's
/// parent), independent of the floor.
fn w6_floor_parent() -> [u8; 32] {
    let below = w6_below_under(100);
    let anchor = w6_config_anchor_block(100, below[2].view().hash());
    linked_transfer_block(101, anchor.view().hash())
        .view()
        .hash()
}

/// AC5 (DEC-518; closes 948, 958, 971 and 383 / D38) — coverage at `a + W`
/// on a window-anchored join. The covered floor (every node `0..=9`) joins
/// Ready, every registered node seeded. A floor omitting node #5, and a
/// segment with no balance block at all (the watermark 0: node #0 is never
/// seeded), are refused at `a + W`: the pass names #102 = `a + W − 1`, the
/// lowest block that is certainly invalid (DEC-577), whichever block of
/// `[a, a + W − 1]` is the offender. It goes with everything above it, and
/// the node stays Collecting with #97..=#101 held, too short for FR2.
#[test]
fn coverage_at_a_plus_w_refuses_an_uncovered_segment() {
    roomy(coverage_refuses_an_uncovered_segment);
}

fn coverage_refuses_an_uncovered_segment() {
    let prev = w6_floor_parent();
    let every: std::vec::Vec<u32> = (0..=9).collect();
    let (covered, _) = w6_join_with_floor(w6_floor(prev, &every));
    assert!(covered.is_ready(), "the covered segment joins");
    assert!(
        (0..=9).all(|n| covered.node_info.is_seeded(n)),
        "every node seeded"
    );

    let omitting: std::vec::Vec<u32> = (0..=9).filter(|&n| n != 5).collect();
    for (what, floor) in [
        ("node #5 omitted", w6_floor(prev, &omitting)),
        ("no balance block", linked_transfer_block(102, prev)),
    ] {
        let (bc, hashes) = w6_join_with_floor(floor);
        assert!(!bc.is_ready(), "{what}: refused");
        for seq in 97..=107u32 {
            assert_eq!(
                bc.blocks.find(seq, &hashes[(seq - 97) as usize]).is_some(),
                seq < 102,
                "{what}: #{seq}"
            );
        }
        assert_eq!(bc.evaluate_stopping_condition(), None, "{what}");
    }
}

/// AC5.2 (DEC-577) — FR2 picks the uncovered branch, worth more, over the
/// covered fork at #102. The pass deletes it from #102 up, and the same
/// drive goes on to the fork and reaches Ready on it.
#[test]
fn after_an_uncovered_branch_the_drive_takes_the_covered_fork() {
    roomy(uncovered_then_covered);
}

fn uncovered_then_covered() {
    let prev = w6_floor_parent();
    let every: std::vec::Vec<u32> = (0..=9).collect();
    let omitting: std::vec::Vec<u32> = (0..=9).filter(|&n| n != 5).collect();
    let mut bad = w6_segment_with_floor(w6_floor(prev, &omitting));
    // Fourteen slots: the branch ends at #106, the fork at #105.
    bad.truncate(9);
    let above = w6_config_anchor_block(106, bad[8].view().hash());
    bad.push(revalue(&above, 500));
    let covered = w6_segment_with_floor(w6_floor(prev, &every));
    let fork = &covered[5..9];
    assert_eq!(fork[0].view().sequence(), 102);
    let mut bc = new_w6_chain_as(5);
    for block in bad.iter().chain(fork) {
        bc.tier1_admit(&block.view(), &block.view().hash())
            .expect("admitted");
    }
    let held = |bc: &W6Chain, block: &Block| {
        bc.blocks
            .find(block.view().sequence(), &block.view().hash())
            .is_some()
    };
    assert_eq!(
        bc.evaluate_stopping_condition(),
        bc.blocks.find(106, &bad[9].view().hash()),
        "precondition: FR2 picks the uncovered branch"
    );
    bc.drive_dominant_chain_acquisition();
    assert!(bc.is_ready(), "Ready in the same drive");
    let head = bc.active_chain_head_idx;
    assert_eq!(
        bc.blocks.get(head).map(|entry| *entry.hash()),
        Some(fork[3].view().hash())
    );
    assert!(bad[..5].iter().all(|block| held(&bc, block)), "shared");
    assert!(bad[5..].iter().all(|block| !held(&bc, block)), "deleted");
}

/// DEC-578 — the same two branches fetched downwards by a joiner without a
/// configuration: the chain-config block #106 supplies it, and the coverage
/// deletion takes that block. The retained #100 gives it back, and the call
/// goes on to the covered fork.
#[test]
fn a_joiner_that_loses_its_configuration_takes_the_retained_one() {
    roomy(|| {
        let prev = w6_floor_parent();
        let every: std::vec::Vec<u32> = (0..=9).collect();
        let omitting: std::vec::Vec<u32> = (0..=9).filter(|&n| n != 5).collect();
        let mut bad = w6_segment_with_floor(w6_floor(prev, &omitting));
        bad.truncate(9);
        let above = w6_config_anchor_block(106, bad[8].view().hash());
        bad.push(revalue(&above, 500));
        let covered = w6_segment_with_floor(w6_floor(prev, &every));
        let fork = &covered[5..9];
        let mut bc = new_unconfigured_w6_chain();
        for block in bad[5..]
            .iter()
            .rev()
            .chain(fork.iter().rev())
            .chain(bad[1..5].iter().rev())
        {
            bc.tier1_admit(&block.view(), &block.view().hash())
                .expect("admitted");
        }
        let find = |bc: &W6Chain, block: &Block| {
            bc.blocks
                .find(block.view().sequence(), &block.view().hash())
        };
        assert_eq!(
            Some(bc.tentative_config_block_idx),
            find(&bc, &bad[9]),
            "precondition: #106 supplied the configuration"
        );
        let _ = bc.receive_block(bad[0].view(), 0);
        assert_eq!(find(&bc, &bad[9]), None, "deleted");
        assert!(bc.is_ready(), "Ready in the same call");
        assert_eq!(
            bc.blocks.get(bc.active_chain_head_idx).map(|e| *e.hash()),
            Some(fork[3].view().hash())
        );
    });
}

/// AC3 — in a window-anchored FR3 pass (here under a durable lock, a
/// restarted node's; a fresh joiner's judges the same before it, DEC-542)
/// the canonical check applies from `a + W` and not below. The floor #102
/// (`a + W − 1`), its listing reordered, is trusted: no key is known below
/// it. At #108, whose drop of #102 owes every node's replay, the reversed
/// listing is refused and the canonical one (every node seeded at #102, so
/// ids ascending) passes. The boundary `a + W` itself:
/// [`the_canonical_check_starts_exactly_at_a_plus_w`].
#[test]
fn the_window_anchored_pass_checks_the_set_from_a_plus_w() {
    roomy(window_anchored_pass_checks_the_set_from_a_plus_w);
}

fn window_anchored_pass_checks_the_set_from_a_plus_w() {
    let mut reordered: std::vec::Vec<u32> = (0..=9).collect();
    reordered.swap(0, 1);
    let blocks = w6_segment_with_floor(w6_floor(w6_floor_parent(), &reordered));
    let probe = |extra: Option<&Block>| {
        let mut probe = local_node(5, long_storage(5));
        let (crypto, _, _) = test_backends();
        probe
            .chain_config
            .load_durable(window_config_builder(W6).build_signed(&crypto))
            .ok()
            .expect("the configuration is accepted content");
        let mut last = NONE_REF;
        for block in blocks.iter().chain(extra) {
            last = probe
                .tier1_admit(&block.view(), &block.view().hash())
                .expect("admitted");
        }
        let verdict = probe.run_processing_pass(last);
        (probe, verdict)
    };
    let (state, verdict) = probe(None);
    assert!(
        verdict.is_ok(),
        "the reordered floor below a + W is trusted"
    );
    let prev = blocks.last().expect("#107").view().hash();
    let canonical: std::vec::Vec<u32> = (0..=9).collect();
    let reversed: std::vec::Vec<u32> = (0..=9).rev().collect();
    for (what, owners, refused) in [
        ("canonical", &canonical, false),
        ("reversed", &reversed, true),
    ] {
        let block = listed_balance_block(&state, 108, prev, owners, 9);
        let (probe, verdict) = probe(Some(&block));
        match verdict {
            Ok(_) => assert!(!refused, "{what}: passes"),
            Err(ProcessingError::Invalid { block_idx, reason }) => {
                assert!(refused, "{what}: refused with {reason:?}");
                assert_eq!(reason, ValidationReason::BalanceNotCanonical, "{what}");
                assert_eq!(probe.blocks.get(block_idx).expect("held").sequence(), 108);
            }
            Err(other) => panic!("{what}: a local failure {other:?}"),
        }
    }
}

/// AC3 (DEC-517 / DEC-518; Story 9.3 review P12) — the boundary itself: on
/// [`joiner_world`], #32 drops #16 and is its canonical balance replay. A
/// window-anchored pass over #16..=#32 (anchor `a` = #16, so #32 is
/// `a + W`) checks #32's set: the canonical replay passes and its reversed
/// listing is refused (`BalanceNotCanonical`). Anchored at #17, #32 lies at
/// `a + W − 1`, below the check, and the reversed listing is trusted.
#[test]
fn the_canonical_check_starts_exactly_at_a_plus_w() {
    roomy(canonical_check_starts_exactly_at_a_plus_w);
}

fn canonical_check_starts_exactly_at_a_plus_w() {
    use moonblokz_chain_types::NodeInfo;
    let (_, blocks, _, _) = joiner_world();
    let at = 16 + TEST_W;
    let real = &blocks[at as usize];
    let view = real.view();
    assert_eq!(
        view.payload_type(),
        PAYLOAD_TYPE_BALANCE,
        "#32 is a balance replay"
    );
    let payload = view.balances().expect("a balance payload");
    assert!(
        payload.iter().count() > 1,
        "precondition: an order to reverse"
    );
    // The replay's header and entries, its listing reversed.
    let signer = Crypto::new([key_of(view.creator()); PRIVATE_KEY_SIZE])
        .ok()
        .expect("test key");
    let mut builder = BlockBuilder::new().header(BlockHeader {
        version: view.version(),
        sequence: at,
        creator: view.creator(),
        mined_amount: view.mined_amount(),
        payload_type: PAYLOAD_TYPE_BALANCE,
        consumed_votes: view.consumed_votes(),
        first_voted_node: view.first_voted_node(),
        consumed_votes_from_first_voted_node: view.consumed_votes_from_first_voted_node(),
        previous_hash: view.previous_hash().try_into().expect("32 bytes"),
        signature: [0u8; SIGNATURE_SIZE],
    });
    let entries: std::vec::Vec<_> = payload.iter().collect();
    for info in entries.iter().rev() {
        let key: [u8; PUBLIC_KEY_SIZE] = info.public_key().try_into().expect("public key");
        let ni = NodeInfo::new(info.owner(), info.balance(), info.vote_count(), &key);
        builder.add_node_info(&ni).ok().expect("add node info");
    }
    builder
        .set_max_node_id(payload.max_node_id())
        .ok()
        .expect("set max node id");
    let reversed = builder.build_signed(&signer).ok().expect("build signed");
    let probe = |anchor: u32, top: &Block| {
        let mut probe = local_node(5, long_storage(5));
        let (crypto, _, _) = test_backends();
        probe
            .chain_config
            .load_durable(run_config(TEST_H, true).build_signed(&crypto))
            .ok()
            .expect("the configuration is accepted content");
        let mut last = NONE_REF;
        for block in blocks[anchor as usize..at as usize].iter().chain([top]) {
            last = probe
                .tier1_admit(&block.view(), &block.view().hash())
                .expect("admitted");
        }
        probe.run_processing_pass(last).map(|_| ())
    };
    assert_eq!(
        probe(16, real),
        Ok(()),
        "a + W: the canonical replay passes"
    );
    match probe(16, &reversed) {
        Err(ProcessingError::Invalid { reason, .. }) => {
            assert_eq!(reason, ValidationReason::BalanceNotCanonical, "a + W");
        }
        other => panic!("a + W: the reversed listing is refused, got {other:?}"),
    }
    assert_eq!(
        probe(17, &reversed),
        Ok(()),
        "a + W − 1: the reversed listing is trusted"
    );
}

// --- AC8 (D3): the supporter's balance classification -------------------------

/// The heaviest deviation-capable creator on `g`'s head other than node #0
/// and the top: `d`'s, so node #0's siblings are held beside it.
fn heaviest_deviator(g: &Chain16<LongStorage>, parent: &Block) -> u32 {
    let top = g.vote_engine.top_creator().expect("a top");
    (1..=5)
        .filter(|&c| c != top)
        .max_by_key(|&c| (v(&deviation_after(g, parent, c, 1)), c))
        .expect("a creator")
}

/// Runs `check` on every node but node #0 and `d`'s creator fed `blocks`
/// that endorses `d` (in the subgroup at `p`); at least one must.
fn on_each_supporter_of(
    blocks: &[Block],
    d: &Block,
    check: impl Fn(&mut Chain16<LongStorage>, u32),
) {
    let mut supporters = 0;
    for local in (1..=5).filter(|&n| n != d.view().creator()) {
        let mut l = peer_on(local, long_storage(local), blocks);
        if support_for(&mut l, d).is_none() {
            continue;
        }
        supporters += 1;
        check(&mut l, local);
    }
    assert!(supporters > 0, "precondition: a supporter in the subgroup");
}

/// AC8 (D3, DEC-539; pins deferred-work 646 and 650's D6 converse) — on
/// [`seed_drop_world`] a lower rank's balance deviation `d` carries the
/// replay #16 owes and is the active `y`. Node #0's transaction sibling `x`
/// (verified: node #0's key is the trust anchor; lighter than `d`, so held
/// beside it) does not carry the replay: refused support — the active
/// state, past `d`'s seed moves, would have endorsed it. Node #0's balance
/// sibling is supported (the control).
#[test]
fn a_sibling_without_the_owed_balance_replay_gets_no_support() {
    roomy(sibling_without_the_owed_replay_gets_no_support);
}

fn sibling_without_the_owed_replay_gets_no_support() {
    set_grace_admits(true);
    let (g, _, blocks) = seed_drop_world(0);
    let parent = &blocks[15];
    let d = balance_deviation(&g, parent, heaviest_deviator(&g, parent));
    let x = deviation_after(&g, parent, 0, 9);
    let control = balance_deviation(&g, parent, 0);
    assert!(
        v(&x) < v(&d) && v(&control) < v(&d),
        "precondition: held beside d"
    );
    on_each_supporter_of(&blocks, &d, |l, local| {
        super::logging::listen();
        assert_eq!(
            support_for(l, &x),
            None,
            "node {local}: no replay, no support"
        );
        super::logging::told_once("DEBUG support state=withheld", &x, "cause=replay-mismatch");
        assert_eq!(verified(l, &x), Some(true), "node {local}: verified");
        assert_eq!(head_of(l), (16, d.view().hash()));
        assert!(
            support_for(l, &control).is_some(),
            "node {local}: the replay"
        );
    });
    set_grace_admits(false);
}

/// AC8 (D3, the presence converse) — at #18, whose drop owes nothing (the
/// canonical #16 moved every seed), a lower rank's transaction deviation
/// `d` is the active `y`. A lighter node's balance sibling `x` is refused
/// support (an unowed balance block: the reward-farming variant), its
/// transaction sibling is supported (the control). Every key is verified
/// here: the seeds moved at #16, below the parent.
#[test]
fn an_unowed_balance_sibling_gets_no_support() {
    roomy(unowed_balance_sibling_gets_no_support);
}

fn unowed_balance_sibling_gets_no_support() {
    set_grace_admits(true);
    let (mut g, _, mut blocks) = seed_drop_world(0);
    for _ in 16..=17 {
        let block = top_extension(&g, 1, 0);
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        blocks.push(block);
    }
    assert_eq!(g.next_obligation, Some(TailObligation::None));
    let parent = &blocks[17];
    let top = g.vote_engine.top_creator().expect("a top");
    let deviator = heaviest_deviator(&g, parent);
    let d = deviation_after(&g, parent, deviator, 1);
    let lighter = (0..=5)
        .filter(|&c| c != top && c != deviator)
        .min_by_key(|&c| (v(&deviation_after(&g, parent, c, 2)), c))
        .expect("a creator");
    let x = balance_deviation(&g, parent, lighter);
    let control = deviation_after(&g, parent, lighter, 2);
    assert!(
        v(&x) < v(&d) && v(&control) < v(&d),
        "precondition: held beside d"
    );
    on_each_supporter_of(&blocks, &d, |l, local| {
        if local == lighter {
            return;
        }
        assert_eq!(support_for(l, &x), None, "node {local}: unowed");
        assert_eq!(verified(l, &x), Some(true), "node {local}: verified");
        assert!(
            support_for(l, &control).is_some(),
            "node {local}: the control"
        );
    });
    set_grace_admits(false);
}

// --- AC9 (D4): grace arming by a due balance replay ---------------------------

/// The node of `rank` in [`seed_drop_world`]'s order at #15.
fn seed_drop_rank(rank: u32) -> u32 {
    let (g, _, _) = seed_drop_world(0);
    (0..=5)
        .find(|&n| crate::creator::rank_of(&g.vote_engine, n) == rank)
        .expect("a node of that rank")
}

/// AC9 (D4 direct case, DEC-540; mirrors 9.2's
/// `a_silent_tops_replay_is_made_by_rank_one_in_deviation_form`) — on
/// [`seed_drop_world`] the top is silent and every mempool is empty. The
/// owed balance replay arms the schedule, so rank 1 makes it at its first
/// rank instant in deviation form — the canonical set — and opens its
/// accumulator; peers with an empty mempool admit it and one supports it.
#[test]
fn a_silent_tops_balance_replay_is_made_by_rank_one() {
    roomy(silent_tops_balance_replay_by_rank_one);
}

fn silent_tops_balance_replay_by_rank_one() {
    let r1 = seed_drop_rank(1);
    let (g, mut l, blocks) = seed_drop_world(r1);
    l.replenishment_at = PARKED;
    assert_eq!(l.grace_state, GraceState::Armed, "armed by the owed replay");
    assert_eq!(l.mempool.entry_count(), 0);
    let top = g.vote_engine.top_creator().expect("a top");
    let at = l.rank_instant(1).expect("rank 1's instant");
    let (outcome, _) = l.on_tick(at - 1);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    let (outcome, _) = l.on_tick(at);
    let replay = created(&l, outcome);
    let view = replay.view();
    assert_eq!(
        (view.sequence(), view.creator(), view.first_voted_node()),
        (16, r1, top),
        "rank 1's deviation form"
    );
    let canonical = balance_snapshot(&g, 16, blocks[15].view().hash());
    assert_eq!(
        view.payload(),
        canonical.view().payload(),
        "the canonical set"
    );
    assert_eq!(l.approval.deviation(), Some((16, &view.hash())));
    assert_eq!(
        (l.run_obligation, l.run_obligation_tip),
        (l.next_obligation, slot(&l, &replay)),
        "the own deviation records its run's classification (DEC-538)"
    );
    let mut supporters = 0;
    for peer_id in (0..=5).filter(|&n| n != r1) {
        let mut peer = peer_of(peer_id, &blocks);
        assert_eq!(peer.mempool.entry_count(), 0);
        let t = peer.rank_instant(1).expect("the peer's schedule is armed");
        let (outcome, _) = peer.receive_block(replay.view(), t);
        match outcome {
            ReceiveBlockOutcome::AcceptedAndSendSupport(_) => supporters += 1,
            ReceiveBlockOutcome::AcceptedSilently => {}
            other => panic!("node {peer_id}: {other:?}"),
        }
        assert_eq!(
            head_of(&peer),
            (16, view.hash()),
            "node {peer_id} admits it"
        );
    }
    assert!(supporters > 0, "a peer supports the fallback");
}

/// AC9 (D4 run case, DEC-540; mirrors 9.2's
/// `a_silent_proposer_past_its_opener_gets_a_sibling_that_converges`, its
/// first half) — rank 1's balance deviation `d1` at #16 opens a run, its
/// override-form chain-config replay at #17 (dropping #1) is the run's
/// head, and the proposer falls silent. A node with an unarmed schedule is
/// armed by the run case alone — the opener is a balance block (block
/// `p − W` = #0 is no chain-config block) — and at its rank instant makes
/// the sibling of `d1`, `d1`'s payload on #15, which a peer admits. The
/// contrast: nothing owed with an empty mempool arms nothing
/// (`replay.rs` `nothing_owed_and_an_empty_mempool_arm_no_fallback`).
#[test]
fn an_unarmed_node_in_a_quiet_balance_run_makes_the_sibling() {
    roomy(unarmed_node_in_a_quiet_balance_run_makes_the_sibling);
}

fn unarmed_node_in_a_quiet_balance_run_makes_the_sibling() {
    let (r1, r2) = (seed_drop_rank(1), seed_drop_rank(2));
    let (mut g, mut l, mut blocks) = seed_drop_world(r2);
    let d1 = balance_deviation(&g, &blocks[15], r1);
    let r17 = reheader(
        &chain_config_anchor_block(17, d1.view().hash()),
        r1,
        0,
        r1,
        0,
        key_of(r1),
    );
    for chain in [&mut g, &mut l] {
        for block in [&d1, &r17] {
            assert!(matches!(
                receive(chain, block),
                ReceiveBlockOutcome::AcceptedSilently
                    | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
            ));
        }
    }
    assert_eq!(head_of(&l), (17, r17.view().hash()), "the run's head");
    assert_eq!(l.active_open_run, 16);
    l.replenishment_at = PARKED;
    l.grace_state = GraceState::Unarmed;
    let (outcome, _) = l.on_tick(l.t_accept);
    assert!(!matches!(outcome, TickOutcome::SendCreatedBlock(_)));
    assert_eq!(l.grace_state, GraceState::Armed, "the run case arms it");
    let at = l.rank_instant(2).expect("an instant");
    let (outcome, _) = l.on_tick(at);
    let sibling = created(&l, outcome);
    let view = sibling.view();
    assert_eq!(
        (view.sequence(), view.creator(), view.first_voted_node()),
        (16, r2, d1.view().first_voted_node())
    );
    assert_eq!(view.previous_hash(), &blocks[15].view().hash()[..]);
    assert_eq!(view.payload(), d1.view().payload(), "d1's content");
    assert!(matches!(
        receive(&mut g, &sibling),
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    blocks.push(d1);
}

// --- AC6 (D1): the off-chain run's balance replay ----------------------------

/// The balance replay `deviation`'s creator owes on it, built as that
/// creator's run replay (the override form) by the production builder on a
/// peer that holds `blocks` and `deviation` as its head.
fn run_balance_replay(blocks: &[Block], deviation: &Block) -> Block {
    let creator = deviation.view().creator();
    let mut c = peer_on(creator, long_storage(creator), blocks);
    assert_eq!(
        receive(&mut c, deviation),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let head = c.active_chain_head_idx;
    let w = c.active_chain_length().expect("a window");
    let dropped = c
        .dropped_by_extension(head, c.snake_chain_tail_idx, w)
        .ok()
        .flatten()
        .expect("a drop");
    assert_eq!(c.tail_obligation(dropped), Ok(TailObligation::Balance));
    let view = deviation.view();
    let header = c
        .post_deviation_header(view.sequence(), view.hash())
        .expect("a header");
    let mut out = crate::api::creation::unbuilt_block();
    c.build_replay_into(TailObligation::Balance, dropped, header, &mut out)
        .expect("the replay builds");
    out
}

/// AC6 (DEC-537; DEC-513's open half) — on [`cut_world_with`] carried by its
/// tops to `p − 1`, position `p + 1` drops node `K_max`'s registration, its
/// seed source still (the `K_max` cut left it out of #16's replay): a balance
/// replay is owed there on every branch. The local node's deviation `d` at
/// `p` is held beside a heavier deviation `y` on the same `u`, whose creator
/// carries its run's balance replay at `p + 1` (the active head). The local
/// run's next position is classified Balance on `d`'s branch (DEC-538),
/// paced by FR29 (ID 27), and its replay lists `d`'s branch's own canonical
/// set — what `d`'s creator builds with `d` as its head — not the active
/// side's (the two differ in the creators' credits). A peer admits it; the
/// run's evidence then switches the node and the peer to `d`'s branch, whose
/// replay the switch walk judges at Tier 3.
#[test]
fn an_off_chain_runs_balance_replay_lists_its_own_branch() {
    roomy(off_chain_runs_balance_replay_lists_its_own_branch);
}

/// [`cut_world_with`] (node `K_max`'s registration moved so its drop's
/// parent is no clean slot) carried by its tops to `p − 1`, where `p + 1`
/// drops node `K_max`'s registration — its seed source still (the `K_max`
/// cut left it out of #16's replay): a balance replay is owed at `p + 1` on
/// every branch. Returns `g` at `p − 1`, the blocks #0..=#p − 1, the seed
/// sequences and `p`.
fn seed_run_world() -> (
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
    std::vec::Vec<u32>,
    u32,
) {
    let (mut g, mut blocks, seeds) = cut_world_with(true);
    let last = *seeds.last().expect("a registration");
    let p = last + TEST_W - 1;
    assert!(!crate::api::evidence::is_clean_slot(p, Some(TEST_H)));
    while head_of(&g).0 + 1 < p {
        let top = g.vote_engine.top_creator().expect("a top");
        let target = 1 + (head_of(&g).0 % (seeds.len() as u32 - 1));
        let target = if target == top { 0 } else { target };
        let block = top_extension(&g, target, u64::from(head_of(&g).0));
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        blocks.push(block);
    }
    (g, blocks, seeds, p)
}

/// [`an_off_chain_runs_balance_replay_lists_its_own_branch`]'s world:
/// `(g, l, blocks #0..=#p − 1, d, r_y, p, local, heavier)` — the peer and
/// the local node both holding `d`, the heavier `y` and `y`'s run replay
/// `r_y` at `p + 1` (the active head), the local accumulator not yet open.
#[allow(clippy::type_complexity)]
fn off_chain_balance_world() -> (
    Chain16<LongStorage>,
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
    Block,
    Block,
    u32,
    u32,
    u32,
) {
    let (mut g, blocks, seeds, p) = seed_run_world();
    let parent = blocks.last().expect("p − 1");
    let top = g.vote_engine.top_creator().expect("a top");
    let mut by_value: std::vec::Vec<u32> = (0..seeds.len() as u32).filter(|&c| c != top).collect();
    by_value.sort_by_key(|&c| core::cmp::Reverse((v(&deviation_after(&g, parent, c, 1)), c)));
    let (heavier, local) = (by_value[0], by_value[1]);
    let d = deviation_after(&g, parent, local, 1);
    let y = deviation_after(&g, parent, heavier, 4);
    assert!(v(&y) > v(&d), "precondition: y outweighs d by value");
    let mut l = peer_on(local, long_storage(local), &blocks);
    l.replenishment_at = PARKED;
    let r_y = run_balance_replay(&blocks, &y);
    for chain in [&mut g, &mut l] {
        for block in [&d, &y, &r_y] {
            assert_eq!(receive(chain, block), ReceiveBlockOutcome::AcceptedSilently);
        }
    }
    assert_eq!(
        head_of(&l),
        (p + 1, r_y.view().hash()),
        "the active side's replay"
    );
    (g, l, blocks, d, r_y, p, local, heavier)
}

fn off_chain_runs_balance_replay_lists_its_own_branch() {
    let (mut g, mut l, blocks, d, r_y, p, local, heavier) = off_chain_balance_world();
    let d_idx = slot(&l, &d);
    accumulate(&mut l, &d, d_idx, 1);
    assert_eq!(
        (l.run_obligation, l.run_obligation_tip),
        (Some(TailObligation::Balance), d_idx),
        "owed on d's branch too"
    );
    let due = l.t_accept + insertion_delay(&l);
    l.last_emit_ms = l.t_accept;
    assert_eq!(
        l.run_step(due - 1),
        Some((d_idx, ApprovalStep::WaitUntil(due)))
    );
    assert_eq!(l.run_step(due), Some((d_idx, ApprovalStep::Replay)));
    let (outcome, _) = l.on_tick(due);
    let replay = created(&l, outcome);
    let view = replay.view();
    assert_eq!(view.previous_hash(), &d.view().hash()[..], "on d");
    assert_eq!((view.creator(), view.first_voted_node()), (local, local));
    let own_branch = run_balance_replay(&blocks, &d);
    assert_eq!(
        view.payload(),
        own_branch.view().payload(),
        "d's branch's set"
    );
    assert_ne!(
        view.payload(),
        r_y.view().payload(),
        "not the active side's"
    );
    let balance = |block: &Block, node: u32| {
        block
            .balances()
            .expect("a balance payload")
            .iter()
            .find(|info| info.owner() == node)
            .map(|info| info.balance())
    };
    let mut compared = 0;
    for node in [local, heavier] {
        if let (Some(on_d), Some(on_y)) = (balance(&replay, node), balance(&r_y, node)) {
            assert_ne!(on_d, on_y, "node {node}: the creators' credits differ");
            compared += 1;
        }
    }
    assert!(compared > 0, "a creator is listed on both");
    assert_eq!(status_of(&l, &replay), Some(BlockStatus::Connected));
    assert_eq!(
        receive(&mut g, &replay),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let r_idx = slot(&l, &replay);
    assert_eq!(
        (l.run_obligation, l.run_obligation_tip),
        (Some(TailObligation::None), r_idx)
    );
    let (_, r_eff, _) = l.approval.counts();
    let members: std::vec::Vec<u32> = l.approval.members().to_vec();
    for &member in &members[1..usize::from(r_eff)] {
        assert_eq!(
            intake(&mut l, &support_by(member, local, p, d.view().hash())),
            ReceiveSupportOutcome::Accepted
        );
    }
    assert_eq!(l.run_step(due), Some((r_idx, ApprovalStep::Evidence)));
    let (outcome, _) = l.on_tick(due);
    let evidence = created(&l, outcome);
    assert_eq!(
        head_of(&l),
        (p + 2, evidence.view().hash()),
        "switched to d's branch"
    );
    assert_eq!(
        receive(&mut g, &evidence),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(
        head_of(&g),
        head_of(&l),
        "the peer's switch walk judged the replay"
    );
}

// --- AC13: FR63 determinism -----------------------------------------------------

/// One event of [`off_chain_balance_events`]: the created block's bytes,
/// the `NextCall` instant, the head and the recorded classification of the
/// own run's next position with the block it names (by sequence).
type BalanceEvent = (
    Option<std::vec::Vec<u8>>,
    Option<u64>,
    (u32, [u8; 32]),
    Option<TailObligation>,
    Option<u32>,
);

/// AC6 / AC7 (DEC-537, DEC-538; Story 9.3 review P11) — the DEC-200
/// sibling whose run position owes a balance replay. On [`seed_run_world`]
/// the rank-1 node's deviation `y` at `p` and its run's balance replay at
/// `p + 1` are the active head, and the proposer falls silent. The rank-2
/// node, its schedule armed (as a pending transaction would arm it; the
/// arming is AC9's), makes the sibling of `y` — `y`'s payload on `p − 1` —
/// off the active chain. Its run's next position `p + 1` is classified
/// Balance on the sibling's branch and paced by FR29 (ID 27); the replay
/// lists the sibling branch's canonical set (what its creator builds with
/// the sibling as its head), not the active side's: the two differ in the
/// creators' credits. A peer admits it; the run's evidence switches the node
/// and the peer to the sibling's branch, whose replay the switch walk
/// judges at Tier 3.
#[test]
fn a_siblings_run_owes_its_own_branchs_balance_replay() {
    roomy(siblings_run_owes_its_own_branchs_balance_replay);
}

fn siblings_run_owes_its_own_branchs_balance_replay() {
    let (mut g, blocks, seeds, p) = seed_run_world();
    let parent = blocks.last().expect("p − 1");
    let rank = |r: u32| {
        (0..seeds.len() as u32)
            .find(|&n| crate::creator::rank_of(&g.vote_engine, n) == r)
            .expect("a node of that rank")
    };
    let (proposer, local) = (rank(1), rank(2));
    let y = deviation_after(&g, parent, proposer, 1);
    let r_y = run_balance_replay(&blocks, &y);
    let mut l = peer_on(local, long_storage(local), &blocks);
    for chain in [&mut g, &mut l] {
        for block in [&y, &r_y] {
            assert!(matches!(
                receive(chain, block),
                ReceiveBlockOutcome::AcceptedSilently
                    | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
            ));
        }
    }
    assert_eq!(head_of(&l), (p + 1, r_y.view().hash()), "the run's head");
    l.replenishment_at = PARKED;
    l.grace_state = GraceState::Armed;
    let at = l.rank_instant(2).expect("an instant");
    let (outcome, _) = l.on_tick(at);
    let sibling = created(&l, outcome);
    let view = sibling.view();
    assert_eq!((view.sequence(), view.creator()), (p, local));
    assert_eq!(view.previous_hash(), &parent.view().hash()[..]);
    assert_eq!(view.payload(), y.view().payload(), "y's content");
    assert!(matches!(
        receive(&mut g, &sibling),
        ReceiveBlockOutcome::AcceptedSilently | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
    ));
    let s_idx = slot(&l, &sibling);
    assert_eq!(
        (l.run_obligation, l.run_obligation_tip),
        (Some(TailObligation::Balance), s_idx),
        "owed on the sibling's branch"
    );
    let due = l.last_emit_ms + insertion_delay(&l);
    assert_eq!(
        l.run_step(due - 1),
        Some((s_idx, ApprovalStep::WaitUntil(due)))
    );
    assert_eq!(l.run_step(due), Some((s_idx, ApprovalStep::Replay)));
    let (outcome, _) = l.on_tick(due);
    let replay = created(&l, outcome);
    let view = replay.view();
    assert_eq!(
        view.previous_hash(),
        &sibling.view().hash()[..],
        "on the sibling"
    );
    assert_eq!(view.creator(), local);
    let own_branch = run_balance_replay(&blocks, &sibling);
    assert_eq!(
        view.payload(),
        own_branch.view().payload(),
        "the sibling's branch's set"
    );
    assert_ne!(
        view.payload(),
        r_y.view().payload(),
        "not the active side's"
    );
    assert_eq!(
        receive(&mut g, &replay),
        ReceiveBlockOutcome::AcceptedSilently
    );
    let r_idx = slot(&l, &replay);
    let (_, r_eff, _) = l.approval.counts();
    let members: std::vec::Vec<u32> = l.approval.members().to_vec();
    for &member in &members[..usize::from(r_eff)] {
        assert_eq!(
            intake(&mut l, &support_by(member, local, p, sibling.view().hash())),
            ReceiveSupportOutcome::Accepted
        );
    }
    assert_eq!(l.run_step(due), Some((r_idx, ApprovalStep::Evidence)));
    let (outcome, _) = l.on_tick(due);
    let evidence = created(&l, outcome);
    assert_eq!(
        head_of(&l),
        (p + 2, evidence.view().hash()),
        "switched to the sibling's branch"
    );
    assert_eq!(
        receive(&mut g, &evidence),
        ReceiveBlockOutcome::AcceptedSilently
    );
    assert_eq!(
        head_of(&g),
        head_of(&l),
        "the peer's switch walk judged the replay"
    );
}

/// [`off_chain_balance_world`]'s run as a fixed event sequence: the
/// opening with one support, ticks every ID 27 / 2 from it (the balance
/// replay at the due one), the remaining supports, and the evidence tick.
fn off_chain_balance_events() -> std::vec::Vec<BalanceEvent> {
    let (_, mut l, _, d, _, p, local, _) = off_chain_balance_world();
    let record = |l: &Chain16<LongStorage>, bytes: Option<std::vec::Vec<u8>>, next: NextCall| {
        let instant = match next {
            NextCall::At(at) => Some(at),
            NextCall::Idle => None,
        };
        let tip = l.blocks.get(l.run_obligation_tip).map(BlockEntry::sequence);
        (bytes, instant, head_of(l), l.run_obligation, tip)
    };
    let mut events = std::vec::Vec::new();
    let d_idx = slot(&l, &d);
    accumulate(&mut l, &d, d_idx, 1);
    let start = l.t_accept;
    l.last_emit_ms = start;
    let step = insertion_delay(&l) / 2;
    let tick = |l: &mut Chain16<LongStorage>, now: u64| {
        let (outcome, next) = l.on_tick(now);
        let bytes = match outcome {
            TickOutcome::SendCreatedBlock(_) => {
                Some(created(l, outcome).view().serialized_bytes().to_vec())
            }
            _ => None,
        };
        record(l, bytes, next)
    };
    for k in 1..=3u64 {
        events.push(tick(&mut l, start + k * step));
    }
    let (_, r_eff, _) = l.approval.counts();
    let members: std::vec::Vec<u32> = l.approval.members().to_vec();
    for &member in &members[1..usize::from(r_eff)] {
        assert_eq!(
            intake(&mut l, &support_by(member, local, p, d.view().hash())),
            ReceiveSupportOutcome::Accepted
        );
    }
    events.push(tick(&mut l, start + 4 * step));
    events
}

/// AC13 (FR63) — the fixed event sequence of an off-chain run whose next
/// position drops a seed-source block, run twice from identical
/// construction inputs, gives the same detection point (the recorded
/// Balance, DEC-538), the same balance replay bytes (the branch's
/// canonical set, DEC-537), `NextCall` sequence and heads; the sequence
/// holds the replay at `p + 1` and the evidence at `p + 2`.
#[test]
fn an_off_chain_balance_run_is_deterministic() {
    roomy(|| {
        let first = off_chain_balance_events();
        let second = off_chain_balance_events();
        assert!(first == second, "FR63: identical inputs, identical outputs");
        let created: std::vec::Vec<(u32, u8)> = first
            .iter()
            .filter_map(|(bytes, ..)| bytes.as_ref())
            .map(|bytes| {
                let block = Block::from_bytes(bytes).ok().expect("a block");
                let view = block.view();
                (view.sequence(), view.payload_type())
            })
            .collect();
        assert_eq!(created.len(), 2, "{created:?}");
        assert_eq!(created[0].1, PAYLOAD_TYPE_BALANCE, "the replay first");
        assert_eq!(created[1].1, PAYLOAD_TYPE_APPROVAL, "then the evidence");
        assert_eq!(created[1].0, created[0].0 + 1);
    });
}
