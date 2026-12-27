//! Test fixtures used by more than one test file, in their original order.

use super::creation::PARKED;
use super::fact::LongStorage;
use super::*;

pub(super) type TestChain = Blockchain<
    Crypto,
    MemoryBackend<{ 8 * MAX_BLOCK_SIZE + 8000 }>,
    TestConfig,
    16,
    16,
    TEST_MAX_BLOCKS,
    4,
    TEST_UTXO_BYTES,
    TEST_MEMPOOL_BYTES,
    TEST_MEMPOOL_ENTRIES,
>;

pub(super) fn new_test_chain() -> TestChain {
    let (crypto, storage, _) = test_backends();
    // A node that already holds a chain configuration — the state every
    // post-genesis test assumes, and what the retired stub gave them for
    // free by answering every accessor unconditionally.
    let chain_config = locked_chain_config(&crypto, TestChain::BUILD_LIMITS);
    let node_zero = *crypto.public_key().serialize();
    let mut bc_slot = core::mem::MaybeUninit::<TestChain>::uninit();
    TestChain::init(
        &mut bc_slot,
        crypto,
        storage,
        chain_config,
        5,
        node_zero,
        crate::test_seed(0),
    );
    // SAFETY: `init` returned, so every field of `bc_slot` is initialized.
    unsafe { bc_slot.assume_init() }
}

pub(super) fn node_transfer_block(seq: u32, vote: u32, anchor: u32, initializer: u32) -> Block {
    // The block-creator signature is not a Tier 1 gate in Epic 4
    // (opportunistic / ready-state), so any signer works for these tests.
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let nt = NodeTransfer::new_signed(
        vote,
        anchor,
        initializer,
        9,
        100,
        TEST_TRANSFER_FEE,
        0,
        &signer,
    );
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator: 0,
        mined_amount: 0,
        payload_type: PAYLOAD_TYPE_TRANSACTION,
        consumed_votes: 0,
        first_voted_node: 0,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: [0u8; 32],
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    builder
        .add_node_transfer(&nt)
        .ok()
        .expect("add node transfer");
    builder.build_signed(&signer).ok().expect("build signed")
}

/// Block #0 of the fixed FR54 shape (DEC-269), built by the same builder as
/// `process_genesis` and signed by the universal test key — the test chains'
/// trust anchor — carrying `amount`. Distinct amounts give distinct blocks #0.
pub(super) fn genesis_zero_block(amount: u64) -> Block {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let anchor = *signer.public_key().serialize();
    let mut header = [0u8; HEADER_SIZE];
    header[0] = 1;
    let mut block = Block::from_bytes(&header).ok().expect("header-only block");
    crate::api::genesis::genesis_block_zero(&signer, &anchor, amount, &mut block);
    block
}

/// A block #0 assembled from its parts, for the Story 6.10 intake and pass
/// tests that need one field changed: the two transactions in the fixed
/// order, under a canonical header with `previous_hash` = `prev`, signed by
/// `block_signer`.
pub(super) fn block_zero_from(
    registration: &Registration,
    transfer: &NodeTransfer,
    prev: [u8; 32],
    block_signer: &Crypto,
) -> Block {
    let header = BlockHeader {
        version: 1,
        sequence: 0,
        creator: 0,
        mined_amount: 0,
        payload_type: PAYLOAD_TYPE_TRANSACTION,
        consumed_votes: 0,
        first_voted_node: 0,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    builder
        .add_registration(registration)
        .ok()
        .expect("add registration");
    builder
        .add_node_transfer(transfer)
        .ok()
        .expect("add transfer");
    builder
        .build_signed(block_signer)
        .ok()
        .expect("build signed")
}

/// The test anchor's own block #0 transactions: node #0's registration and a
/// self-transfer of `amount`, both signed by the universal test key.
pub(super) fn genesis_zero_transactions(amount: u64) -> (Crypto, Registration, NodeTransfer) {
    let anchor = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let anchor_pk = *anchor.public_key().serialize();
    let registration = Registration::new_signed(0, 0, 0, 0, 0, 0, &anchor_pk, &anchor);
    let transfer = NodeTransfer::new_signed(0, 0, 0, 0, amount, 0, 0, &anchor);
    (anchor, registration, transfer)
}

/// A transfer block whose `previous_hash` is set to `prev` (so it can extend
/// a specific parent). `node_transfer_block` zero-fills `previous_hash`, which
/// makes an orphan (Stored head); this helper links a child to its parent.
pub(super) fn linked_transfer_block(seq: u32, prev: [u8; 32]) -> Block {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    // Node 7's transfer votes for the creator, node #0, whose vote the
    // creator reset clears in the same block: it moves no vote, so node #0
    // stays the FR38 top (I-10, Story 8.2).
    let nt = NodeTransfer::new_signed(
        0,
        seq.saturating_sub(1),
        7,
        9,
        100,
        TEST_TRANSFER_FEE,
        0,
        &signer,
    );
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator: 0,
        mined_amount: 0,
        payload_type: PAYLOAD_TYPE_TRANSACTION,
        consumed_votes: 0,
        first_voted_node: 0,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    builder
        .add_node_transfer(&nt)
        .ok()
        .expect("add node transfer");
    builder.build_signed(&signer).ok().expect("build signed")
}

/// A linked child block with a tweakable `vote` salt, so two blocks at the same
/// `(sequence, previous_hash)` get distinct hashes — for the tie-break test.
pub(super) fn salted_linked_block(seq: u32, prev: [u8; 32], vote: u32) -> Block {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let nt = NodeTransfer::new_signed(
        vote,
        seq.saturating_sub(1),
        7,
        9,
        100,
        TEST_TRANSFER_FEE,
        0,
        &signer,
    );
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator: 0,
        mined_amount: 0,
        payload_type: PAYLOAD_TYPE_TRANSACTION,
        consumed_votes: 0,
        first_voted_node: 0,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    builder
        .add_node_transfer(&nt)
        .ok()
        .expect("add node transfer");
    builder.build_signed(&signer).ok().expect("build signed")
}

/// The window [`W6Chain`]'s configurations declare: its whole capacity.
/// 6 is the smallest window with a legal horizon (configuration §6 check
/// 21: `H ≥ 3` divides `W`, `H < W`), and its horizon is 3, so the clean
/// slots (Story 6.7 D8) are the sequences `≡ 2 (mod 3)`.
pub(super) const W6: u32 = 6;

/// A test chain with a small active-chain capacity (`SNAKE_CHAIN_LENGTH_MAX =
/// 6`), configured with a window of the same length, so an active-length
/// segment fits the test harness's block storage. Same shape as
/// `new_test_chain` otherwise (local_node_id 5, join/Collecting), but on
/// [`W6Storage`].
pub(super) type W6Chain = Blockchain<
    Crypto,
    W6Storage,
    TestConfig,
    16,
    6,
    16,
    4,
    TEST_UTXO_BYTES,
    TEST_MEMPOOL_BYTES,
    TEST_MEMPOOL_ENTRIES,
>;

/// The W6 harness's storage: fourteen block slots. A window-anchored join
/// holds `W + H = 9` blocks; the others are kept for forks and extensions
/// (a switch across the seed points needs a four-block branch beside the
/// join).
pub(super) type W6Storage = MemoryBackend<{ 14 * MAX_BLOCK_SIZE + 8000 }>;

/// A [`W6Storage`] initialized as [`test_backends`]' storage is.
pub(super) fn w6_storage() -> W6Storage {
    let mut storage = W6Storage::new();
    storage
        .init([1u8; PRIVATE_KEY_SIZE], 0, [0u8; INIT_PARAMS_SIZE])
        .ok()
        .expect("the test backend initializes");
    storage
}

/// A [`W6Chain`] durably locked on its configuration (`W = 6`, `H = 3`),
/// Collecting, as local node #5 (holding node #0's key: it never creates).
pub(super) fn new_w6_chain() -> W6Chain {
    new_w6_chain_as(5)
}

/// [`new_w6_chain`] as the local node `local` (node #0's key either way).
pub(super) fn new_w6_chain_as(local: u32) -> W6Chain {
    let (crypto, _, _) = test_backends();
    let storage = w6_storage();
    // This harness's own capacities, not `TestChain`'s: its window is 6.
    let mut chain_config = empty_chain_config(W6Chain::BUILD_LIMITS);
    chain_config
        .load_durable(window_config_builder(W6).build_signed(&crypto))
        .ok()
        .expect("the W6 configuration is accepted content");
    let node_zero = *crypto.public_key().serialize();
    let mut slot = core::mem::MaybeUninit::uninit();
    Blockchain::init(
        &mut slot,
        crypto,
        storage,
        chain_config,
        local,
        node_zero,
        crate::test_seed(0),
    );
    // SAFETY: `init` returned, so every field of `slot` is initialized.
    unsafe { slot.assume_init() }
}

/// As [`new_w6_chain`], but holding **no** configuration — the joining node's
/// starting state on the small-window harness.
pub(super) fn new_unconfigured_w6_chain() -> W6Chain {
    let (crypto, _, _) = test_backends();
    let storage = w6_storage();
    let chain_config = empty_chain_config(W6Chain::BUILD_LIMITS);
    let node_zero = *crypto.public_key().serialize();
    let mut slot = core::mem::MaybeUninit::uninit();
    Blockchain::init(
        &mut slot,
        crypto,
        storage,
        chain_config,
        5,
        node_zero,
        crate::test_seed(0),
    );
    // SAFETY: `init` returned, so every field of `slot` is initialized.
    unsafe { slot.assume_init() }
}

/// A `payload_type=1` block carrying a single registration transaction,
/// linked to `prev`. Signatures are placeholders — FR3 derivation does not
/// verify them (FR6 signature validation is Story 5.4).
pub(super) fn registration_block(
    seq: u32,
    prev: [u8; 32],
    initializer: u32,
    new_node_id: u32,
    pk_byte: u8,
) -> Block {
    // Story 5.4 verifies BOTH signatures of a registration against DIFFERENT
    // keys, and enforces `new_public_key` uniqueness — so a valid registration
    // needs two signers: the **initializer** ([1u8], the universal seeded key —
    // see `balance_block`) signs the transaction, and the **new node key**
    // ([pk_byte], a distinct key giving a unique `new_public_key`) signs the
    // proof-of-possession. `Registration::new_signed` uses one signer for both,
    // which cannot express a cross-key registration, so build it via
    // `Registration::new` with the two signatures computed separately.
    let init_signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("init key");
    let new_signer = Crypto::new([pk_byte; PRIVATE_KEY_SIZE])
        .ok()
        .expect("new key");
    let new_pk = *new_signer.public_key().serialize();
    let mut new_key_sig = [0u8; SIGNATURE_SIZE];
    new_key_sig.copy_from_slice(&new_signer.prove_possession().serialize()[..SIGNATURE_SIZE]);
    // The transaction signature signs the tx bytes with its signature field
    // zeroed and the new-key signature already present (the `new_signed`
    // convention), produced here by the initializer's key.
    let zero = [0u8; SIGNATURE_SIZE];
    let unsigned = Registration::new(
        0,
        seq.saturating_sub(1),
        initializer,
        new_node_id,
        TEST_REGISTRATION_PRICE,
        TEST_REGISTRATION_FEE,
        &new_pk,
        &new_key_sig,
        &zero,
    );
    let mut tx_sig = [0u8; SIGNATURE_SIZE];
    tx_sig.copy_from_slice(&init_signer.sign(unsigned.as_bytes()).serialize()[..SIGNATURE_SIZE]);
    let reg = Registration::new(
        0,
        seq.saturating_sub(1),
        initializer,
        new_node_id,
        TEST_REGISTRATION_PRICE,
        TEST_REGISTRATION_FEE,
        &new_pk,
        &new_key_sig,
        &tx_sig,
    );
    let signer = init_signer;
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator: 0,
        mined_amount: 0,
        payload_type: PAYLOAD_TYPE_TRANSACTION,
        consumed_votes: 0,
        first_voted_node: 0,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    builder
        .add_registration(&reg)
        .ok()
        .expect("add registration");
    builder.build_signed(&signer).ok().expect("build signed")
}

/// A `payload_type=2` balance block with one `NodeInfo` entry per
/// `(owner, balance, vote_count, pk_byte)` tuple, and the given `max_node_id`.
/// A validly-signed chain-config block carrying the **base override set** —
/// the exact content `new_test_chain`'s configuration is locked on, so it
/// satisfies the FR6/FR8 content-identity check — chained to `prev`.
///
/// Every fixture that drives a candidate to a successful pass needs one of
/// these, because the FR8 final check (Story 5.9, AC3) makes a candidate
/// segment without a chain-config block in scope invalid. Placed as the
/// segment's **anchor** (lowest sequence) so it is provably inert with
/// respect to everything the fixtures assert: the shared FR37/FR36 tail runs
/// against all-zero derived state at that point, so the anti-capture interest
/// is 0 (growth on 0 is 0), the creator-vote reset overwrites a 0 with a 0,
/// and `mined_amount = 0` credits nothing. A fixture's original purpose is
/// therefore preserved exactly, not approximately.
///
/// `creator` is node 0, which the fixtures leave unseeded — so the
/// per-creator FR6 checks are skipped by the pre-seed-zone rule — and which
/// signs with the universal test key anyway, so the block is well-formed even
/// where a fixture *does* seed node 0.
pub(super) fn chain_config_anchor_block(seq: u32, prev: [u8; 32]) -> Block {
    chain_config_block_from(seq, prev, &mut window_config_builder(TEST_W))
}

/// [`chain_config_anchor_block`] for the [`W6Chain`] harness, whose
/// configuration declares its own window, [`W6`].
pub(super) fn w6_config_anchor_block(seq: u32, prev: [u8; 32]) -> Block {
    chain_config_block_from(seq, prev, &mut window_config_builder(W6))
}

/// A chain-config block at `seq`, chained to `prev`, carrying whatever
/// content `payload_builder` has framed, signed by node #0 over exactly that
/// content region.
///
/// Takes the builder by `&mut` because `build_signed` returns a slice of the
/// builder's own buffer; the caller owns the builder so the borrow outlives
/// the call.
pub(super) fn chain_config_block_from(
    seq: u32,
    prev: [u8; 32],
    payload_builder: &mut ChainConfigPayloadBuilder,
) -> Block {
    chain_config_block_mined(seq, prev, payload_builder, 0)
}

/// [`chain_config_block_from`] with a `mined_amount`: on a chain that declares
/// a `mining_reward`, every non-genesis block must carry it (FR6, Story 7.2).
pub(super) fn chain_config_block_mined(
    seq: u32,
    prev: [u8; 32],
    payload_builder: &mut ChainConfigPayloadBuilder,
    mined_amount: u32,
) -> Block {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator: 0,
        mined_amount,
        payload_type: PAYLOAD_TYPE_CHAIN_CONFIG,
        consumed_votes: 0,
        first_voted_node: 0,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let payload = payload_builder.build_signed(&signer);
    let mut builder = BlockBuilder::new().header(header);
    builder
        .set_chain_config_payload(payload)
        .ok()
        .expect("override set fits the payload");
    builder.build_signed(&signer).ok().expect("build signed")
}

/// A **second, equally valid** override set, distinct in bytes from the base
/// one: the base entries plus a literal declaring `mining_reward`'s own
/// default value 0. It resolves every parameter identically to the base set, so a node
/// adopting it behaves the same — the only thing that differs is the content
/// bytes, which is exactly what the FR7/FR8 byte-identity rules turn on.
pub(super) fn alt_config_builder() -> ChainConfigPayloadBuilder {
    let mut builder = window_config_builder(TEST_W);
    builder
        .add_literal(parameter::MINING_REWARD, &0u32.to_le_bytes())
        .ok()
        .expect("one literal entry is well-formed");
    builder
}

/// A deliberately small — but entirely legal — `block_size_limit`, used to
/// build a tentative configuration that disagrees with a candidate's own.
/// Accepted by configuration §6 check 20 at `required_support = 1`: it holds
/// a twin fact block (DEC-507), the larger of the check's two terms at that
/// threshold; far below the build's block capacity, so a realistic block can
/// exceed it.
///
/// At least five bytes above the largest of the test configuration block
/// (its 32-byte content: the four-byte `W`, `H`, block-size and node-cap
/// entries and the one-byte scheme and support entries), the one-entry
/// balance block and the one-transfer block (a clean slot's, Story 6.7 D8),
/// so all fit; below the ten-entry balance block and the six-output
/// transaction block the fixtures exceed it with ([`big_balance_entries`],
/// [`BIG_TX_OUTPUTS`]). Derived from the scheme's sizes (Story 6.17, Story
/// 8.7): 280 / 248 / 344 B under `schnorr` / `bls-min-sig` / `bls-min-pk`,
/// against 377 / 745 / 505 B for the smaller of the two large fixtures.
pub(super) const SMALL_BLOCK_SIZE_LIMIT: u32 = {
    let config_block = HEADER_SIZE + 32 + SIGNATURE_SIZE;
    let balance_block = HEADER_SIZE + 8 + NODE_INFO_SIZE;
    let transfer_block = HEADER_SIZE + 2 + moonblokz_chain_types::NODE_TRANSFER_SIZE;
    let mut largest = config_block;
    if balance_block > largest {
        largest = balance_block;
    }
    if transfer_block > largest {
        largest = transfer_block;
    }
    let fact_room = HEADER_SIZE + moonblokz_chain_types::TWIN_FACT_SIZE;
    // Story 8.6 (code review P13), Story 8.7 (DEC-507): the configuration's
    // check 20 takes the larger of the evidence and the fact term; at `r = 1`
    // the fact term must be the larger, or the limit below would not admit
    // the evidence.
    assert!(
        moonblokz_chain_types::approval_fixed_size(1, 1)
            + moonblokz_chain_types::APPROVAL_LATE_ENTRY_SIZE
            <= moonblokz_chain_types::TWIN_FACT_SIZE,
        "the fact block is smaller than the r = 1 evidence"
    );
    if fact_room > largest + 5 {
        fact_room as u32
    } else {
        (largest + 5) as u32
    }
};
// The figures above: the fact term binds under every scheme.
#[cfg(feature = "schnorr")]
const _: () = assert!(SMALL_BLOCK_SIZE_LIMIT == 280);
#[cfg(feature = "bls-min-sig")]
const _: () = assert!(SMALL_BLOCK_SIZE_LIMIT == 248);
#[cfg(feature = "bls-min-pk")]
const _: () = assert!(SMALL_BLOCK_SIZE_LIMIT == 344);

/// The entries of the balance block that exceeds [`SMALL_BLOCK_SIZE_LIMIT`]:
/// every node up to the watermark 9 (the linked transfers' actors are nodes
/// 7 and 9), so a window-anchored segment it floors is covered at `a + W`
/// (DEC-518, Story 9.3); node 7 is funded for those transfers.
pub(super) fn big_balance_entries() -> [(u32, u64, u32, u8); 10] {
    [
        (0, 0, 0, 1),
        (1, 500, 0, 0x31),
        (2, 300, 0, 0x32),
        (3, 100, 0, 0x33),
        (4, 1, 0, 0x34),
        (5, 1, 0, 0x35),
        (6, 1, 0, 0x36),
        (7, NODE_ONE_FUNDS, 0, 0x37),
        (8, 0, 0, 0x38),
        (9, 0, 0, 0x39),
    ]
}

/// The outputs of the complex transaction whose block exceeds
/// [`SMALL_BLOCK_SIZE_LIMIT`].
pub(super) const BIG_TX_OUTPUTS: [Result<u64, (u32, u64)>; 6] =
    [Ok(5), Ok(6), Ok(7), Ok(8), Ok(9), Ok(10)];

/// An override set declaring [`SMALL_BLOCK_SIZE_LIMIT`] and the window `w`.
/// It also declares `required_support = 1`: a limit this small leaves room
/// only for a one-signer approval evidence, and acceptance refuses a limit
/// below the evidence the declared threshold needs (configuration §6
/// check 20; the default threshold 40 needs well over a kilobyte).
pub(super) fn small_limit_config_builder(w: u32) -> ChainConfigPayloadBuilder {
    let mut builder = window_config_builder(w);
    builder
        .add_literal(
            parameter::BLOCK_SIZE_LIMIT,
            &SMALL_BLOCK_SIZE_LIMIT.to_le_bytes(),
        )
        .ok()
        .expect("a four-byte literal is well-formed");
    builder
        .add_literal(parameter::REQUIRED_SUPPORT, &[1])
        .ok()
        .expect("a one-byte literal is well-formed");
    builder
}

/// The content region of a chain-config block, as the FR7/FR8 comparisons
/// see it.
pub(super) fn content_of(block: &Block) -> &[u8] {
    block
        .view()
        .chain_config()
        .expect("a chain-config block frames")
        .content()
}

/// Admits a [`chain_config_anchor_block`] at `seq` chained to `prev` and
/// returns its hash, for use as the next block's `previous_hash`. The block
/// is deliberately admitted through `tier1_admit`, so the FR7 content
/// signature is really verified on the way in.
/// The test window's override set plus `mining_reward = reward` (ID 5).
pub(super) fn rewarded_config_builder(reward: u32) -> ChainConfigPayloadBuilder {
    let mut builder = window_config_builder(TEST_W);
    builder
        .add_literal(parameter::MINING_REWARD, &reward.to_le_bytes())
        .ok()
        .expect("a four-byte literal is well-formed");
    builder
}

/// [`new_test_chain`] durably locked on [`rewarded_config_builder`], for the
/// FR36 (a) credit tests: since Story 7.2 a block's `mined_amount` must equal
/// the chain's `mining_reward` (FR6, DEC-217), so a credit is observable only
/// on a chain that declares one.
pub(super) fn rewarded_test_chain(reward: u32) -> TestChain {
    test_chain_on(&mut rewarded_config_builder(reward))
}

/// [`new_test_chain`] durably locked on `builder`'s content.
pub(super) fn test_chain_on(builder: &mut ChainConfigPayloadBuilder) -> TestChain {
    let (crypto, storage, _) = test_backends();
    let mut chain_config = empty_chain_config(TestChain::BUILD_LIMITS);
    chain_config
        .load_durable(builder.build_signed(&crypto))
        .ok()
        .expect("the override set is accepted content");
    let node_zero = *crypto.public_key().serialize();
    let mut bc_slot = core::mem::MaybeUninit::<TestChain>::uninit();
    TestChain::init(
        &mut bc_slot,
        crypto,
        storage,
        chain_config,
        5,
        node_zero,
        crate::test_seed(0),
    );
    // SAFETY: `init` returned, so every field of `bc_slot` is initialized.
    unsafe { bc_slot.assume_init() }
}

/// [`admit_window_base`] for a [`rewarded_test_chain`]: the anchor carries
/// the rewarded content, and both blocks the reward as their `mined_amount`.
pub(super) fn admit_rewarded_window_base(bc: &mut TestChain, reward: u32) -> [u8; 32] {
    admit_window_base_on(bc, &mut rewarded_config_builder(reward), reward)
}

/// [`admit_window_base`] for a [`test_chain_on`] `builder`: the anchor
/// carries that content, and both blocks the chain's `mining_reward` as
/// their `mined_amount`.
pub(super) fn admit_window_base_on(
    bc: &mut TestChain,
    builder: &mut ChainConfigPayloadBuilder,
    mined: u32,
) -> [u8; 32] {
    let cfg = chain_config_block_mined(98, [0xAB; 32], builder, mined);
    let hash = cfg.view().hash();
    bc.tier1_admit(&cfg.view(), &hash)
        .expect("chain-config anchor admitted");
    let filler = pre_seed_filler(99, hash, mined);
    admit(bc, &filler);
    filler.view().hash()
}

/// The test window with no fee ceiling (`tx_fee_per_byte_max = u64::MAX`),
/// for the fee-total overflow: under the default ceiling a fee that could
/// overflow it is out of policy first (FR56).
pub(super) fn uncapped_fee_config_builder() -> ChainConfigPayloadBuilder {
    let mut builder = window_config_builder(TEST_W);
    builder
        .add_literal(parameter::TX_FEE_PER_BYTE_MAX, &u64::MAX.to_le_bytes())
        .ok()
        .expect("an eight-byte literal is well-formed");
    builder
}

/// The base of the `TEST_W` window-anchored segments, below the balance
/// seed every such fixture puts at #100: the chain-config anchor
/// ([`chain_config_anchor_block`]) at #98 and [`pre_seed_filler`] on the
/// clean slot #99 (`s ≡ K − 1 (mod K)`, `K = clean_slot_spacing(TEST_H)` =
/// 4, DEC-502), where no chain-config block may stand. Returns #99's hash.
pub(super) fn admit_window_base(bc: &mut TestChain) -> [u8; 32] {
    admit_window_base_on(bc, &mut window_config_builder(TEST_W), 0)
}

/// A clean block (DEC-265) at `seq` on `prev` for the pre-seed zone of a
/// window-anchored segment, with `mined_amount` `mined`: node #0's
/// self-transfer of nothing at the minimum fee. Below the first balance
/// block node #0 is not seeded, so the transfer and the creator credit move
/// no balance; its vote names the creator, node #0, whose reset clears it
/// in the same block (and node #0's self-vote is judged only from the first
/// balance block on); node #0 lies inside every watermark: as inert as the
/// anchor below it.
pub(super) fn pre_seed_filler(seq: u32, prev: [u8; 32], mined: u32) -> Block {
    let nt = NodeTransfer::new_signed(
        0,
        seq - 1,
        0,
        0,
        0,
        TEST_TRANSFER_FEE,
        0,
        &Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key"),
    );
    tx_block(seq, prev, mined, |b| {
        b.add_node_transfer(&nt).ok().expect("add node transfer");
    })
}

pub(super) fn balance_block(
    seq: u32,
    prev: [u8; 32],
    entries: &[(u32, u64, u32, u8)],
    max_node_id: u32,
) -> Block {
    balance_block_mined(seq, prev, entries, max_node_id, 0)
}

/// [`balance_block`] with a `mined_amount` (a chain declaring a
/// `mining_reward`, Story 7.2).
pub(super) fn balance_block_mined(
    seq: u32,
    prev: [u8; 32],
    entries: &[(u32, u64, u32, u8)],
    max_node_id: u32,
    mined: u32,
) -> Block {
    use moonblokz_chain_types::NodeInfo;
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    // Seed every node with the *real* universal test public key (node zero's,
    // = `pubkey([1u8])`), not a raw `[pk_byte; 32]` pattern: Story 5.4 verifies
    // block-creator + transaction signatures against the derived key, and all
    // test blocks/txs are `[1u8]`-signed — so a seeded node's key must be a
    // genuine key that key produces. `pk_byte` is retained in the tuple API
    // for call-site readability but no longer distinguishes the stored key.
    let real_key = *signer.public_key().serialize();
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator: 0,
        mined_amount: mined,
        payload_type: PAYLOAD_TYPE_BALANCE,
        consumed_votes: 0,
        first_voted_node: 0,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    for &(owner, balance, vote_count, _pk_byte) in entries {
        let ni = NodeInfo::new(owner, balance, vote_count, &real_key);
        builder.add_node_info(&ni).ok().expect("add node info");
    }
    builder
        .set_max_node_id(max_node_id)
        .ok()
        .expect("set max node id");
    builder.build_signed(&signer).ok().expect("build signed")
}

/// A `payload_type=1` block with a single node transfer of `amount` (+`fee`)
/// from `initializer` to `receiver`, linked to `prev`.
pub(super) fn transfer_block(
    seq: u32,
    prev: [u8; 32],
    initializer: u32,
    receiver: u32,
    amount: u64,
    fee: u32,
    vote: u32,
) -> Block {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let nt = NodeTransfer::new_signed(
        vote,
        seq.saturating_sub(1),
        initializer,
        receiver,
        amount,
        fee,
        0,
        &signer,
    );
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator: 0,
        mined_amount: 0,
        payload_type: PAYLOAD_TYPE_TRANSACTION,
        consumed_votes: 0,
        first_voted_node: 0,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    builder.add_node_transfer(&nt).ok().expect("add transfer");
    builder.build_signed(&signer).ok().expect("build signed")
}

/// Carries `bc`'s durable storage into a brand-new node. The new node gets a
/// fresh, *unconfigured* configuration module and an empty tree: everything
/// it ends up holding, it recovered from the durable footprint.
pub(super) fn restart(bc: TestChain) -> TestChain {
    let storage = bc.storage;
    let crypto = Crypto::new([1u8; PRIVATE_KEY_SIZE])
        .ok()
        .expect("test private key should be accepted by the backend");
    let chain_config = empty_chain_config(TestChain::BUILD_LIMITS);
    new_chain(crypto, storage, chain_config, 5, 0)
}

/// The three blocks below every W6 window-anchored segment, #97, #98 and
/// #99: with `H = 3` a window-anchored join needs `W + H = 9` blocks
/// (DEC-177), so each segment `100..` starts three blocks lower, and they
/// then lie in the FR58 horizon below the window `100..=105`. #97 is an
/// orphan. Plain transfers: they carry no essential state, so dropping
/// them binds nothing, and #98, a clean slot (Story 6.7 D8), is one. Their
/// vote names the creator, node #0, whose vote the creator-vote reset
/// clears in the same block, so they move no vote: a restart that
/// re-admits one from its released slot (lazy release) and re-derives over
/// it reaches the projection a node fed only the retained blocks does
/// (AC12.6, [`the_horizon_holds_only_the_active_path`]).
pub(super) fn w6_below() -> [Block; 3] {
    w6_below_under(100)
}

/// [`w6_below`] under a segment that starts at `base` instead of #100:
/// `base − 3 ..= base − 1` (Story 8.1's ceiling chain, DEC-436).
pub(super) fn w6_below_under(base: u32) -> [Block; 3] {
    let lowest = salted_linked_block(base - 3, [0xAB; 32], 0);
    let middle = salted_linked_block(base - 2, lowest.view().hash(), 0);
    let top = salted_linked_block(base - 1, middle.view().hash(), 0);
    [lowest, middle, top]
}

/// The top block below the window, #99 (see [`w6_below`]).
pub(super) fn w6_horizon_block() -> Block {
    let [_, _, b99] = w6_below();
    b99
}

/// A clean (Story 6.7 D8) block at `seq` on `prev` by node #0: one transfer
/// of nothing by `initiator` to itself, at the minimum fee, signed with the
/// universal test key, voting for node #0 — node #0's own while it is the
/// only node, another node's once there are more (DEC-190). The creator reset
/// clears the credit in the same block, so it moves no vote and node #0
/// stays the FR38 top (I-10, Story 8.2). Valid wherever node #0 and
/// `initiator` are seeded (a [`w6_balance_block`] seeds node 1 with that
/// key), so it extends a Ready W6 head at any position, a clean slot
/// included.
pub(super) fn w6_clean_block(seq: u32, prev: [u8; 32], initiator: u32) -> Block {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let nt = NodeTransfer::new_signed(
        0,
        seq - 1,
        initiator,
        initiator,
        0,
        TEST_TRANSFER_FEE,
        0,
        &signer,
    );
    tx_block(seq, prev, 0, |b| {
        b.add_node_transfer(&nt).ok().expect("add transfer");
    })
}

pub(super) fn slot_of(bc: &W6Chain, seq: u32, hash: &[u8; 32]) -> Option<u32> {
    bc.blocks.find(seq, hash)
}

/// Receives `block` as a child of the active head; the Story 6.0 forward
/// extension makes it the new head and, past `W`, advances the tail.
///
/// A small block that FR9 pacing would hold at `now` is received at its
/// release instant instead (Story 8.4).
pub(super) fn extend_active_head(bc: &mut W6Chain, block: &Block, now: u64) -> u32 {
    if bc.t_accept == T_ACCEPT_UNSET {
        bc.t_accept = 0;
    }
    let now = now + bc.pace_wait(&block.view(), now).unwrap_or(0);
    let (outcome, _) = bc.receive_block(block.view(), now);
    assert_eq!(outcome, ReceiveBlockOutcome::AcceptedSilently);
    let view = block.view();
    let idx = slot_of(bc, view.sequence(), &view.hash()).expect("stored");
    assert_eq!(bc.active_chain_head_idx, idx, "the extension is the head");
    assert_eq!(
        bc.blocks.get(idx).map(|e| e.status()),
        Some(BlockStatus::Active)
    );
    idx
}

/// A `payload_type=1` block of complex transactions, chained to `prev` and
/// created by `creator`. The UTXO-side builder deferred-work D32 asked for.
/// The header is in override form (`first_voted_node == creator`,
/// Story 6.7 D4): a block by a creator other than `first_voted_node` is a
/// deviation, whose open run would bind every block above it.
pub(super) fn complex_tx_block(
    seq: u32,
    prev: [u8; 32],
    creator: u32,
    mined_amount: u32,
    txs: &[&moonblokz_chain_types::ComplexTransaction],
) -> Block {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator,
        mined_amount,
        payload_type: PAYLOAD_TYPE_TRANSACTION,
        consumed_votes: 0,
        first_voted_node: creator,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    for tx in txs {
        builder
            .add_complex_transaction(tx)
            .ok()
            .expect("add complex");
    }
    builder.build_signed(&signer).ok().expect("build signed")
}

/// One complex transaction (vote 0, the node-#0 exception): the given
/// UTXO inputs `(block_sequence, output_index, declared amount)`, an optional balance input
/// `(initializer, amount)` anchored just below `seq`, then the outputs, each
/// `Ok(amount)` for a UTXO output or `Err((receiver, amount))` for a
/// balance output, in order.
pub(super) fn utxo_tx(
    seq: u32,
    utxo_inputs: &[(u32, u16, u64)],
    balance_input: Option<(u32, u64)>,
    outputs: &[Result<u64, (u32, u64)>],
) -> moonblokz_chain_types::ComplexTransaction {
    utxo_tx_vote(0, seq, utxo_inputs, balance_input, outputs)
}

/// [`utxo_tx`] whose `vote` names `vote`.
pub(super) fn utxo_tx_vote(
    vote: u32,
    seq: u32,
    utxo_inputs: &[(u32, u16, u64)],
    balance_input: Option<(u32, u64)>,
    outputs: &[Result<u64, (u32, u64)>],
) -> moonblokz_chain_types::ComplexTransaction {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    utxo_tx_signed(vote, seq, utxo_inputs, balance_input, outputs, &signer)
}

/// [`utxo_tx_vote`] with every input signed by `signer` (DEC-196). Every UTXO
/// output pays the universal test key (`pubkey([1u8])`), the key every seeded
/// test node holds, so a `[1u8]`-signed spend of it verifies.
pub(super) fn utxo_tx_signed(
    vote: u32,
    seq: u32,
    utxo_inputs: &[(u32, u16, u64)],
    balance_input: Option<(u32, u64)>,
    outputs: &[Result<u64, (u32, u64)>],
    signer: &Crypto,
) -> moonblokz_chain_types::ComplexTransaction {
    let address = *Crypto::new([1u8; PRIVATE_KEY_SIZE])
        .ok()
        .expect("test key")
        .public_key()
        .serialize();
    let mut cx = moonblokz_chain_types::ComplexTransaction::new(vote);
    for &(block_sequence, output_index, amount) in utxo_inputs {
        cx.add_utxo_input(block_sequence, output_index, amount, &[0u8; SIGNATURE_SIZE])
            .ok()
            .expect("add utxo input");
    }
    if let Some((initializer, amount)) = balance_input {
        cx.add_balance_input(seq - 1, initializer, amount, 0, &[0u8; SIGNATURE_SIZE])
            .ok()
            .expect("add balance input");
    }
    for output in outputs {
        match *output {
            Ok(amount) => cx.add_utxo_output(&address, amount),
            Err((receiver, amount)) => cx.add_balance_output(receiver, amount),
        }
        .ok()
        .expect("add output");
    }
    sign_inputs(&mut cx, signer);
    cx
}

/// A key no seeded test node holds: its signatures verify against nothing.
pub(super) fn other_key() -> Crypto {
    Crypto::new([2u8; PRIVATE_KEY_SIZE]).ok().expect("test key")
}

/// The signatures of `cx`'s inputs, in order.
pub(super) fn input_signatures(
    cx: &moonblokz_chain_types::ComplexTransaction,
) -> std::vec::Vec<std::vec::Vec<u8>> {
    let view = TransactionView::from_bytes(cx.as_bytes()).expect("a transaction");
    view.as_complex()
        .expect("complex")
        .inputs()
        .map(|input| match (input.as_utxo(), input.as_balance()) {
            (Some(u), _) => u.signature().to_vec(),
            (_, Some(b)) => b.signature().to_vec(),
            _ => unreachable!("an input is UTXO or balance"),
        })
        .collect()
}

/// Signs every input of `cx` with `signer` over the DEC-196 preimage.
pub(super) fn sign_inputs(cx: &mut moonblokz_chain_types::ComplexTransaction, signer: &Crypto) {
    let mut buf = [0u8; moonblokz_chain_types::MAX_TRANSACTION_SIZE];
    let len = TransactionView::from_bytes(cx.as_bytes())
        .and_then(|view| view.input_signing_preimage(&mut buf).map(|p| p.len()))
        .expect("a complex transaction");
    let signature = signer.sign(&buf[..len]);
    let inputs = cx.as_bytes()[5];
    for i in 0..inputs {
        cx.set_input_signature(i, signature.serialize())
            .ok()
            .expect("input exists");
    }
}

pub(super) fn admit(bc: &mut TestChain, block: &Block) -> u32 {
    bc.tier1_admit(&block.view(), &block.view().hash())
        .expect("block admitted")
}

/// The UTXO harness: the [`admit_window_base`] (#98 and #99), then a
/// balance block at 100 seeding node 1 with [`NODE_ONE_FUNDS`] (its mints
/// and the fees of the spends that need one) and nodes 2 and 3 (the
/// creator) with 0.
pub(super) fn utxo_test_chain() -> (TestChain, [u8; 32]) {
    let mut bc = new_test_chain();
    let base = admit_window_base(&mut bc);
    let seed = balance_block(
        100,
        base,
        &[
            (1, NODE_ONE_FUNDS, 0, 0x31),
            (2, 0, 0, 0x32),
            (3, 0, 0, 0x33),
        ],
        3,
    );
    admit(&mut bc, &seed);
    (bc, seed.view().hash())
}

/// A storage backend whose reads of one slot start failing after a set
/// number of successful ones, counting every attempt on that slot. The
/// fault lasts `failures_left` reads (persistent by default).
/// `N` is the inner backend's size: 8 slots unless a test needs more
/// (Story 6.5's longer chain uses 16).
pub(super) struct FailingReadStorage<const N: usize = { 8 * MAX_BLOCK_SIZE + 8000 }> {
    pub(super) inner: MemoryBackend<N>,
    pub(super) failing_slot: u32,
    pub(super) reads_left: core::cell::Cell<u32>,
    pub(super) failures_left: core::cell::Cell<u32>,
    pub(super) attempts: core::cell::Cell<u32>,
    /// Every read, of any slot (Story 6.4 AC9 3d).
    pub(super) reads: core::cell::Cell<u32>,
}

impl<const N: usize> StorageTrait for FailingReadStorage<N> {
    fn init(
        &mut self,
        private_key: [u8; PRIVATE_KEY_SIZE],
        own_node_id: u32,
        init_params: [u8; INIT_PARAMS_SIZE],
    ) -> Result<(), StorageError> {
        self.inner.init(private_key, own_node_id, init_params)
    }

    fn save_block(&mut self, idx: u32, block: &Block, flag: bool) -> Result<(), StorageError> {
        self.inner.save_block(idx, block, flag)
    }

    fn read_block_into(
        &self,
        idx: u32,
        out: &mut [u8; MAX_BLOCK_SIZE],
    ) -> Result<bool, StorageError> {
        self.reads.set(self.reads.get() + 1);
        if idx == self.failing_slot {
            self.attempts.set(self.attempts.get() + 1);
            let left = self.reads_left.get();
            if left == 0 {
                let failures = self.failures_left.get();
                if failures > 0 {
                    self.failures_left.set(failures - 1);
                    return Err(StorageError::BackendIo { code: 9 });
                }
            } else {
                self.reads_left.set(left - 1);
            }
        }
        self.inner.read_block_into(idx, out)
    }

    fn mark_block(&mut self, idx: u32) -> Result<(), StorageError> {
        self.inner.mark_block(idx)
    }

    fn is_marked(&self, idx: u32) -> Result<bool, StorageError> {
        self.inner.is_marked(idx)
    }

    fn capacity(&self) -> u32 {
        self.inner.capacity()
    }

    fn set_chain_configuration(&mut self, block: &Block) -> Result<(), StorageError> {
        self.inner.set_chain_configuration(block)
    }

    fn load_control_data(&mut self) -> Result<ControlPlaneData, StorageError> {
        self.inner.load_control_data()
    }
}

/// Every chain of this section shares `TestChain`'s capacities; only the
/// storage differs (the fault-injecting one of AC6).
pub(super) type Chain16<S> = ChainCap<S, 16, TEST_MAX_BLOCKS>;

/// `TestChain`'s parameters with the window capacity (`SN`, the
/// `SNAKE_CHAIN_LENGTH_MAX`) and the block table (`MB`, `MAX_BLOCKS`) open:
/// [`Chain16`], and Story 9.5's `W = 24`, `H = 12` world (review RD4).
pub(super) type ChainCap<S, const SN: u32, const MB: usize> = Blockchain<
    Crypto,
    S,
    TestConfig,
    16,
    SN,
    MB,
    4,
    TEST_UTXO_BYTES,
    TEST_MEMPOOL_BYTES,
    TEST_MEMPOOL_ENTRIES,
>;

/// The FR54 currency of every genesis node in this section.
pub(super) const CURRENCY: u64 = 1_000_000_000;

/// A node-#0 genesis node on `W = w`: Ready, with the complete projection
/// the per-block step derived over #0 / #1 (D6). Returns it with the two
/// genesis blocks.
pub(super) fn ready_genesis(w: u32) -> (TestChain, Block, Block) {
    let (crypto, storage, chain_config) = test_backends();
    let mut bc = new_chain(crypto, storage, chain_config, 0, 0);
    let genesis = bc
        .process_genesis(CURRENCY, window_config_builder(w).content())
        .ok()
        .expect("genesis succeeds");
    (bc, genesis.block_zero, genesis.block_one)
}

/// The block `bc`'s active chain holds at `seq`, read back from storage.
pub(super) fn active_block_at<S: StorageTrait>(bc: &Chain16<S>, seq: u32) -> Block {
    let idx = bc
        .ancestor_at(bc.active_chain_head_idx, seq)
        .ok()
        .flatten()
        .expect("held on the active chain");
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = bc.view_retained(idx, &mut buf).expect("readable");
    Block::from_bytes(view.serialized_bytes())
        .ok()
        .expect("a block")
}

/// A genesis node on `W = 6` of [`CURRENCY`] `currency` (`TestChain`,
/// eight slots) driven by node #0's transfers (clean on the slots #2 and #5,
/// Story 6.7 D8) to the head #5: the next block drops #0, node #0's seed
/// source, so it owes node #0's canonical balance replay (FR50, Story 9.3)
/// — the first position a balance block is valid at (DEC-519). Returns the
/// node and the head.
pub(super) fn genesis_owing_balance(currency: u64) -> (TestChain, Block) {
    let (crypto, storage, chain_config) = test_backends();
    let mut bc = new_chain(crypto, storage, chain_config, 0, 0);
    let genesis = bc
        .process_genesis(currency, window_config_builder(W6).content())
        .ok()
        .expect("genesis succeeds");
    let mut prev = genesis.block_one;
    for seq in 2..=5 {
        let block = transfer(seq, prev.view().hash(), 0, 5 + u64::from(seq));
        assert_eq!(
            receive(&mut bc, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        prev = block;
    }
    assert_eq!(bc.next_obligation, Some(TailObligation::Balance));
    (bc, prev)
}

/// [`ready_genesis`] on `W = 6` over the W6 harness's fourteen-slot
/// storage ([`W6Storage`]): a full window and a branch as long as it fit.
pub(super) fn ready_genesis_w6() -> (Chain16<W6Storage>, Block, Block) {
    let (crypto, _, chain_config) = test_backends();
    let node_zero = *crypto.public_key().serialize();
    let mut slot = core::mem::MaybeUninit::<Chain16<W6Storage>>::uninit();
    Blockchain::init(
        &mut slot,
        crypto,
        w6_storage(),
        chain_config,
        0,
        node_zero,
        crate::test_seed(0),
    );
    // SAFETY: `init` returned, so every field of `slot` is initialized.
    let mut bc = unsafe { slot.assume_init() };
    let genesis = bc
        .process_genesis(CURRENCY, window_config_builder(W6).content())
        .ok()
        .expect("genesis succeeds");
    (bc, genesis.block_zero, genesis.block_one)
}

pub(super) fn head_of<S: StorageTrait, const SN: u32, const MB: usize>(
    bc: &ChainCap<S, SN, MB>,
) -> (u32, [u8; 32]) {
    let entry = bc.blocks.get(bc.active_chain_head_idx).expect("a head");
    (entry.sequence(), *entry.hash())
}

/// Story 7.6: the circulating currency after the active block at `sequence`
/// with `hash`, as a subgroup seed reads it — walked down from the head.
pub(super) fn currency_after<S: StorageTrait>(
    bc: &Chain16<S>,
    sequence: u32,
    hash: &[u8; 32],
) -> u64 {
    let idx = bc.blocks.find(sequence, hash).expect("an active block");
    bc.circulating_currency_at(bc.active_chain_head_idx, idx, true)
        .expect("readable")
}

/// Story 7.6: the currency a deviation `d_idx`'s subgroup seed reads, after
/// its parent.
pub(super) fn seed_currency<S: StorageTrait>(bc: &Chain16<S>, d_idx: u32) -> u64 {
    let parent = bc.blocks.get(d_idx).expect("d").parent_ref();
    bc.circulating_currency_at(bc.active_chain_head_idx, parent, true)
        .expect("readable")
}

#[allow(clippy::type_complexity)]
pub(super) fn receive<
    C: CryptoTrait,
    S: StorageTrait,
    Cfg: ChainConfigTrait,
    const N: usize,
    const L: u32,
    const B: usize,
    const H: usize,
    const U: usize,
    const MB: usize,
    const ME: usize,
>(
    bc: &mut Blockchain<C, S, Cfg, N, L, B, H, U, MB, ME>,
    block: &Block,
) -> ReceiveBlockOutcome {
    let now = unpaced_now(bc);
    let outcome = bc.receive_block(block.view(), now).0;
    assert_head_marked(bc);
    outcome
}

/// Answers `next` with a tick at every instant it asks for, up to 40 times
/// (DEC-587). The tick consumes a pending re-entry: it asks for another one
/// only when it released a slot, so their number is bounded by the blocks held.
/// Other terms bring at most four calls to one instant here.
pub(super) fn assert_no_spin<S: StorageTrait>(bc: &mut Chain16<S>, mut next: NextCall, from: u64) {
    let blocks_held = |bc: &Chain16<S>| {
        (0..bc.storage.capacity())
            .filter(|&idx| bc.blocks.get(idx).is_some())
            .count()
    };
    let (mut now, mut at_once) = (from, 0);
    for _ in 0..40 {
        let NextCall::At(at) = next else {
            return;
        };
        at_once = if at <= now { at_once + 1 } else { 0 };
        assert!(at_once <= 4, "the tick spins at {now}");
        now = now.max(at);
        let (pending, held) = (bc.reentry_due, blocks_held(bc));
        next = bc.on_tick(now).1;
        assert!(
            !(pending && bc.reentry_due) || blocks_held(bc) < held,
            "the tick did not consume the re-entry"
        );
    }
}

/// AC2.1 of Story 9.9: a call that ends in Ready leaves the active head's slot
/// marked, whatever moved the head.
#[allow(clippy::type_complexity)]
pub(super) fn assert_head_marked<
    C: CryptoTrait,
    S: StorageTrait,
    Cfg: ChainConfigTrait,
    const N: usize,
    const L: u32,
    const B: usize,
    const H: usize,
    const U: usize,
    const MB: usize,
    const ME: usize,
>(
    bc: &Blockchain<C, S, Cfg, N, L, B, H, U, MB, ME>,
) {
    assert!(
        !bc.is_ready() || matches!(bc.storage.is_marked(bc.active_chain_head_idx), Ok(true)),
        "the head is not marked"
    );
}

/// The fixtures' clock (Story 8.4): the active head's FR9 release instant
/// `t_accept + ID 1`, so a block received now is never held by pacing — the
/// fixtures build chains from blocks a live node receives at least ID 1
/// apart. A head no root with a clock has seen yet is taken as accepted at
/// 0. Pacing's own tests choose their instants.
#[allow(clippy::type_complexity)]
pub(super) fn unpaced_now<
    C: CryptoTrait,
    S: StorageTrait,
    Cfg: ChainConfigTrait,
    const N: usize,
    const L: u32,
    const B: usize,
    const H: usize,
    const U: usize,
    const MB: usize,
    const ME: usize,
>(
    bc: &mut Blockchain<C, S, Cfg, N, L, B, H, U, MB, ME>,
) -> u64 {
    if bc.t_accept == T_ACCEPT_UNSET {
        bc.t_accept = 0;
    }
    let interval = bc
        .creation_parameters()
        .map_or(0, |(_, interval, _)| interval);
    bc.t_accept.saturating_add(u64::from(interval))
}

/// Story 8.4 D3 (DEC-456): drives the FR9 release — ticks at each release
/// instant while the active head has a held child, so the small stored
/// children the continuation leaves alone are promoted one per tick, as a
/// live node's timer would. Stops when nothing is held, or when a tick
/// releases nothing (a local failure). Returns the number of ticks.
#[allow(clippy::type_complexity)]
pub(super) fn release_held<
    C: CryptoTrait,
    S: StorageTrait,
    Cfg: ChainConfigTrait,
    const N: usize,
    const L: u32,
    const B: usize,
    const H: usize,
    const U: usize,
    const MB: usize,
    const ME: usize,
>(
    bc: &mut Blockchain<C, S, Cfg, N, L, B, H, U, MB, ME>,
) -> usize {
    let mut ticks = 0;
    for _ in 0..B {
        let Some(at) = bc.release_call(0) else {
            break;
        };
        let held = (0..B as u32)
            .filter(|&idx| bc.pacing().is_some_and(|p| bc.is_held_child(idx, p)))
            .count();
        let before = (bc.active_chain_head_idx, bc.blocks.len());
        let _ = bc.on_tick(at.max(bc.t_accept));
        ticks += 1;
        let after_held = (0..B as u32)
            .filter(|&idx| bc.pacing().is_some_and(|p| bc.is_held_child(idx, p)))
            .count();
        if before == (bc.active_chain_head_idx, bc.blocks.len()) && held == after_held {
            break;
        }
    }
    ticks
}

/// A registration of `new_node_id` by `initializer`, its key from
/// `pk_byte` (the cross-key construction of [`registration_block`]), anchored
/// at `anchor` (DEC-356: in a block `s`, `max(0, s − W) ≤ anchor < s`). It
/// votes for node #1 when node #0 registers id 2 or above — node #1 then
/// exists in its pre-state, so node #0 may no longer vote 0 (DEC-190) — and
/// for node #0 otherwise.
pub(super) fn registration_tx(
    anchor: u32,
    initializer: u32,
    new_node_id: u32,
    pk_byte: u8,
) -> Registration {
    let vote = u32::from(initializer == 0 && new_node_id >= 2);
    registration_tx_priced(
        anchor,
        initializer,
        new_node_id,
        pk_byte,
        TEST_REGISTRATION_PRICE,
        vote,
    )
}

/// [`registration_tx`] carrying `price` and voting for `vote`.
pub(super) fn registration_tx_priced(
    anchor: u32,
    initializer: u32,
    new_node_id: u32,
    pk_byte: u8,
    price: u64,
    vote: u32,
) -> Registration {
    registration_tx_keyed(anchor, initializer, new_node_id, pk_byte, price, vote, 1)
}

/// [`registration_tx_priced`] signed with the initializer's key `[init_key; _]`.
pub(super) fn registration_tx_keyed(
    anchor: u32,
    initializer: u32,
    new_node_id: u32,
    pk_byte: u8,
    price: u64,
    vote: u32,
    init_key: u8,
) -> Registration {
    let init_signer = Crypto::new([init_key; PRIVATE_KEY_SIZE])
        .ok()
        .expect("init key");
    let new_signer = Crypto::new([pk_byte; PRIVATE_KEY_SIZE])
        .ok()
        .expect("new key");
    let new_pk = *new_signer.public_key().serialize();
    let mut new_key_sig = [0u8; SIGNATURE_SIZE];
    new_key_sig.copy_from_slice(&new_signer.prove_possession().serialize()[..SIGNATURE_SIZE]);
    let zero = [0u8; SIGNATURE_SIZE];
    let unsigned = Registration::new(
        vote,
        anchor,
        initializer,
        new_node_id,
        price,
        TEST_REGISTRATION_FEE,
        &new_pk,
        &new_key_sig,
        &zero,
    );
    let mut tx_sig = [0u8; SIGNATURE_SIZE];
    tx_sig.copy_from_slice(&init_signer.sign(unsigned.as_bytes()).serialize()[..SIGNATURE_SIZE]);
    Registration::new(
        vote,
        anchor,
        initializer,
        new_node_id,
        price,
        TEST_REGISTRATION_FEE,
        &new_pk,
        &new_key_sig,
        &tx_sig,
    )
}

/// A transaction block by node #0 with `mined_amount`, its payload added
/// by `add`.
pub(super) fn tx_block(
    seq: u32,
    prev: [u8; 32],
    mined: u32,
    add: impl FnOnce(&mut BlockBuilder),
) -> Block {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator: 0,
        mined_amount: mined,
        payload_type: PAYLOAD_TYPE_TRANSACTION,
        consumed_votes: 0,
        first_voted_node: 0,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    add(&mut builder);
    builder.build_signed(&signer).ok().expect("build signed")
}

/// A node #0 → `receiver` transfer of `amount` (the minimum fee), voting for
/// its receiver — node #0 votes 0 only to itself (DEC-190: only while alone).
pub(super) fn transfer_tx(seq: u32, receiver: u32, amount: u64) -> NodeTransfer {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    NodeTransfer::new_signed(
        receiver,
        seq - 1,
        0,
        receiver,
        amount,
        TEST_TRANSFER_FEE,
        0,
        &signer,
    )
}

/// [`transfer_tx`] voting for `vote` — for a node-#0 self-transfer once
/// another node exists (DEC-190).
pub(super) fn transfer_tx_vote(seq: u32, receiver: u32, amount: u64, vote: u32) -> NodeTransfer {
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    NodeTransfer::new_signed(
        vote,
        seq - 1,
        0,
        receiver,
        amount,
        TEST_TRANSFER_FEE,
        0,
        &signer,
    )
}

/// [`transfer`] voting for `vote`.
pub(super) fn transfer_vote(
    seq: u32,
    prev: [u8; 32],
    receiver: u32,
    amount: u64,
    vote: u32,
) -> Block {
    let nt = transfer_tx_vote(seq, receiver, amount, vote);
    tx_block(seq, prev, 0, |b| {
        b.add_node_transfer(&nt).ok().expect("add transfer");
    })
}

pub(super) fn transfer(seq: u32, prev: [u8; 32], receiver: u32, amount: u64) -> Block {
    let nt = transfer_tx(seq, receiver, amount);
    tx_block(seq, prev, 0, |b| {
        b.add_node_transfer(&nt).ok().expect("add transfer");
    })
}

pub(super) fn register(seq: u32, prev: [u8; 32], new_node_id: u32, pk_byte: u8) -> Block {
    let reg = registration_tx(seq - 1, 0, new_node_id, pk_byte);
    tx_block(seq, prev, 0, |b| {
        b.add_registration(&reg).ok().expect("add registration");
    })
}

/// Node #0's current `(balance, vote_count)` — a matching D9 snapshot.
pub(super) fn node_zero_snapshot<S: StorageTrait>(bc: &Chain16<S>) -> (u32, u64, u32, u8) {
    (
        0,
        bc.node_info.balance_of(0),
        bc.vote_engine.accumulated_vote_of(0),
        0,
    )
}

/// The reason the fallible half of the step gives for `block` as an
/// extension of the head, run on a scratch entry that is removed again.
/// `None` on success, whose effects are then inverted, so either way the
/// node is left as it was.
pub(super) fn step_reason<S: StorageTrait>(
    bc: &mut Chain16<S>,
    block: &Block,
) -> Option<ValidationReason> {
    step_reason_obligated(bc, block, None)
}

/// [`step_reason`] with the DEC-484 obligation of the block's position
/// (`None`: unknown, the run-content rule trusted) as a head extension's
/// driver hands it to the step (Story 9.2).
pub(super) fn step_reason_obligated<S: StorageTrait>(
    bc: &mut Chain16<S>,
    block: &Block,
    run_obligated: Option<bool>,
) -> Option<ValidationReason> {
    let view = block.view();
    let idx = bc.blocks.next_free_index().expect("a free slot");
    let head = bc.active_chain_head_idx;
    let head_hash = *bc.blocks.get(head).expect("head").hash();
    bc.blocks
        .insert_at(idx, BlockEntry::new(view.hash(), head, view.sequence()));
    let mut projection = Projection {
        run_obligated,
        ..Projection::COMPLETE
    };
    let reason = match bc.derive_block(&view, idx, Some(head_hash), &mut projection) {
        Ok(_) => {
            bc.invert_transactions(&view, idx, usize::MAX);
            None
        }
        Err(ProcessingError::Invalid { reason, .. }) => Some(reason),
        Err(other) => panic!("not a validation failure: {other:?}"),
    };
    bc.blocks.delete(idx);
    reason
}

/// A backend that can fail reads of one slot and every block write, over
/// the test backend `B` (the eight-slot one by default).
pub(super) struct FaultyStorage<B: StorageTrait = MemoryBackend<{ 8 * MAX_BLOCK_SIZE + 8000 }>> {
    pub(super) inner: B,
    pub(super) failing_read_slot: u32,
    /// The failing slot fails its integrity check, not the read.
    pub(super) corrupt: bool,
    pub(super) fail_saves: bool,
}

impl<B: StorageTrait> StorageTrait for FaultyStorage<B> {
    fn init(
        &mut self,
        private_key: [u8; PRIVATE_KEY_SIZE],
        own_node_id: u32,
        init_params: [u8; INIT_PARAMS_SIZE],
    ) -> Result<(), StorageError> {
        self.inner.init(private_key, own_node_id, init_params)
    }

    fn save_block(&mut self, idx: u32, block: &Block, flag: bool) -> Result<(), StorageError> {
        if self.fail_saves {
            return Err(StorageError::BackendIo { code: 7 });
        }
        // Written again, a corrupt slot is good.
        if self.corrupt && idx == self.failing_read_slot {
            self.failing_read_slot = NONE_REF;
        }
        self.inner.save_block(idx, block, flag)
    }

    fn read_block_into(
        &self,
        idx: u32,
        out: &mut [u8; MAX_BLOCK_SIZE],
    ) -> Result<bool, StorageError> {
        if idx == self.failing_read_slot {
            return Err(if self.corrupt {
                StorageError::IntegrityFailure
            } else {
                StorageError::BackendIo { code: 9 }
            });
        }
        self.inner.read_block_into(idx, out)
    }

    fn mark_block(&mut self, idx: u32) -> Result<(), StorageError> {
        self.inner.mark_block(idx)
    }

    fn is_marked(&self, idx: u32) -> Result<bool, StorageError> {
        self.inner.is_marked(idx)
    }

    fn capacity(&self) -> u32 {
        self.inner.capacity()
    }

    fn set_chain_configuration(&mut self, block: &Block) -> Result<(), StorageError> {
        self.inner.set_chain_configuration(block)
    }

    fn load_control_data(&mut self) -> Result<ControlPlaneData, StorageError> {
        self.inner.load_control_data()
    }
}

/// The UTXO harness's [`FaultyStorage`]: nine block slots, one above the
/// eight-slot test backend, for the clean block #3 that the UTXO genesis
/// puts below its mint (DEC-502), so its tests keep the room above the mint
/// they had.
pub(super) type UtxoStorage = FaultyStorage<MemoryBackend<{ 9 * MAX_BLOCK_SIZE + 8000 }>>;

/// The UTXO genesis on a [`UtxoStorage`] whose faults are disarmed: #2
/// registers node #1, #3 is a clean block, #4 mints two UTXO outputs and
/// funds node #1. Returns the node and the mint.
pub(super) fn faulty_utxo_genesis() -> (Chain16<UtxoStorage>, Block) {
    faulty_utxo_genesis_seeded(0)
}

/// [`faulty_utxo_genesis`] on the construction seed `test_seed(seed)`.
pub(super) fn faulty_utxo_genesis_seeded(seed: u64) -> (Chain16<UtxoStorage>, Block) {
    faulty_utxo_genesis_with(seed, window_config_builder(16))
}

/// [`faulty_utxo_genesis_seeded`] on the override set `builder` (`W = 16`
/// and whatever else it adds).
pub(super) fn faulty_utxo_genesis_with(
    seed: u64,
    builder: ChainConfigPayloadBuilder,
) -> (Chain16<UtxoStorage>, Block) {
    let crypto = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("key");
    let chain_config = empty_chain_config(TestChain::BUILD_LIMITS);
    let node_zero = *crypto.public_key().serialize();
    let mut inner = MemoryBackend::<{ 9 * MAX_BLOCK_SIZE + 8000 }>::new();
    inner
        .init([1u8; PRIVATE_KEY_SIZE], 0, [0u8; INIT_PARAMS_SIZE])
        .ok()
        .expect("the test backend initializes");
    let storage = FaultyStorage {
        inner,
        failing_read_slot: NONE_REF,
        corrupt: false,
        fail_saves: false,
    };
    let mut slot = core::mem::MaybeUninit::<Chain16<UtxoStorage>>::uninit();
    Chain16::<UtxoStorage>::init(
        &mut slot,
        crypto,
        storage,
        chain_config,
        0,
        node_zero,
        crate::test_seed(seed),
    );
    // SAFETY: `init` returned, so every field of `slot` is initialized.
    let mut bc = unsafe { slot.assume_init() };
    let genesis = bc
        .process_genesis(CURRENCY, builder.content())
        .ok()
        .expect("genesis");
    // #3 is a clean slot (DEC-265, DEC-502: `K = 4` under `TEST_H`), so the
    // mint, which is not clean, sits at #4 above a clean block by node #1.
    // Node #1 must be the FR38 top to create it (I-10), so #2, node #0's
    // registration of node #1, also carries node #0's self-transfer of
    // nothing voting for node #1 (node #0 may not vote for itself any more,
    // DEC-190): #3 is worth `I(1000)` = 1100.
    let reg_tx = registration_tx(1, 0, 1, NODE_ONE_KEY);
    let credit = transfer_tx_vote(2, 0, 0, 1);
    let reg = tx_block(2, genesis.block_one.view().hash(), 0, |b| {
        b.add_registration(&reg_tx).ok().expect("add registration");
        b.add_node_transfer(&credit).ok().expect("add transfer");
    });
    assert_eq!(
        receive(&mut bc, &reg),
        ReceiveBlockOutcome::AcceptedSilently
    );
    // #3: node #0's self-transfer of nothing, its vote for the creator, node
    // #1, wiped by its reset, so node #0 tops the order again at the mint.
    // Its fee is node #1's, which the mint's funding then tops up to exactly
    // `NODE_ONE_FUNDS`.
    let clean = real_on(
        &bc,
        &transfer_vote(3, reg.view().hash(), 0, 0, 1),
        1,
        NODE_ONE_KEY,
    );
    assert_eq!(
        receive(&mut bc, &clean),
        ReceiveBlockOutcome::AcceptedSilently
    );
    // Its vote credits node #1 once, so a block of node #1 above it is
    // worth `I(1000)` (Story 6.3: the side-branch fixtures need an active
    // branch their small free values do not outrank). It also funds node #1,
    // so node #1 can cast the votes for node #0 (DEC-190).
    let funding = NODE_ONE_FUNDS - u64::from(TEST_TRANSFER_FEE);
    let mint_tx = utxo_tx_vote(
        1,
        4,
        &[],
        Some((0, 100 + funding + 3 * CX_FEE)),
        &[Ok(60 + CX_FEE), Ok(40 + CX_FEE), Err((1, funding))],
    );
    let mint = complex_tx_block(4, clean.view().hash(), 0, 0, &[&mint_tx]);
    assert_eq!(
        receive(&mut bc, &mint),
        ReceiveBlockOutcome::AcceptedSilently
    );
    (bc, mint)
}

/// A genesis node on `W = 6` ([`ready_genesis_w6`]) with #2..=#5 added
/// (transfers, clean on the slots #2 and #5, Story 6.7 D8): the window is
/// full (`0..=5`), and its tail #0 is node #0's seed source (its
/// registration).
pub(super) fn full_w6_genesis() -> (Chain16<W6Storage>, Block) {
    let (mut bc, _, b1) = ready_genesis_w6();
    let mut prev = b1;
    for seq in 2..=5 {
        let block = transfer(seq, prev.view().hash(), 0, 5 + u64::from(seq));
        assert_eq!(
            receive(&mut bc, &block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        prev = block;
    }
    assert_eq!(bc.active_snake_chain_window(), Ok((0, 5)));
    (bc, prev)
}

/// The canonical balance block on `bc`'s head (an alias of
/// [`balance_snapshot`], node #0's, worth 0).
pub(super) fn snapshot_block<S: StorageTrait>(bc: &Chain16<S>, seq: u32, prev: [u8; 32]) -> Block {
    balance_snapshot(bc, seq, prev)
}

/// `block` rebuilt with header `consumed_votes` — its FR21 value — and
/// re-signed by node #0. Transaction and chain-config payloads. On the
/// active chain the value must be real (I-09, Story 6.2): use [`alt`] or
/// [`real_on`] there; `revalue` serves side blocks, which get no Tier 3.
pub(super) fn revalue(block: &Block, consumed_votes: u32) -> Block {
    let view = block.view();
    resign(block, view.creator(), consumed_votes, 1)
}

/// `block`'s payload under a header by `creator` (signed with the key
/// `[key; 32]`) in the normal vote form, worth `consumed_votes`.
pub(super) fn resign(block: &Block, creator: u32, consumed_votes: u32, key: u8) -> Block {
    let view = block.view();
    let signer = Crypto::new([key; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let header = BlockHeader {
        version: view.version(),
        sequence: view.sequence(),
        creator,
        mined_amount: view.mined_amount(),
        payload_type: view.payload_type(),
        consumed_votes,
        first_voted_node: creator,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: view.previous_hash().try_into().expect("32 bytes"),
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    if let Some(txs) = view.transactions() {
        for tx in txs.iter() {
            builder
                .add_transaction_bytes(tx.as_bytes())
                .ok()
                .expect("transaction");
        }
    } else if let Some(payload) = view.balances() {
        use moonblokz_chain_types::NodeInfo;
        for info in payload.iter() {
            let key: [u8; PUBLIC_KEY_SIZE] = info.public_key().try_into().expect("public key");
            let ni = NodeInfo::new(info.owner(), info.balance(), info.vote_count(), &key);
            builder.add_node_info(&ni).ok().expect("add node info");
        }
        builder
            .set_max_node_id(payload.max_node_id())
            .ok()
            .expect("set max node id");
    } else {
        builder
            .set_chain_config_payload(view.payload())
            .ok()
            .expect("chain-config payload");
    }
    builder.build_signed(&signer).ok().expect("build signed")
}

/// A node #0 self-transfer of `amount` at `seq`, worth `value` — a free
/// header value, so for side blocks only (see [`revalue`]). It votes for
/// node #1, which every chain these side blocks join has registered (node
/// #0 may not vote for itself then, DEC-190).
pub(super) fn valued(seq: u32, prev: [u8; 32], value: u32, amount: u64) -> Block {
    revalue(&transfer_vote(seq, prev, 0, amount, 1), value)
}

/// Node #1's key byte wherever these fixtures register it.
pub(super) const NODE_ONE_KEY: u8 = 0x31;

/// `I(av)`: FR37 step 1 under the test configuration (`vote_scale` 1000,
/// the default `vote_interest` 100, so the bump is `min(⌊av / 10⌋, 1000)`) — the
/// post-interest, pre-credit snapshot a block's `consumed_votes` carries
/// (DEC-156).
pub(super) fn vote_snapshot(av: u32) -> u32 {
    av + (av / 10).min(1000)
}

/// The FR21 value of `block`: its header `consumed_votes`.
pub(super) fn v(block: &Block) -> u64 {
    u64::from(block.view().consumed_votes())
}

/// `n` node-#0 self-transfers at `seq` whose `vote` names `target`, their
/// amounts from `salt` (distinct transactions).
pub(super) fn votes_for(
    seq: u32,
    target: u32,
    n: u32,
    salt: u64,
) -> impl FnOnce(&mut BlockBuilder) {
    votes_by(seq, 0, target, n, salt)
}

/// `n` self-transfers by `initializer` (signed with its fixture key) at
/// `seq` whose `vote` names `target`, their amounts from `salt` (distinct
/// transactions). The initializer pays the minimum fee for each.
pub(super) fn votes_by(
    seq: u32,
    initializer: u32,
    target: u32,
    n: u32,
    salt: u64,
) -> impl FnOnce(&mut BlockBuilder) {
    move |b| {
        let signer = Crypto::new([key_of(initializer); PRIVATE_KEY_SIZE])
            .ok()
            .expect("test key");
        for i in 0..n {
            let nt = NodeTransfer::new_signed(
                target,
                seq - 1,
                initializer,
                initializer,
                salt + u64::from(i),
                TEST_TRANSFER_FEE,
                0,
                &signer,
            );
            b.add_node_transfer(&nt).ok().expect("add vote");
        }
    }
}

/// `n` votes for `target` at `seq`: node #0's, or node #1's for node #0
/// (node #0 may not vote for itself once node #1 exists, DEC-190) — on a
/// chain that funded node #1.
pub(super) fn votes_to(seq: u32, target: u32, n: u32, salt: u64) -> impl FnOnce(&mut BlockBuilder) {
    let initializer = u32::from(target == 0);
    votes_by(seq, initializer, target, n, salt)
}

/// What the two-creator fixtures fund node #1 with where they register it,
/// so it can initiate the votes for node #0 (DEC-190: node #0 may not vote
/// for itself once node #1 exists).
pub(super) const NODE_ONE_FUNDS: u64 = 1_000_000;

/// An active-chain block by node `creator` (#0 or #1) carrying its real
/// FR21 value on a chain whose creators alternate between #0 and #1, each
/// block crediting only the next creator. `received` is the number of votes
/// the previous block cast for `creator`; under the per-target credit cap
/// (DEC-176, Story 7.2) any number of them is one credit, which is its whole
/// accumulated vote, since its own last block reset it — so `consumed_votes
/// = I(1000)` (1100 at the default `vote_interest` 100) when `received ≥ 1`, else
/// 0. The block casts `out` votes for the other node (or, with `out == 0`,
/// one for its own creator, which the reset wipes). `register` puts node
/// #1's registration first. The chains are shorter than `H`, so no liveness
/// credit (DEC-178) enters.
pub(super) fn alt(
    seq: u32,
    prev: [u8; 32],
    creator: u32,
    received: u32,
    out: u32,
    salt: u64,
    register: bool,
) -> Block {
    let other = 1 - creator;
    // A vote for `x` is cast by the other node of the two: node #0 may not
    // vote for itself once node #1 exists (DEC-190), and a vote for the
    // creator is wiped by its reset, so the votes keep their old effect.
    // The registering block (always node #0's) funds node #1 for that when it
    // votes for node #1 anyway (one credit per block, DEC-176); with no
    // vote out, its neutral vote precedes the registration, while node #0
    // is still alone, and node #1 stays unfunded.
    let template = tx_block(seq, prev, 0, |b| {
        if register {
            assert_eq!(creator, 0, "node #0 registers node #1");
            if out == 0 {
                votes_for(seq, 0, 1, salt)(b);
            }
            b.add_registration(&registration_tx(seq - 1, 0, 1, NODE_ONE_KEY))
                .ok()
                .expect("add registration");
            if out > 0 {
                let funding = transfer_tx(seq, 1, NODE_ONE_FUNDS);
                b.add_node_transfer(&funding).ok().expect("add funding");
                votes_for(seq, 1, out, salt)(b);
            }
        } else if out == 0 {
            votes_by(seq, other, creator, 1, salt)(b);
        } else {
            votes_by(seq, creator, other, out, salt)(b);
        }
    });
    let key = if creator == 0 { 1 } else { NODE_ONE_KEY };
    resign(
        &template,
        creator,
        vote_snapshot(1000 * received.min(1)),
        key,
    )
}

/// The FR21 rank of `block` as a branch tip beside a sibling on the same
/// parent: the branch value, then the larger tip size, then the lower tip
/// hash (PRD FR21). The two branches share every block below, so their tips
/// decide. Story 8.7 (DEC-503): no hold, FR21 decides between twins.
pub(super) fn tip_rank(block: &Block) -> crate::branch_value::Rank {
    crate::branch_value::Rank {
        value: crate::branch_value::block_value::<16>(&block.view()),
        len: block.serialized_bytes().len() as u32,
        hash: block.view().hash(),
    }
}

/// The accumulated vote of every node of `bc`.
pub(super) fn votes_of<S: StorageTrait>(bc: &Chain16<S>) -> std::vec::Vec<u32> {
    (0..16)
        .map(|n| bc.vote_engine.accumulated_vote_of(n))
        .collect()
}

/// `make(salt)` for the first `salt` from `from` that FR21 ranks below
/// `active`, a sibling on the same parent: a lighter twin, which stays a side
/// branch (Story 8.7 F6). Found with FR21's own order, so per scheme (the
/// hash decides between equal values and sizes).
pub(super) fn lighter_twin(active: &Block, from: u64, make: impl Fn(u64) -> Block) -> Block {
    (from..from + 64)
        .map(make)
        .find(|twin| !tip_rank(twin).outranks(&tip_rank(active)))
        .expect("a lighter twin within 64 salts")
}

/// `block` as `creator`'s (signed with `key`), worth its real FR21 value on
/// `state` — the chain whose active head is the block's parent (I-09).
pub(super) fn real_on<
    C: CryptoTrait,
    S: StorageTrait,
    G: ChainConfigTrait,
    const N: usize,
    const L: u32,
    const B: usize,
    const H: usize,
    const U: usize,
    const MB: usize,
    const ME: usize,
>(
    state: &Blockchain<C, S, G, N, L, B, H, U, MB, ME>,
    block: &Block,
    creator: u32,
    key: u8,
) -> Block {
    let av = state.vote_engine.accumulated_vote_of(creator);
    resign(block, creator, vote_snapshot(av), key)
}

/// FR21 by brute force: the values of `head`'s ancestry above `S_tail`,
/// read back from storage block by block.
pub(super) fn brute_value<
    C: CryptoTrait,
    S: StorageTrait,
    G: ChainConfigTrait,
    const N: usize,
    const L: u32,
    const B: usize,
    const H: usize,
    const U: usize,
    const MB: usize,
    const ME: usize,
>(
    bc: &Blockchain<C, S, G, N, L, B, H, U, MB, ME>,
    head: u32,
) -> u64 {
    let tail = bc
        .blocks
        .get(bc.snake_chain_tail_idx)
        .expect("a tail")
        .sequence();
    let mut sum = 0;
    let mut cur = head;
    loop {
        let entry = bc.blocks.get(cur).expect("on the path");
        if entry.sequence() <= tail {
            return sum;
        }
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        sum += u64::from(
            bc.view_retained(cur, &mut buf)
                .expect("readable")
                .consumed_votes(),
        );
        cur = entry.parent_ref();
    }
}

pub(super) fn slot<
    C: CryptoTrait,
    S: StorageTrait,
    G: ChainConfigTrait,
    const N: usize,
    const L: u32,
    const B: usize,
    const H: usize,
    const U: usize,
    const MB: usize,
    const ME: usize,
>(
    bc: &Blockchain<C, S, G, N, L, B, H, U, MB, ME>,
    block: &Block,
) -> u32 {
    let view = block.view();
    bc.blocks
        .find(view.sequence(), &view.hash())
        .expect("retained")
}

pub(super) fn status_of<S: StorageTrait>(bc: &Chain16<S>, block: &Block) -> Option<BlockStatus> {
    let view = block.view();
    bc.blocks
        .find(view.sequence(), &view.hash())
        .and_then(|idx| bc.blocks.get(idx))
        .map(|entry| entry.status())
}

/// The window-anchored W6 segment `100..=105` with the values 2 (the
/// chain-config anchor), 3, 5, 7, 11, 13, Ready through FR3, above the
/// `H = 3` blocks [`valued_w6_below`] (the horizon). Its FR50 shape (Story
/// 9.3): #99 is a balance block seeding every node the segment names
/// (`0..=9`), so the coverage check at `a + W = 103` holds (DEC-518), and
/// below `a + H = 100` it seeds no vote, so the transfers' values stay
/// trusted; #105, which drops it, is its canonical replay (every node at
/// its pre-state, read off a probe's pass), and at `a + H` or above its
/// entries seed the votes (DEC-177), so its header is judged: node #0's
/// entry states the vote 12, which its value 13 consumes (`I(12) = 13`).
/// Returns the node and the six window blocks.
pub(super) fn valued_w6() -> (W6Chain, [Block; 6]) {
    let below = valued_w6_below();
    let mut bc = new_w6_chain();
    for block in &below {
        bc.tier1_admit(&block.view(), &block.view().hash())
            .expect("a block below the window admitted");
    }
    let anchor = revalue(&w6_config_anchor_block(100, below[2].view().hash()), 2);
    let mut prev = anchor.view().hash();
    let plain: [Block; 4] = core::array::from_fn(|i| {
        let blk = revalue(
            &linked_transfer_block(101 + i as u32, prev),
            [3, 5, 7, 11][i],
        );
        prev = blk.view().hash();
        blk
    });
    let [b101, b102, b103, b104] = plain;
    for blk in [&anchor, &b101, &b102, &b103, &b104] {
        bc.tier1_admit(&blk.view(), &blk.view().hash())
            .expect("admitted");
    }
    let b105 = {
        let mut probe = new_w6_chain();
        for blk in below.iter().chain([&anchor, &b101, &b102, &b103, &b104]) {
            probe
                .tier1_admit(&blk.view(), &blk.view().hash())
                .expect("admitted");
        }
        let at = slot(&probe, &b104);
        assert!(probe.run_processing_pass(at).is_ok(), "the prefix derives");
        let entries: [(u32, u64, u32, u8); 10] = core::array::from_fn(|n| {
            let vote = if n == 0 { 12 } else { 0 };
            (n as u32, probe.node_info.balance_of(n as u32), vote, 0)
        });
        revalue(&balance_block(105, b104.view().hash(), &entries, 9), 13)
    };
    bc.tier1_admit(&b105.view(), &b105.view().hash())
        .expect("admitted");
    bc.drive_dominant_chain_acquisition();
    assert!(bc.is_ready(), "precondition: the segment validated");
    (bc, [anchor, b101, b102, b103, b104, b105])
}

/// [`valued_w6`]'s horizon `#97..=#99`: [`w6_below`]'s #97 and #98, and the
/// balance block #99 seeding nodes `0..=9`
/// ([`super::window::w6_balance_block`]).
pub(super) fn valued_w6_below() -> [Block; 3] {
    let [b97, b98, _] = w6_below();
    let b99 = super::window::w6_balance_block(None, 99, b98.view().hash());
    [b97, b98, b99]
}

/// A genesis node on a [`FaultyStorage`] whose faults are disarmed, on
/// `W = w`.
pub(super) fn faulty_genesis(w: u32) -> (Chain16<FaultyStorage>, Block) {
    let crypto = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("key");
    let chain_config = empty_chain_config(TestChain::BUILD_LIMITS);
    let node_zero = *crypto.public_key().serialize();
    let storage = FaultyStorage {
        inner: initialized_storage([1u8; PRIVATE_KEY_SIZE]),
        failing_read_slot: NONE_REF,
        corrupt: false,
        fail_saves: false,
    };
    let mut slot = core::mem::MaybeUninit::<Chain16<FaultyStorage>>::uninit();
    Chain16::<FaultyStorage>::init(
        &mut slot,
        crypto,
        storage,
        chain_config,
        0,
        node_zero,
        crate::test_seed(0),
    );
    // SAFETY: `init` returned, so every field of `slot` is initialized.
    let mut bc = unsafe { slot.assume_init() };
    let genesis = bc
        .process_genesis(CURRENCY, window_config_builder(w).content())
        .ok()
        .expect("genesis");
    (bc, genesis.block_one)
}

/// [`faulty_utxo_genesis`] with one more active block, so the mint at #4
/// is an older active block a side branch can fork from. Returns the node,
/// the mint and #5.
pub(super) fn utxo_side_fixture() -> (Chain16<UtxoStorage>, Block, Block) {
    let (mut bc, mint) = faulty_utxo_genesis();
    // Node #1's, credited once by the mint: worth `I(1000)` = 1100 (I-09),
    // above the free values the side blocks of these Tier 2 tests carry,
    // so none of them is switched to (Story 6.3).
    // Its transaction, node #1's, votes for node #0 (node #0 may not vote
    // for itself, DEC-190).
    let b5 = real_on(
        &bc,
        &tx_block(5, mint.view().hash(), 0, votes_by(5, 1, 0, 1, 7)),
        1,
        NODE_ONE_KEY,
    );
    assert_eq!(receive(&mut bc, &b5), ReceiveBlockOutcome::AcceptedSilently);
    (bc, mint, b5)
}

/// A side block at `seq` on `prev` spending `(4, index)` with the declared
/// `amount + CX_FEE` into one UTXO output of `amount` — the side mint's
/// outputs are 60 and 40 plus [`CX_FEE`], so `amount` 60 / 40 is the right
/// declaration and the spend pays the fixtures' complex fee.
pub(super) fn side_spend(seq: u32, prev: [u8; 32], index: u16, amount: u64) -> Block {
    let tx = utxo_tx(seq, &[(4, index, amount + CX_FEE)], None, &[Ok(amount)]);
    complex_tx_block(seq, prev, 0, 0, &[&tx])
}

/// A transaction block with explicit vote header fields, signed with
/// `[key; 32]` — deviation blocks and malformed headers.
#[allow(clippy::too_many_arguments)]
pub(super) fn headed(
    seq: u32,
    prev: [u8; 32],
    creator: u32,
    key: u8,
    consumed: u32,
    first_voted: u32,
    recorded: u32,
    add: impl FnOnce(&mut BlockBuilder),
) -> Block {
    let signer = Crypto::new([key; PRIVATE_KEY_SIZE]).ok().expect("key");
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator,
        mined_amount: 0,
        payload_type: PAYLOAD_TYPE_TRANSACTION,
        consumed_votes: consumed,
        first_voted_node: first_voted,
        consumed_votes_from_first_voted_node: recorded,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    add(&mut builder);
    builder.build_signed(&signer).ok().expect("build signed")
}

/// A genesis node on `W = 16` with `a2` (node #0's, registering node #1
/// and crediting it once) and `a3` (node #1's, worth 1100).
pub(super) fn two_creator_chain() -> (TestChain, Block, Block, Block) {
    let (mut bc, _, b1) = ready_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 0, 8, false);
    for blk in [&a2, &a3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    assert_eq!(bc.active_branch_value, 1100);
    (bc, b1, a2, a3)
}

/// Whether `block` is held with its creator signature marked verified.
pub(super) fn verified<S: StorageTrait>(bc: &Chain16<S>, block: &Block) -> Option<bool> {
    let view = block.view();
    bc.blocks
        .find(view.sequence(), &view.hash())
        .and_then(|idx| bc.blocks.get(idx))
        .map(|entry| entry.is_signature_verified())
}

/// `block`'s payload under a new header:
/// `creator`, signed with `[key; 32]`, with the given vote fields (the
/// deviation form of [`resign`]).
pub(super) fn reheader(
    block: &Block,
    creator: u32,
    consumed: u32,
    first_voted: u32,
    recorded: u32,
    key: u8,
) -> Block {
    use moonblokz_chain_types::NodeInfo;
    let view = block.view();
    let signer = Crypto::new([key; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let header = BlockHeader {
        version: view.version(),
        sequence: view.sequence(),
        creator,
        mined_amount: view.mined_amount(),
        payload_type: view.payload_type(),
        consumed_votes: consumed,
        first_voted_node: first_voted,
        consumed_votes_from_first_voted_node: recorded,
        previous_hash: view.previous_hash().try_into().expect("32 bytes"),
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    if let Some(txs) = view.transactions() {
        for tx in txs.iter() {
            builder
                .add_transaction_bytes(tx.as_bytes())
                .ok()
                .expect("transaction");
        }
    } else if let Some(payload) = view.balances() {
        for info in payload.iter() {
            let key: [u8; PUBLIC_KEY_SIZE] = info.public_key().try_into().expect("public key");
            let ni = NodeInfo::new(info.owner(), info.balance(), info.vote_count(), &key);
            builder.add_node_info(&ni).ok().expect("add node info");
        }
        builder
            .set_max_node_id(payload.max_node_id())
            .ok()
            .expect("set max node id");
    } else {
        builder
            .set_chain_config_payload(view.payload())
            .ok()
            .expect("chain-config payload");
    }
    builder.build_signed(&signer).ok().expect("build signed")
}

/// The canonical FR50 balance block (DEC-517) on `prev` at `seq`, its
/// entries `state`'s (the active head is the block's parent): the
/// generator's own selection ([`Blockchain::next_canonical`]) under the
/// held configuration's `K_max`, each entry the node's held balance,
/// accumulated vote and key, `max_node_id` the watermark — so a fixture
/// cannot encode another order (C2). By node #0 in the normal form, worth
/// 0; set the header with [`real_on`] / [`reheader`].
pub(super) fn balance_snapshot<S: StorageTrait>(
    state: &Chain16<S>,
    seq: u32,
    prev: [u8; 32],
) -> Block {
    canonical_balance_mined(state, seq, prev, 0)
}

/// The canonical balance block on `blocks`' last block, at the state a
/// window-anchored FR3 pass over `blocks` (a `TEST_W`-family chain of
/// window `w`) derives there — for a replay whose parent no Ready node
/// holds (an invalid block, a joiner short of `W + H`). Read off a probe
/// node configured durably with the window `w`.
pub(super) fn pass_snapshot(blocks: &[&Block], w: u32) -> Block {
    let mut probe = local_node(5, local_storage(5));
    let (crypto, _, _) = test_backends();
    probe
        .chain_config
        .load_durable(window_config_builder(w).build_signed(&crypto))
        .ok()
        .expect("the configuration is accepted content");
    let mut last = NONE_REF;
    for block in blocks {
        last = probe
            .tier1_admit(&block.view(), &block.view().hash())
            .expect("admitted");
    }
    assert!(
        probe.run_processing_pass(last).is_ok(),
        "the prefix derives"
    );
    let top = blocks.last().expect("a block").view();
    canonical_balance_mined(&probe, top.sequence() + 1, top.hash(), 0)
}

/// [`balance_snapshot`] with a `mined_amount` (Story 7.2's chains).
#[allow(clippy::type_complexity)]
pub(super) fn canonical_balance_mined<S: StorageTrait, const SNAKE: u32, const BLOCKS: usize>(
    state: &Blockchain<
        Crypto,
        S,
        TestConfig,
        16,
        SNAKE,
        BLOCKS,
        4,
        TEST_UTXO_BYTES,
        TEST_MEMPOOL_BYTES,
        TEST_MEMPOOL_ENTRIES,
    >,
    seq: u32,
    prev: [u8; 32],
    mined: u32,
) -> Block {
    use moonblokz_chain_types::NodeInfo;
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator: 0,
        mined_amount: mined,
        payload_type: PAYLOAD_TYPE_BALANCE,
        consumed_votes: 0,
        first_voted_node: 0,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let limit = state
        .chain_config
        .active_configuration()
        .expect("a configuration")
        .block_size_limit();
    let watermark = state.node_info.max_known_node_id();
    let count = (watermark as usize + 1).min(super::super::balance::balance_k_max(limit));
    let mut builder = BlockBuilder::new().header(header);
    let mut last = None;
    for _ in 0..count {
        let key = state
            .next_canonical(last)
            .expect("every registered node seeded")
            .expect("a next node");
        let n = key.1;
        let ni = NodeInfo::new(
            n,
            state.node_info.balance_of(n),
            state.vote_engine.accumulated_vote_of(n),
            state.node_info.public_key_of(n).expect("a seeded key"),
        );
        builder.add_node_info(&ni).ok().expect("add node info");
        last = Some(key);
    }
    builder
        .set_max_node_id(watermark)
        .ok()
        .expect("set max node id");
    builder.build_signed(&signer).ok().expect("build signed")
}

/// `template` as a deviation by `creator` on `state`, whose active head is
/// the block's parent: real snapshots, `first_voted_node` the top of the
/// order at `p − 1` (I-09, FR37) — how a node other than the top creates a
/// valid block there (I-10, Story 8.2). It opens a run (Story 6.7).
pub(super) fn deviation_on<S: StorageTrait, const SN: u32, const MB: usize>(
    state: &ChainCap<S, SN, MB>,
    template: &Block,
    creator: u32,
) -> Block {
    let top = state.vote_engine.top_creator().expect("a top creator");
    let snapshot = |n| vote_snapshot(state.vote_engine.accumulated_vote_of(n));
    reheader(
        template,
        creator,
        snapshot(creator),
        top,
        snapshot(top),
        key_of(creator),
    )
}

/// `template` as the block of the FR38 top of `state`, whose active head is
/// the block's parent — the only node whose normal-form block extends it
/// (I-10, Story 8.2) — signed with its fixture key ([`key_of`]) at its real
/// snapshot.
pub(super) fn by_top<S: StorageTrait, const SN: u32, const MB: usize>(
    state: &ChainCap<S, SN, MB>,
    template: &Block,
) -> Block {
    let top = state.vote_engine.top_creator().expect("a top creator");
    real_on(state, template, top, key_of(top))
}

/// `template` (node #0's) as node #0's deviation on a two-creator chain at
/// a parent node #0 created crediting node #1 once ([`alt`]): node #1 tops
/// the order at `I(1000)` and node #0 holds 0, so node #0's block there is
/// valid only in deviation form (I-10, Story 8.2), worth 0. It opens a run
/// in which only node #0 creates (Story 6.7).
pub(super) fn zero_deviation(template: &Block) -> Block {
    reheader(template, 0, 0, 1, vote_snapshot(1000), 1)
}

/// The key byte of node `n` in these fixtures (node #0's is `1`). Every
/// fixture key byte stays below `0x74`: a BLS private key is a big-endian
/// scalar below the group order `r = 0x73ed…`, so `[0x74; 32]` and above
/// are not keys under `bls-min-sig` / `bls-min-pk`.
pub(super) fn key_of(n: u32) -> u8 {
    assert!(n < 0x44, "a fixture key byte must stay below 0x74");
    if n == 0 { 1 } else { 0x30 + n as u8 }
}

/// A node with its own key and id over `storage`, trusting node #0's key
/// as the FR69 anchor, not yet configured.
pub(super) fn local_node<S: StorageTrait>(local: u32, storage: S) -> Chain16<S> {
    local_node_cap(local, storage)
}

/// [`local_node`] at the capacities `SN`, `MB`, declaring that build's
/// limits.
pub(super) fn local_node_cap<S: StorageTrait, const SN: u32, const MB: usize>(
    local: u32,
    storage: S,
) -> ChainCap<S, SN, MB> {
    seeded_node(local, storage, 0)
}

/// [`local_node_cap`] with the node seed `test_seed(seed)`.
pub(super) fn seeded_node<S: StorageTrait, const SN: u32, const MB: usize>(
    local: u32,
    storage: S,
    seed: u64,
) -> ChainCap<S, SN, MB> {
    let crypto = Crypto::new([key_of(local); PRIVATE_KEY_SIZE])
        .ok()
        .expect("local key");
    let node_zero = *Crypto::new([1u8; PRIVATE_KEY_SIZE])
        .ok()
        .expect("node #0 key")
        .public_key()
        .serialize();
    let mut slot = core::mem::MaybeUninit::uninit();
    Blockchain::init(
        &mut slot,
        crypto,
        storage,
        empty_chain_config(ChainCap::<S, SN, MB>::BUILD_LIMITS),
        local,
        node_zero,
        crate::test_seed(seed),
    );
    // SAFETY: `init` returned, so every field of `slot` is initialized.
    unsafe { slot.assume_init() }
}

/// Room for the longer chains of these tests (16 slots).
pub(super) type SupportStorage = MemoryBackend<{ 16 * MAX_BLOCK_SIZE + 8000 }>;

pub(super) fn local_storage(local: u32) -> SupportStorage {
    let mut storage = SupportStorage::new();
    storage
        .init(
            [key_of(local); PRIVATE_KEY_SIZE],
            0,
            [0u8; INIT_PARAMS_SIZE],
        )
        .ok()
        .expect("the test backend initializes");
    storage
}

pub(super) type SupportChain = Chain16<SupportStorage>;

/// The Story 6.4 chain on `W = w` (configuration `extra` added): genesis
/// by node #0, then `a2` (node #0, registering nodes 1..=5), `a3` (node 1,
/// one credit for node 4), `a4` (node 4, one for node 3) and `a5` (node 3,
/// one each for nodes 1 and 5), each by its parent's top (I-10). At #5
/// nodes 1 and 5 hold one credit each and node 1 tops the order by its lower
/// id (`u = 1`); nodes 0, 2, 3 and 4 hold 0; `A = {0, 1, 3, 4}`; node 2 is
/// registered but never creates. Returns the builder `g` (node #0, local
/// id 0), the `local` node fed the same blocks over `storage`, Ready, and
/// the blocks `b0..=a5`.
pub(super) fn support_chain_on<S: StorageTrait>(
    local: u32,
    storage: S,
    w: u32,
    extra: impl FnOnce(&mut ChainConfigPayloadBuilder),
) -> (SupportChain, Chain16<S>, [Block; 6]) {
    let mut config = window_config_builder(w);
    extra(&mut config);
    support_chain_with(local, storage, config)
}

/// [`support_chain_on`] on the configuration `config` (Story 7.7: a horizon
/// short enough for a whole late-node hold to fit the test storage).
pub(super) fn support_chain_with<S: StorageTrait>(
    local: u32,
    storage: S,
    config: ChainConfigPayloadBuilder,
) -> (SupportChain, Chain16<S>, [Block; 6]) {
    support_chain_built(local_storage(0), local, storage, config)
}

/// [`support_chain_with`] with the builder `g` over `g_storage` (Story 9.2:
/// room for a chain past `W`, [`config_run_chain`]).
pub(super) fn support_chain_built<GS: StorageTrait, S: StorageTrait>(
    g_storage: GS,
    local: u32,
    storage: S,
    config: ChainConfigPayloadBuilder,
) -> (Chain16<GS>, Chain16<S>, [Block; 6]) {
    support_chain_paid(g_storage, local, storage, config, false)
}

/// [`support_chain_built`]; `paid`: every block carries the `mining_reward`
/// resolved at its parent ([`reward_at_head`]) — for a `config` whose reward
/// is a chain-info program (Story 9.3 review RD1). Unpaid, the blocks are
/// byte-equal to [`support_chain_built`]'s (`mined_amount` 0).
pub(super) fn support_chain_paid<GS: StorageTrait, S: StorageTrait>(
    g_storage: GS,
    local: u32,
    storage: S,
    config: ChainConfigPayloadBuilder,
    paid: bool,
) -> (Chain16<GS>, Chain16<S>, [Block; 6]) {
    let mut g = local_node(0, g_storage);
    let genesis = g
        .process_genesis(CURRENCY, config.content())
        .ok()
        .expect("genesis");
    let (b0, b1) = (genesis.block_zero, genesis.block_one);
    let mut l = local_node(local, storage);
    for block in [&b1, &b0] {
        assert_eq!(
            receive(&mut l, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    assert!(l.is_ready(), "precondition: the local node is Ready");

    // Node #0 registers nodes #1..=#5 and funds node #1, which casts the
    // votes for node #0 (node #0 may not vote for itself, DEC-190); the
    // registrations of #2..=#5 already vote for node #1, so the funding adds
    // no credit (one per block, DEC-176).
    let funding = transfer_tx(2, 1, NODE_ONE_FUNDS);
    let regs = tx_block(2, b1.view().hash(), reward_at_head(&g, paid), |b| {
        for n in 1..=5 {
            b.add_registration(&registration_tx(1, 0, n, key_of(n)))
                .ok()
                .expect("add registration");
        }
        b.add_node_transfer(&funding).ok().expect("add funding");
    });
    let a2 = real_on(&g, &regs, 0, 1);
    // Each block is by the creator-order top of its parent (I-10, DEC-437):
    // `votes` are `(initializer, target, n)` groups of self-transfers.
    let next = |g: &mut Chain16<GS>,
                l: &mut Chain16<S>,
                prev: &Block,
                creator: u32,
                votes: &[(u32, u32, u32)]| {
        assert_eq!(receive(g, prev), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(receive(l, prev), ReceiveBlockOutcome::AcceptedSilently);
        assert_eq!(g.vote_engine.top_creator(), Some(creator), "entitled");
        let seq = prev.view().sequence() + 1;
        let template = tx_block(seq, prev.view().hash(), reward_at_head(g, paid), |b| {
            for (i, &(by, target, n)) in votes.iter().enumerate() {
                votes_by(seq, by, target, n, 100 * u64::from(seq) + 10 * i as u64)(b);
            }
        });
        real_on(g, &template, creator, key_of(creator))
    };
    // a2 credits #1 (the top for a3), a3 #4 (the top for a4), a4 #3 (the top
    // for a5); a5 credits #1 and #5 alike, so `u = 1` leads by its lower id.
    // The creators #0, #1, #4, #3 make the window's active set.
    let a3 = next(&mut g, &mut l, &a2, 1, &[(0, 4, 1)]);
    let a4 = next(&mut g, &mut l, &a3, 4, &[(0, 3, 3)]);
    let a5 = next(&mut g, &mut l, &a4, 3, &[(0, 1, 1), (0, 5, 1)]);
    assert_eq!(receive(&mut g, &a5), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(receive(&mut l, &a5), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&l).0, 5);
    assert_eq!(g.vote_engine.top_creator(), Some(1), "precondition: u = 1");
    assert!(g.vote_engine.accumulated_vote_of(5) > 0);
    assert_eq!(g.vote_engine.accumulated_vote_of(2), 0);
    (g, l, [b0, b1, a2, a3, a4, a5])
}

pub(super) fn support_chain(local: u32) -> (SupportChain, SupportChain, [Block; 6]) {
    support_chain_on(local, local_storage(local), 16, |_| {})
}

/// The support chain up to its first clean slot above the head (DEC-502):
/// on `TEST_W` (`K = clean_slot_spacing(TEST_H)` = 4) the slots are
/// `s ≡ K − 1 (mod K)`, #3, #7, …, so the next block #6 is not one. Node
/// #1, the top at #5, creates the clean `n6` ([`normal_after`]) on `g` and
/// `l`; its vote for its creator is wiped, so node #5 (credited by `a5`)
/// tops the order at #6 and creates the slot #7. Returns `n6`.
pub(super) fn support_to_clean_slot<S: StorageTrait>(
    g: &mut SupportChain,
    l: &mut Chain16<S>,
    a5: &Block,
) -> Block {
    let n6 = normal_after(g, a5, 1, 60);
    assert_eq!(receive(g, &n6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(receive(l, &n6), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(g.vote_engine.top_creator(), Some(5), "node #5 creates #7");
    assert!(crate::api::evidence::is_clean_slot(7, Some(TEST_H)));
    n6
}

/// A deviation by `creator` on `prev` (the active head of `g`), its
/// transaction from `salt`.
pub(super) fn deviation_after<S: StorageTrait, const SN: u32, const MB: usize>(
    g: &ChainCap<S, SN, MB>,
    prev: &Block,
    creator: u32,
    salt: u64,
) -> Block {
    let seq = prev.view().sequence() + 1;
    let template = tx_block(seq, prev.view().hash(), 0, votes_to(seq, creator, 1, salt));
    deviation_on(g, &template, creator)
}

/// A normal-form block by `creator` on `prev` (the active head of `g`).
pub(super) fn normal_after<S: StorageTrait>(
    g: &Chain16<S>,
    prev: &Block,
    creator: u32,
    salt: u64,
) -> Block {
    let seq = prev.view().sequence() + 1;
    let template = tx_block(seq, prev.view().hash(), 0, votes_to(seq, creator, 1, salt));
    real_on(g, &template, creator, key_of(creator))
}

/// The next normal-form block on `prev` (the active head of `g`) by the
/// top of `g`'s creator order (I-10, Story 8.2), one credit for each of
/// `targets`, its transactions from `salt`.
pub(super) fn top_credits<S: StorageTrait>(
    g: &Chain16<S>,
    prev: &Block,
    targets: &[u32],
    salt: u64,
) -> Block {
    let seq = prev.view().sequence() + 1;
    let template = tx_block(seq, prev.view().hash(), 0, |b| {
        for (i, &target) in targets.iter().enumerate() {
            votes_to(seq, target, 1, salt + 10 * i as u64)(b);
        }
    });
    by_top(g, &template)
}

/// The support `node` sends for `block`, if any.
pub(super) fn support_for<S: StorageTrait>(
    node: &mut Chain16<S>,
    block: &Block,
) -> Option<SupportMessage> {
    match receive(node, block) {
        ReceiveBlockOutcome::AcceptedAndSendSupport(message) => Some(message),
        ReceiveBlockOutcome::AcceptedSilently => None,
        other => panic!("unexpected outcome {other:?}"),
    }
}

/// AC9 3c — the active set equals a window walk recomputed from storage.
pub(super) fn assert_active_set_matches<
    C: CryptoTrait,
    S: StorageTrait,
    G: ChainConfigTrait,
    const N: usize,
    const L: u32,
    const B: usize,
    const H: usize,
    const U: usize,
    const MB: usize,
    const ME: usize,
>(
    bc: &Blockchain<C, S, G, N, L, B, H, U, MB, ME>,
    what: &str,
) {
    assert!(bc.active_set.is_valid(), "{what}: the active set is built");
    let mut reference = [0u16; N];
    let tail = bc.snake_chain_tail_idx;
    let mut cur = bc.active_chain_head_idx;
    loop {
        let mut buf = [0u8; MAX_BLOCK_SIZE];
        let creator = bc.view_retained(cur, &mut buf).expect("readable").creator();
        reference[creator as usize] += 1;
        if cur == tail {
            assert_eq!(
                bc.active_set.tail_creator(),
                creator,
                "{what}: tail creator"
            );
            break;
        }
        cur = bc.blocks.get(cur).expect("on the path").parent_ref();
    }
    for (node, count) in reference.iter().enumerate() {
        assert_eq!(
            bc.active_set.count(node as u32),
            *count,
            "{what}: node {node}"
        );
    }
}

/// The body `message` travels as (DEC-229): its sequence, then
/// [`support_body_tail`].
pub(super) fn body_of(message: &SupportMessage) -> [u8; 44 + MULTI_SIGNATURE_SIZE] {
    let mut body = [0u8; 44 + MULTI_SIGNATURE_SIZE];
    body[..4].copy_from_slice(&message.deviation_sequence.to_le_bytes());
    body[4..].copy_from_slice(&support_body_tail(
        message.supporter_node_id,
        message.proposer_node_id,
        &message.deviation_block_hash,
        &message.support_signature,
    ));
    body
}

/// A support by `supporter`, signed with its fixture key, for `proposer`'s
/// block `hash` at `p`.
pub(super) fn support_by(supporter: u32, proposer: u32, p: u32, hash: [u8; 32]) -> SupportMessage {
    let signer = Crypto::new([key_of(supporter); PRIVATE_KEY_SIZE])
        .ok()
        .expect("fixture key");
    SupportMessage {
        supporter_node_id: supporter,
        proposer_node_id: proposer,
        deviation_sequence: p,
        deviation_block_hash: hash,
        support_signature: *signer
            .multi_sign(&support_message_bytes(proposer, p, &hash))
            .serialize(),
    }
}

/// `message` with its signature's last byte flipped.
pub(super) fn forged(mut message: SupportMessage) -> SupportMessage {
    message.support_signature[MULTI_SIGNATURE_SIZE - 1] ^= 1;
    message
}

pub(super) fn intake<S: StorageTrait, const SN: u32, const MB: usize>(
    node: &mut ChainCap<S, SN, MB>,
    message: &SupportMessage,
) -> ReceiveSupportOutcome {
    let body = body_of(message);
    node.receive_support(SupportView::from_bytes(&body).expect("one body"), 0)
        .0
}

/// A light block by `u` (node 1) on #5: its own normal-form block at 6,
/// signed with its real key, whose hash is above every block in `beside`.
/// The equal-value siblings at 6 are retained in hash order, so a `u`-block
/// below the deviation would not be held at all. The hashes follow the
/// keys, which differ per signature scheme, so the vote's amount is
/// searched rather than fixed.
pub(super) fn u_block(blocks: &[Block; 6], beside: &[&Block]) -> Block {
    u_block_on(&blocks[5], beside)
}

/// [`u_block`] on `prev`: node 1's normal-form block at `prev + 1`.
pub(super) fn u_block_on(prev: &Block, beside: &[&Block]) -> Block {
    let seq = prev.view().sequence() + 1;
    (0..100_000)
        .map(|salt| {
            let template = tx_block(seq, prev.view().hash(), 0, votes_for(seq, 0, 1, salt));
            reheader(&template, 1, 0, 1, 0, key_of(1))
        })
        .find(|u| beside.iter().all(|b| u.view().hash() > b.view().hash()))
        .expect("a u-block above its siblings")
}

/// Story 9.3 — the Story 6.4 support chain ([`support_chain_built`], `W` =
/// 16, `H` = 8) carried to #15 by the top on [`LongStorage`] (filler
/// crediting nodes #1..=#4 in turn; clean, so the slots `≡ 3 (mod 4)` hold).
/// #16 drops #0, node #0's seed source, so a block there owes node #0's
/// canonical balance replay (FR50, DEC-517) — the first position a balance
/// block is valid at (DEC-519). The replay lists every node (#0..=#5), so it
/// moves every seed above #15: a sibling at #16 by any node but #0 is
/// admitted unverified (Story 6.2 D6). Returns `g`, `l` (Ready on the same
/// blocks) and the blocks #0..=#15.
pub(super) fn seed_drop_world(
    local: u32,
) -> (
    Chain16<LongStorage>,
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
) {
    let (mut g, mut l, prefix) = support_chain_built(
        long_storage(0),
        local,
        long_storage(local),
        window_config_builder(TEST_W),
    );
    let mut blocks: std::vec::Vec<Block> = prefix.into_iter().collect();
    for seq in 6..TEST_W {
        let prev = blocks.last().expect("a block").view().hash();
        let template = tx_block(
            seq,
            prev,
            0,
            votes_to(seq, 1 + seq % 4, 1, 1000 + u64::from(seq)),
        );
        let block = by_top(&g, &template);
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently,
            "#{seq}"
        );
        assert_eq!(
            receive(&mut l, &block),
            ReceiveBlockOutcome::AcceptedSilently,
            "#{seq}"
        );
        blocks.push(block);
    }
    assert_eq!(l.next_obligation, Some(TailObligation::Balance));
    (g, l, blocks)
}

/// Story 9.3 — the next block on `g`'s head by its top (I-10): the replay
/// its drop owes, made by the production builders on `g`'s own projection
/// (FR49's byte-equal copy, FR50's canonical set — real AC1 output), else
/// node #0's transfer of `amount` to itself voting for `vote` (clean, so it
/// fits any slot), paying the reward resolved at the head. Re-signed by the
/// top ([`by_top`]).
pub(super) fn top_extension<S: StorageTrait, const SN: u32, const MB: usize>(
    g: &ChainCap<S, SN, MB>,
    vote: u32,
    amount: u64,
) -> Block {
    let head = g.active_chain_head_idx;
    let entry = g.blocks.get(head).expect("the head");
    let (seq, prev) = (entry.sequence() + 1, *entry.hash());
    let template = match g.next_obligation {
        Some(obligation @ (TailObligation::ChainConfig | TailObligation::Balance)) => {
            let w = g.active_chain_length().expect("a window");
            let dropped = g
                .dropped_by_extension(head, g.snake_chain_tail_idx, w)
                .ok()
                .flatten()
                .expect("a dropped block");
            let header = g.creation_header(head, seq, false).expect("a header");
            let mut out = crate::api::creation::unbuilt_block();
            g.build_replay_into(obligation, dropped, header, &mut out)
                .expect("the replay builds");
            out
        }
        _ => {
            let mined = g
                .creation_header(head, seq, false)
                .expect("a header")
                .mined_amount;
            let nt = transfer_tx_vote(seq, 0, amount, vote);
            tx_block(seq, prev, mined, |b| {
                b.add_node_transfer(&nt).ok().expect("add transfer");
            })
        }
    };
    by_top(g, &template)
}

/// A balance block at `seq` on `prev` listing `owners` in that order, each
/// entry `state`'s value of the node (balance, accumulated vote, key), the
/// watermark `max_node_id` — a canonical or a deliberately non-canonical
/// listing (Story 9.3 AC3). Node #0's placeholder header, as
/// [`canonical_balance_mined`]'s.
pub(super) fn listed_balance_block<S: StorageTrait>(
    state: &Chain16<S>,
    seq: u32,
    prev: [u8; 32],
    owners: &[u32],
    max_node_id: u32,
) -> Block {
    use moonblokz_chain_types::NodeInfo;
    let signer = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("test key");
    let header = BlockHeader {
        version: 1,
        sequence: seq,
        creator: 0,
        mined_amount: 0,
        payload_type: PAYLOAD_TYPE_BALANCE,
        consumed_votes: 0,
        first_voted_node: 0,
        consumed_votes_from_first_voted_node: 0,
        previous_hash: prev,
        signature: [0u8; SIGNATURE_SIZE],
    };
    let mut builder = BlockBuilder::new().header(header);
    for &n in owners {
        let ni = NodeInfo::new(
            n,
            state.node_info.balance_of(n),
            state.vote_engine.accumulated_vote_of(n),
            state.node_info.public_key_of(n).expect("a seeded key"),
        );
        builder.add_node_info(&ni).ok().expect("add node info");
    }
    builder
        .set_max_node_id(max_node_id)
        .ok()
        .expect("set max node id");
    builder.build_signed(&signer).ok().expect("build signed")
}

/// The canonical balance replay at `prev + 1` on [`seed_drop_world`]'s `g`
/// in deviation form by `creator` (not the top): its vote headers record
/// the creator's and the top's snapshots.
pub(super) fn balance_deviation<S: StorageTrait>(
    g: &Chain16<S>,
    prev: &Block,
    creator: u32,
) -> Block {
    let top = g.vote_engine.top_creator().expect("a top");
    let snapshot = |n| vote_snapshot(g.vote_engine.accumulated_vote_of(n));
    let template = balance_snapshot(g, prev.view().sequence() + 1, prev.view().hash());
    reheader(
        &template,
        creator,
        snapshot(creator),
        top,
        snapshot(top),
        key_of(creator),
    )
}

/// The proposer `local` on Story 6.4's chain with its own deviation `d` at
/// 6 received (it becomes the active head: the direct case). Returns the
/// builder `g` (still at #5), the proposer, the blocks, `d` and its slot.
pub(super) fn proposer_chain(local: u32) -> (SupportChain, SupportChain, [Block; 6], Block, u32) {
    let (g, mut l, blocks) = support_chain(local);
    let d = deviation_after(&g, &blocks[5], local, 1);
    assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&l), (6, d.view().hash()), "d is active");
    let d_idx = l.blocks.find(6, &d.view().hash()).expect("d held");
    (g, l, blocks, d, d_idx)
}

/// Every node's accumulated vote: the engine's whole observable state.
pub(super) fn engine_votes<S: StorageTrait>(bc: &Chain16<S>) -> [u32; 16] {
    core::array::from_fn(|n| bc.vote_engine.accumulated_vote_of(n as u32))
}

pub(super) fn held<S: StorageTrait, const SN: u32, const MB: usize>(
    bc: &ChainCap<S, SN, MB>,
) -> u8 {
    bc.approval.counts().2
}

/// The evidence payload fields a test checks: `(supporter_vote_sum,
/// deviation_sequence, m, bitmap, aggregate bytes, late entries)`.
pub(super) struct Evidence {
    pub(super) supporter_vote_sum: u64,
    pub(super) deviation_sequence: u32,
    pub(super) m: usize,
    pub(super) bitmap: std::vec::Vec<u8>,
    pub(super) aggregate: std::vec::Vec<u8>,
    pub(super) late: std::vec::Vec<(u32, u32)>,
}

pub(super) fn evidence_of(block: &Block, signers: usize) -> Evidence {
    let payload = block.view().payload();
    let m = usize::from(payload[12]);
    let bitmap_end = 13 + m.div_ceil(8);
    let aggregate_len =
        AGGREGATED_SIGNATURE_CONSTANT_SIZE + AGGREGATED_SIGNATURE_VARIABLE_SIZE * signers;
    let fixed = moonblokz_chain_types::approval_fixed_size(m, signers);
    assert_eq!(bitmap_end + aggregate_len + 2, fixed);
    let late_count = usize::from(u16::from_le_bytes([payload[fixed - 2], payload[fixed - 1]]));
    let word = |at: usize| u32::from_le_bytes(payload[at..at + 4].try_into().expect("4"));
    Evidence {
        supporter_vote_sum: u64::from_le_bytes(payload[..8].try_into().expect("8")),
        deviation_sequence: word(8),
        m,
        bitmap: payload[13..bitmap_end].to_vec(),
        aggregate: payload[bitmap_end..bitmap_end + aggregate_len].to_vec(),
        late: (0..late_count)
            .map(|i| (word(fixed + 8 * i), word(fixed + 8 * i + 4)))
            .collect(),
    }
}

pub(super) fn test_crypto() -> Crypto {
    Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("key")
}

/// Proposer 2's deviation `d` held off the active chain: node 5's heavier
/// approval-less deviation `y@6` is the active head (DEC-200's sibling
/// case). Returns `g`, the proposer, the blocks, `d`, its slot and `y`.
pub(super) fn sibling_proposer() -> (SupportChain, SupportChain, [Block; 6], Block, u32, Block) {
    let (g, mut l, blocks) = support_chain(2);
    let d = deviation_after(&g, &blocks[5], 2, 1);
    assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
    let y = deviation_after(&g, &blocks[5], 5, 4);
    assert_eq!(receive(&mut l, &y), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(head_of(&l), (6, y.view().hash()), "the heavier sibling");
    let d_idx = l.blocks.find(6, &d.view().hash()).expect("d held");
    assert!(!l.blocks.get(d_idx).expect("d").is_on_active_chain());
    (g, l, blocks, d, d_idx, y)
}

/// Opens the accumulator and feeds the first `n` members' supports.
pub(super) fn accumulate<S: StorageTrait, const SN: u32, const MB: usize>(
    bc: &mut ChainCap<S, SN, MB>,
    d: &Block,
    d_idx: u32,
    n: usize,
) {
    assert!(bc.open_approval(d_idx).is_ok(), "open");
    // DEC-538: what the own emission records beside the opening.
    bc.record_run_obligation(d_idx);
    let (p, proposer, h) = (d.view().sequence(), d.view().creator(), d.view().hash());
    let members: std::vec::Vec<u32> = bc.approval.members().to_vec();
    for &member in &members[..n] {
        assert_eq!(
            intake(bc, &support_by(member, proposer, p, h)),
            ReceiveSupportOutcome::Accepted
        );
    }
    assert_eq!(usize::from(held(bc)), n);
}

/// Puts `block` into `bc`'s table and storage as a retained entry with no
/// parent: a planted block (verified or not) for the evidence scans.
/// `stored == false` leaves its slot unwritten, so its read fails.
pub(super) fn plant<S: StorageTrait>(
    bc: &mut Chain16<S>,
    block: &Block,
    verified: bool,
    stored: bool,
) {
    let view = block.view();
    let mut entry = BlockEntry::new(view.hash(), NONE_REF, view.sequence());
    entry.set_payload_type(view.payload_type());
    entry.set_len(block.len() as u32);
    if verified {
        entry.set_signature_verified();
    }
    let idx = bc.blocks.insert(entry).expect("a free slot");
    if stored {
        bc.storage.save_block(idx, block, false).ok().expect("save");
    }
}

/// The signatures-accepted flag stored with the held `block` (DEC-420), read
/// back through storage at the block's slot.
pub(super) fn slot_flag<S: StorageTrait>(bc: &Chain16<S>, block: &Block) -> bool {
    let view = block.view();
    let idx = bc.blocks.find(view.sequence(), &view.hash()).expect("held");
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    bc.storage
        .read_block_into(idx, &mut buf)
        .ok()
        .expect("readable")
}

/// Every slot of `storage` as it reads back — its bytes and flag, `None`
/// when it does not read — to show that a path writes nothing.
pub(super) fn slots_of<S: StorageTrait>(
    storage: &S,
) -> std::vec::Vec<Option<(std::vec::Vec<u8>, bool)>> {
    (0..storage.capacity())
        .map(|idx| {
            let mut buf = [0u8; MAX_BLOCK_SIZE];
            let flag = storage.read_block_into(idx, &mut buf).ok()?;
            Some((buf.to_vec(), flag))
        })
        .collect()
}

/// A joiner's store (DEC-420): every retained block rewritten with its
/// signatures-accepted flag clear, as a node that stored it while Collecting
/// holds it. Test-only — the node never writes a slot a second time.
pub(super) fn clear_slot_flags<S: StorageTrait>(storage: &mut S) {
    for idx in 0..storage.capacity() {
        if let Ok(block) = storage.read_block(idx) {
            storage.save_block(idx, &block, false).ok().expect("save");
        }
    }
}

pub(super) type FailingSupportStorage = FailingReadStorage<{ 16 * MAX_BLOCK_SIZE + 8000 }>;

pub(super) fn failing_storage(local: u32) -> FailingSupportStorage {
    FailingReadStorage {
        inner: local_storage(local),
        failing_slot: u32::MAX,
        reads_left: core::cell::Cell::new(0),
        failures_left: core::cell::Cell::new(u32::MAX),
        attempts: core::cell::Cell::new(0),
        reads: core::cell::Cell::new(0),
    }
}

/// [`plant`] with a parent: a retained child of `parent`.
pub(super) fn plant_child<S: StorageTrait>(
    bc: &mut Chain16<S>,
    block: &Block,
    parent: u32,
    verified: bool,
    stored: bool,
) {
    let view = block.view();
    let mut entry = BlockEntry::new(view.hash(), parent, view.sequence());
    entry.set_payload_type(view.payload_type());
    entry.set_len(block.len() as u32);
    if verified {
        entry.set_signature_verified();
    }
    let idx = bc.blocks.insert(entry).expect("a free slot");
    bc.blocks.adjust_head_ref_count(parent, 1);
    if stored {
        bc.storage.save_block(idx, block, false).ok().expect("save");
    }
}

// -- Story 6.12: honest (different-creator) forks ----------------------------

/// Story 6.12 (FR70): [`valued`] by `creator` (signed with `[key; 32]`): a
/// one-transfer block with a forged value, so an honest-fork winner the
/// replay refuses (I-09) when `creator` is seeded on its branch.
pub(super) fn valued_by(
    seq: u32,
    prev: [u8; 32],
    value: u32,
    amount: u64,
    creator: u32,
    key: u8,
) -> Block {
    // The vote names the creator, whose reset wipes it (node #0 may not vote
    // for itself once another node exists, DEC-190).
    let vote = if creator == 0 { 1 } else { creator };
    resign(
        &transfer_vote(seq, prev, 0, amount, vote),
        creator,
        value,
        key,
    )
}

/// A genesis node on `W = w` over a [`FailingReadStorage`], unarmed.
pub(super) fn failing_genesis(w: u32) -> (Chain16<FailingReadStorage>, Block) {
    let crypto = Crypto::new([1u8; PRIVATE_KEY_SIZE]).ok().expect("key");
    let chain_config = empty_chain_config(TestChain::BUILD_LIMITS);
    let node_zero = *crypto.public_key().serialize();
    let storage = FailingReadStorage {
        inner: initialized_storage([1u8; PRIVATE_KEY_SIZE]),
        failing_slot: NONE_REF,
        reads_left: core::cell::Cell::new(0),
        failures_left: core::cell::Cell::new(u32::MAX),
        attempts: core::cell::Cell::new(0),
        reads: core::cell::Cell::new(0),
    };
    let mut slot = core::mem::MaybeUninit::<Chain16<FailingReadStorage>>::uninit();
    Chain16::<FailingReadStorage>::init(
        &mut slot,
        crypto,
        storage,
        chain_config,
        0,
        node_zero,
        crate::test_seed(0),
    );
    // SAFETY: `init` returned, so every field of `slot` is initialized.
    let mut bc = unsafe { slot.assume_init() };
    let genesis = bc
        .process_genesis(CURRENCY, window_config_builder(w).content())
        .ok()
        .expect("genesis");
    (bc, genesis.block_one)
}

/// [`two_creator_chain`] on a [`FailingReadStorage`] node, unarmed.
pub(super) fn failing_two_creator_chain() -> (Chain16<FailingReadStorage>, Block, Block, Block) {
    let (mut bc, b1) = failing_genesis(16);
    let a2 = alt(2, b1.view().hash(), 0, 0, 1, 7, true);
    let a3 = alt(3, a2.view().hash(), 1, 1, 0, 8, false);
    for blk in [&a2, &a3] {
        assert_eq!(receive(&mut bc, blk), ReceiveBlockOutcome::AcceptedSilently);
    }
    (bc, b1, a2, a3)
}

// ===================================================================
// Story 9.2 — a support chain past `W` whose run positions owe
// chain-config replays (FR49, DEC-484)
// ===================================================================

/// A [`LongStorage`] initialized with node `local`'s key.
pub(super) fn long_storage(local: u32) -> LongStorage {
    let mut storage = LongStorage::new();
    storage
        .init(
            [key_of(local); PRIVATE_KEY_SIZE],
            0,
            [0u8; INIT_PARAMS_SIZE],
        )
        .ok()
        .expect("the test backend initializes");
    storage
}

/// The sequence of a deviation on [`config_run_chain`]'s head (a clean
/// slot): its run positions `CONFIG_RUN_P + 1 ..= CONFIG_RUN_P + 3` drop the
/// chain-config blocks #8..=#10, and `CONFIG_RUN_P + 4` (a slot) the filler
/// #11 — the evidence's position.
pub(super) const CONFIG_RUN_P: u32 = 23;

/// Story 9.2 (F9) — the Story 6.4 support chain ([`support_chain_built`],
/// `W` = 16, `H` = 8, the clean slots `≡ 3 (mod 4)`) carried past `W` on
/// [`LongStorage`]: chain-config blocks by the top at #8..=#10 (three is
/// the most between two slots: a chain-config block is never clean, and
/// configuration check 21 keeps its drop off a slot), filler by the top, and
/// the replays the chain owes past `W` — #16 the canonical balance block (it
/// drops #0, node #0's seed source; it lists every node, DEC-517, so it
/// moves the seeds of nodes #1..=#5 off `a2` too and #18's drop of `a2`
/// owes nothing, Story 9.3), #17 the chain-config replay (it drops #1) — up
/// to the head #22. A
/// deviation at [`CONFIG_RUN_P`] drops the filler #7 (nothing owed); its run
/// positions #24..=#26 drop the chain-config #8..=#10, so each owes a
/// chain-config replay, and #27 drops the filler #11. Every block is the
/// top's (I-10); the filler credits nodes #1..=#4 in turn. Returns the
/// builder `g`, the local node `l` (Ready on the same blocks) and the blocks
/// #0..=#22.
pub(super) fn config_run_chain(
    local: u32,
) -> (
    Chain16<LongStorage>,
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
) {
    config_run_chain_on(local, long_storage(local))
}

/// [`config_run_chain`] with the local node over `storage` (a fault-injecting
/// backend of [`LongStorage`]'s size, [`failing_long_storage`]).
pub(super) fn config_run_chain_on<S: StorageTrait>(
    local: u32,
    storage: S,
) -> (Chain16<LongStorage>, Chain16<S>, std::vec::Vec<Block>) {
    config_run_chain_crediting(local, storage, 1 + (CONFIG_RUN_P - 1) % 4)
}

// --- Story 9.2: worlds whose run positions drop chain-config blocks ---------

/// The created block a tick returned, owned.
pub(super) fn created<S: StorageTrait, const SN: u32, const MB: usize>(
    bc: &ChainCap<S, SN, MB>,
    outcome: TickOutcome,
) -> Block {
    let TickOutcome::SendCreatedBlock(created) = outcome else {
        panic!("a created block: {outcome:?}");
    };
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    let view = bc.stored_block(&created, &mut buf).expect("readable");
    Block::from_bytes(view.serialized_bytes())
        .ok()
        .expect("a block")
}

/// FR29's insertion delay (ID 27) at `bc`'s head.
pub(super) fn insertion_delay<S: StorageTrait, const SN: u32, const MB: usize>(
    bc: &ChainCap<S, SN, MB>,
) -> u64 {
    let chain_info = bc.chain_info_at_head();
    u64::from(
        bc.chain_config
            .active_configuration()
            .expect("configured")
            .with_chain_info(&chain_info)
            .deviation_replay_insertion_delay_ms(),
    )
}

/// [`config_run_chain`] carried to #23 by the top (node #4 at #24): #24
/// drops the chain-config #8 and owes its replay. Ranks at #23: node #0 1,
/// node #1 2, node #2 3. Returns `g`, `l` and the blocks #0..=#23.
pub(super) fn replay_world(
    local: u32,
) -> (
    Chain16<LongStorage>,
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
) {
    let (mut g, mut l, mut blocks) = config_run_chain(local);
    let a23 = by_top(
        &g,
        &tx_block(23, blocks[22].view().hash(), 0, votes_to(23, 4, 1, 1023)),
    );
    for chain in [&mut g, &mut l] {
        assert_eq!(receive(chain, &a23), ReceiveBlockOutcome::AcceptedSilently);
    }
    blocks.push(a23);
    l.replenishment_at = PARKED;
    assert_eq!(l.next_obligation, Some(TailObligation::ChainConfig));
    assert_eq!(l.vote_engine.top_creator(), Some(4));
    (g, l, blocks)
}

/// A node `local` that received `blocks` (`#1`, `#0`, then in order), its
/// replenishment request parked.
pub(super) fn peer_of(local: u32, blocks: &[Block]) -> Chain16<LongStorage> {
    peer_on(local, long_storage(local), blocks)
}

/// [`peer_of`] over `storage`.
pub(super) fn peer_on<S: StorageTrait>(local: u32, storage: S, blocks: &[Block]) -> Chain16<S> {
    let mut peer = local_node(local, storage);
    for block in [&blocks[1], &blocks[0]].into_iter().chain(&blocks[2..]) {
        assert_eq!(
            receive(&mut peer, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
    }
    peer.replenishment_at = PARKED;
    peer
}

/// Runs `body` on a thread with a roomy stack: two [`LongStorage`] nodes
/// and a run's blocks outgrow the default test thread's (as
/// `bench_inputs`).
pub(super) fn roomy(body: fn()) {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(body)
        .expect("a test thread")
        .join()
        .expect("the test body passes");
}

pub(super) fn grown_of(bc: &Chain16<LongStorage>, n: u32) -> u32 {
    bc.vote_engine
        .grown(bc.vote_engine.accumulated_vote_of(n))
        .expect("grown")
}

/// [`replay_world`] with node #0's run at #24 open on the local node `l`:
/// `d1` is node #0's deviation-form replay of #8, and node #0's override-
/// form replay of #9 at #25 is the run's head; then node #0 falls silent.
pub(super) fn quiet_replay_run(
    local: u32,
) -> (
    Chain16<LongStorage>,
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
) {
    let (mut g, mut l, mut blocks) = replay_world(local);
    let d1 = deviation_on(
        &g,
        &chain_config_anchor_block(24, blocks[23].view().hash()),
        0,
    );
    let r25 = reheader(
        &chain_config_anchor_block(25, d1.view().hash()),
        0,
        0,
        0,
        0,
        key_of(0),
    );
    for chain in [&mut g, &mut l] {
        for block in [&d1, &r25] {
            assert!(matches!(
                receive(chain, block),
                ReceiveBlockOutcome::AcceptedSilently
                    | ReceiveBlockOutcome::AcceptedAndSendSupport(_)
            ));
        }
    }
    assert_eq!(head_of(&l), (25, r25.view().hash()), "the run's head");
    assert_eq!(l.active_open_run, 24);
    blocks.push(d1);
    blocks.push(r25);
    (g, l, blocks)
}

/// [`config_run_chain`] carried by the top through #27: #23 and #27 filler
/// (clean slots), #24..=#26 the owed chain-config replays. #28 drops the
/// filler #12, a position that owes nothing and is no slot.
pub(super) fn watermark_world() -> (
    Chain16<LongStorage>,
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
) {
    let (mut g, mut l, mut blocks) = config_run_chain(1);
    for seq in 23..28u32 {
        let prev = blocks.last().expect("a block").view().hash();
        let template = match seq {
            24..=26 => chain_config_anchor_block(seq, prev),
            _ => tx_block(seq, prev, 0, votes_to(seq, 4, 1, 1000 + u64::from(seq))),
        };
        let block = by_top(&g, &template);
        for chain in [&mut g, &mut l] {
            assert_eq!(
                receive(chain, &block),
                ReceiveBlockOutcome::AcceptedSilently,
                "#{seq}"
            );
        }
        blocks.push(block);
    }
    l.replenishment_at = PARKED;
    (g, l, blocks)
}

/// The top extends `g` and `l` from their head to `last`: each position's
/// owed replay ([`owed_replay`]: the chain-config blocks re-issued, #16 →
/// the canonical balance block), filler crediting node #4 otherwise.
pub(super) fn top_through(
    g: &mut Chain16<LongStorage>,
    l: &mut Chain16<LongStorage>,
    blocks: &mut std::vec::Vec<Block>,
    last: u32,
) {
    for seq in blocks.len() as u32..=last {
        let prev = blocks.last().expect("a block").view().hash();
        let template = owed_replay(g, blocks, seq, prev)
            .unwrap_or_else(|| tx_block(seq, prev, 0, votes_to(seq, 4, 1, 1000 + u64::from(seq))));
        let block = by_top(g, &template);
        for chain in [&mut *g, &mut *l] {
            assert_eq!(
                receive(chain, &block),
                ReceiveBlockOutcome::AcceptedSilently,
                "#{seq}"
            );
        }
        blocks.push(block);
    }
}

/// [`config_run_chain`] (head #22) with node #0's deviation `y` at #23 held
/// beside the top's #23 (the head): `y` opens node #0's run, whose #24
/// drops the chain-config #8.
pub(super) fn side_run_world() -> (Chain16<LongStorage>, std::vec::Vec<Block>, Block) {
    let (mut g, mut l, mut blocks) = config_run_chain(2);
    let prev = blocks[22].view().hash();
    let y = deviation_on(&g, &tx_block(23, prev, 0, votes_to(23, 1, 1, 3023)), 0);
    top_through(&mut g, &mut l, &mut blocks, 23);
    assert_eq!(receive(&mut l, &y), ReceiveBlockOutcome::AcceptedSilently);
    assert_eq!(
        head_of(&l),
        (23, blocks[23].view().hash()),
        "y is a side block"
    );
    (l, blocks, y)
}

/// Node #0's override-form run block at `seq` on `prev`.
pub(super) fn run_block_of_zero(template: &Block) -> Block {
    reheader(template, 0, 0, 0, 0, key_of(0))
}

/// [`failing_storage`] at [`LongStorage`]'s size: room for a chain past `W`
/// ([`config_run_chain_on`]), unarmed.
pub(super) type FailingLongStorage = FailingReadStorage<{ super::fact::LONG_STORAGE_BYTES }>;

pub(super) fn failing_long_storage(local: u32) -> FailingLongStorage {
    FailingReadStorage {
        inner: long_storage(local),
        failing_slot: NONE_REF,
        reads_left: core::cell::Cell::new(0),
        failures_left: core::cell::Cell::new(u32::MAX),
        attempts: core::cell::Cell::new(0),
        reads: core::cell::Cell::new(0),
    }
}

/// A [`LongStorage`] whose reads of one slot fail at the listed numbers,
/// counted from [`Self::arm`] on.
pub(super) struct ListedFaults {
    pub(super) inner: LongStorage,
    slot: u32,
    faults: std::vec::Vec<u32>,
    pub(super) reads: core::cell::Cell<u32>,
}

pub(super) fn listed_faults(inner: LongStorage) -> ListedFaults {
    ListedFaults {
        inner,
        slot: NONE_REF,
        faults: std::vec::Vec::new(),
        reads: core::cell::Cell::new(0),
    }
}

impl ListedFaults {
    pub(super) fn arm(&mut self, slot: u32, faults: &[u32]) {
        self.slot = slot;
        self.faults = faults.to_vec();
        self.reads.set(0);
    }
}

impl StorageTrait for ListedFaults {
    fn init(
        &mut self,
        private_key: [u8; PRIVATE_KEY_SIZE],
        own_node_id: u32,
        init_params: [u8; INIT_PARAMS_SIZE],
    ) -> Result<(), StorageError> {
        self.inner.init(private_key, own_node_id, init_params)
    }

    fn save_block(&mut self, idx: u32, block: &Block, flag: bool) -> Result<(), StorageError> {
        self.inner.save_block(idx, block, flag)
    }

    fn read_block_into(
        &self,
        idx: u32,
        out: &mut [u8; MAX_BLOCK_SIZE],
    ) -> Result<bool, StorageError> {
        if idx == self.slot {
            let read = self.reads.replace(self.reads.get() + 1);
            if self.faults.contains(&read) {
                return Err(StorageError::BackendIo { code: 9 });
            }
        }
        self.inner.read_block_into(idx, out)
    }

    fn mark_block(&mut self, idx: u32) -> Result<(), StorageError> {
        self.inner.mark_block(idx)
    }

    fn is_marked(&self, idx: u32) -> Result<bool, StorageError> {
        self.inner.is_marked(idx)
    }

    fn capacity(&self) -> u32 {
        self.inner.capacity()
    }

    fn set_chain_configuration(&mut self, block: &Block) -> Result<(), StorageError> {
        self.inner.set_chain_configuration(block)
    }

    fn load_control_data(&mut self) -> Result<ControlPlaneData, StorageError> {
        self.inner.load_control_data()
    }
}

/// Node `c`'s override-form run block at `seq` on `prev` replaying the
/// chain-config block the position drops (a byte-equal
/// [`chain_config_anchor_block`], DEC-512).
pub(super) fn run_replay_by(c: u32, seq: u32, prev: [u8; 32]) -> Block {
    run_replay_on(c, seq, prev, TEST_H)
}

/// Node `c`'s run replays #24..=#26 above `d` (at [`CONFIG_RUN_P`] on
/// [`config_run_chain`]), each on the previous.
pub(super) fn run_replays_by(c: u32, d: &Block) -> std::vec::Vec<Block> {
    run_replays_on(c, d, TEST_H)
}

/// Opens `bc`'s accumulator on `d` and feeds every member's support up to
/// `r_eff`: the complete package.
pub(super) fn accumulate_package<S: StorageTrait>(bc: &mut Chain16<S>, d: &Block, d_idx: u32) {
    accumulate(bc, d, d_idx, 1);
    let (p, proposer, h) = (d.view().sequence(), d.view().creator(), d.view().hash());
    let (_, r_eff, _) = bc.approval.counts();
    let members: std::vec::Vec<u32> = bc.approval.members().to_vec();
    for &member in &members[1..usize::from(r_eff)] {
        assert_eq!(
            intake(bc, &support_by(member, proposer, p, h)),
            ReceiveSupportOutcome::Accepted
        );
    }
}

/// Node `proposer`'s complete direct run on [`config_run_chain`]: its
/// deviation `d` at [`CONFIG_RUN_P`] on #22, its replays #24..=#26 of the
/// chain-config #8..=#10 ([`run_replays_by`]) and its evidence at #27 (a
/// clean slot that owes nothing), built over them with the whole package.
/// Returns the builder `g` (still at #22), the blocks #0..=#22, `d`, the
/// replays and the evidence.
pub(super) fn config_run_evidence(
    proposer: u32,
) -> (
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
    Block,
    std::vec::Vec<Block>,
    Block,
) {
    config_run_evidence_paid(proposer, false)
}

/// [`config_run_evidence`] on [`config_run_chain_paid`]: `d`, the replays
/// and the evidence carry the reward resolved at their parents.
pub(super) fn config_run_evidence_paid(
    proposer: u32,
    paid: bool,
) -> (
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
    Block,
    std::vec::Vec<Block>,
    Block,
) {
    config_run_evidence_voting(proposer, paid, turn_targets)
}

/// [`config_run_evidence_paid`] on [`config_run_chain_voting`].
pub(super) fn config_run_evidence_voting(
    proposer: u32,
    paid: bool,
    targets: fn(u32) -> std::vec::Vec<u32>,
) -> (
    Chain16<LongStorage>,
    std::vec::Vec<Block>,
    Block,
    std::vec::Vec<Block>,
    Block,
) {
    let top = 1 + (CONFIG_RUN_P - 1) % 4;
    let (g, mut l, blocks) =
        config_run_chain_voting(proposer, long_storage(proposer), top, TEST_H, paid, targets);
    let parent = &blocks[22];
    let template = tx_block(
        CONFIG_RUN_P,
        parent.view().hash(),
        reward_at_head(&g, paid),
        votes_to(CONFIG_RUN_P, proposer, 1, 1),
    );
    let d = deviation_on(&g, &template, proposer);
    assert_eq!(receive(&mut l, &d), ReceiveBlockOutcome::AcceptedSilently);
    let d_idx = l.active_chain_head_idx;
    // `run_replays_by`'s replays, each made on its parent.
    let mut replays: std::vec::Vec<Block> = std::vec::Vec::new();
    let mut prev = d.view().hash();
    for seq in CONFIG_RUN_P + 1..=CONFIG_RUN_P + 3 {
        let mined = reward_at_head(&l, paid);
        let content = chain_config_block_mined(seq, prev, &mut run_config(TEST_H, paid), mined);
        let replay = reheader(&content, proposer, 0, proposer, 0, key_of(proposer));
        assert_eq!(
            receive(&mut l, &replay),
            ReceiveBlockOutcome::AcceptedSilently
        );
        prev = replay.view().hash();
        replays.push(replay);
    }
    accumulate_package(&mut l, &d, d_idx);
    let tip = l.active_chain_head_idx;
    let e = l
        .build_evidence_block(tip)
        .expect("evidence over the replays");
    assert_eq!(e.view().sequence(), CONFIG_RUN_P + 4);
    (g, blocks, d, replays, e)
}

/// [`config_run_chain_on`] whose filler #22 credits node `top` (the top at
/// #22, so `u` of a deviation at [`CONFIG_RUN_P`]); [`config_run_chain`]'s
/// is node #3. Story 7.7's late-node hold: `top` = 4, the creator of #16
/// (`#24 − H`), gains #24's liveness credit inside its own run.
pub(super) fn config_run_chain_crediting<S: StorageTrait>(
    local: u32,
    storage: S,
    top: u32,
) -> (Chain16<LongStorage>, Chain16<S>, std::vec::Vec<Block>) {
    config_run_chain_horizon(local, storage, top, TEST_H)
}

/// The replay position `seq` (on `prev`) owes on a chain grown from
/// [`config_run_chain`] (`chain` indexed by sequence), as [`top_through`]
/// issues it: the chain-config block it drops re-issued, #16 → the
/// canonical balance block (every node: #0's genesis seed and the
/// registrations at #2, DEC-517), which moves every seed, so no later drop
/// in the world owes one; `None` when it owes nothing.
pub(super) fn owed_replay<S: StorageTrait>(
    g: &Chain16<S>,
    chain: &[Block],
    seq: u32,
    prev: [u8; 32],
) -> Option<Block> {
    let dropped = chain[seq.checked_sub(TEST_W)? as usize].view();
    match dropped.sequence() {
        _ if dropped.payload_type() == PAYLOAD_TYPE_CHAIN_CONFIG => {
            Some(chain_config_anchor_block(seq, prev))
        }
        16 => Some(balance_snapshot(g, seq, prev)),
        _ => None,
    }
}

// --- Story 9.2: the run bound on real chain-config drops (`H` = 4) ----------

/// The horizon of [`short_run_chain_on`]: the least legal one on `TEST_W`
/// below `TEST_H` whose clean-slot spacing is still 4
/// (`clean_slot_spacing(4)` = `H` below 6, configuration §6 check 21), so
/// the slots stay `≡ 3 (mod 4)` and the run positions of a deviation at the
/// slot [`CONFIG_RUN_P`] — #24..=#26 owing the chain-config replays of
/// #8..=#10 — fill `p + 1 ..= p + H − 1`, and the evidence's position #27
/// (a slot owing nothing) is `p + H`: the run bound itself.
pub(super) const SHORT_H: u32 = 4;

/// The chain-config block at `seq` on `prev` of a `TEST_W` chain declaring
/// the horizon `h` ([`chain_config_anchor_block`]'s content at `TEST_H`).
pub(super) fn horizon_anchor_block(seq: u32, prev: [u8; 32], h: u32) -> Block {
    chain_config_block_from(seq, prev, &mut window_horizon_config_builder(TEST_W, h))
}

/// The `mining_reward` resolved at `state`'s head for the next block when
/// `paid`, else 0 (the unpaid worlds' literal default).
pub(super) fn reward_at_head<S: StorageTrait>(state: &Chain16<S>, paid: bool) -> u32 {
    if !paid {
        return 0;
    }
    let head = state.active_chain_head_idx;
    let seq = state.blocks.get(head).expect("a head").sequence() + 1;
    state
        .creation_header(head, seq, false)
        .expect("a header")
        .mined_amount
}

/// The configuration of [`config_run_chain_paid`]: the window and the
/// horizon `h`, and when `paid` the chain-info reward program.
pub(super) fn run_config(h: u32, paid: bool) -> ChainConfigPayloadBuilder {
    let mut builder = window_horizon_config_builder(TEST_W, h);
    if paid {
        builder
            .add_bytecode(
                parameter::MINING_REWARD,
                &super::crediting::REWARD_PER_NODE_PROGRAM[..7],
            )
            .ok()
            .expect("the program frames");
    }
    builder
}

/// [`config_run_chain_crediting`] on the horizon `h`: the genesis and the
/// chain-config blocks #8..=#10 and #17 declare `h` ([`horizon_anchor_block`]).
pub(super) fn config_run_chain_horizon<S: StorageTrait>(
    local: u32,
    storage: S,
    top: u32,
    h: u32,
) -> (Chain16<LongStorage>, Chain16<S>, std::vec::Vec<Block>) {
    config_run_chain_paid(local, storage, top, h, false)
}

/// [`config_run_chain_horizon`]; `paid`: the configuration's
/// `mining_reward` is the chain-info program `10 · GETCHAININFO 1` (10 per
/// registered node: 10 at #2, 60 from #3) and every block carries the
/// reward resolved at its parent (Story 9.3 review RD1). Unpaid, the blocks
/// are byte-equal to [`config_run_chain_horizon`]'s.
pub(super) fn config_run_chain_paid<S: StorageTrait>(
    local: u32,
    storage: S,
    top: u32,
    h: u32,
    paid: bool,
) -> (Chain16<LongStorage>, Chain16<S>, std::vec::Vec<Block>) {
    config_run_chain_voting(local, storage, top, h, paid, turn_targets)
}

/// [`config_run_chain_paid`]'s vote targets: nodes #1..=#4 in turn.
pub(super) fn turn_targets(seq: u32) -> std::vec::Vec<u32> {
    std::vec![1 + seq % 4]
}

/// [`config_run_chain_paid`] whose filler at `seq` votes once for each of
/// `targets(seq)` (#22 for `top`), which decides the creators above it
/// (Story 9.7's N27 test).
pub(super) fn config_run_chain_voting<S: StorageTrait>(
    local: u32,
    storage: S,
    top: u32,
    h: u32,
    paid: bool,
    targets: fn(u32) -> std::vec::Vec<u32>,
) -> (Chain16<LongStorage>, Chain16<S>, std::vec::Vec<Block>) {
    let (mut g, mut l, prefix) =
        support_chain_paid(long_storage(0), local, storage, run_config(h, paid), paid);
    let mut blocks: std::vec::Vec<Block> = prefix.into_iter().collect();
    for seq in 6..CONFIG_RUN_P {
        let prev = blocks.last().expect("a block").view().hash();
        let mined = reward_at_head(&g, paid);
        let template = match seq {
            8..=10 | 17 => chain_config_block_mined(seq, prev, &mut run_config(h, paid), mined),
            16 => canonical_balance_mined(&g, seq, prev, mined),
            _ => {
                let targets = if seq == CONFIG_RUN_P - 1 {
                    std::vec![top]
                } else {
                    targets(seq)
                };
                tx_block(seq, prev, mined, |b| {
                    for (salt, target) in (1u64..).zip(targets) {
                        votes_to(seq, target, 1, 1000 * salt + u64::from(seq))(b);
                    }
                })
            }
        };
        let block = by_top(&g, &template);
        assert_eq!(
            receive(&mut g, &block),
            ReceiveBlockOutcome::AcceptedSilently,
            "#{seq}"
        );
        assert_eq!(
            receive(&mut l, &block),
            ReceiveBlockOutcome::AcceptedSilently,
            "#{seq}"
        );
        blocks.push(block);
    }
    assert_eq!(head_of(&l).0, CONFIG_RUN_P - 1);
    assert_eq!(l.verification_horizon(), Some(h));
    (g, l, blocks)
}

/// [`config_run_chain_on`] on the horizon [`SHORT_H`]: a deviation at
/// [`CONFIG_RUN_P`] fills its run `p + 1 ..= p + H − 1` with the replays
/// ([`run_replays_on`] at [`SHORT_H`]) and puts its evidence at `p + H`.
pub(super) fn short_run_chain_on<S: StorageTrait>(
    local: u32,
    storage: S,
) -> (Chain16<LongStorage>, Chain16<S>, std::vec::Vec<Block>) {
    config_run_chain_horizon(local, storage, 1 + (CONFIG_RUN_P - 1) % 4, SHORT_H)
}

/// [`run_replay_by`] on a chain declaring the horizon `h`.
pub(super) fn run_replay_on(c: u32, seq: u32, prev: [u8; 32], h: u32) -> Block {
    reheader(&horizon_anchor_block(seq, prev, h), c, 0, c, 0, key_of(c))
}

/// [`run_replays_by`] on a chain declaring the horizon `h`.
pub(super) fn run_replays_on(c: u32, d: &Block, h: u32) -> std::vec::Vec<Block> {
    let mut replays: std::vec::Vec<Block> = std::vec::Vec::new();
    let mut prev = d.view().hash();
    for seq in CONFIG_RUN_P + 1..=CONFIG_RUN_P + 3 {
        let replay = run_replay_on(c, seq, prev, h);
        prev = replay.view().hash();
        replays.push(replay);
    }
    replays
}

// --- Story 9.3 AC11: the `W + H` window-anchored joiner world -------------

/// The last block of [`joiner_world`]: the top of a `W + H` segment
/// anchored at `CONFIG_RUN_P + 1`, inside node #0's run (its replays and
/// evidence above the anchor, `d` below it).
pub(super) const JOINER_TOP: u32 = CONFIG_RUN_P + TEST_W + TEST_H;

/// Story 9.3 AC11 — the window-anchored joiner world past genesis, built
/// once: node #0's complete run on [`config_run_chain`] (its deviation `d`
/// at #23, the chain-config replays #24..=#26, the evidence `e` at #27, via
/// [`config_run_evidence`]), then every block by the top up to
/// [`JOINER_TOP`], each owed replay real output (#32 drops #16, the
/// canonical balance block: its canonical replay; #33 drops #17, the
/// chain-config replay of block #1's drop). Its history holds node #0's
/// genesis, the registrations at #2, transfers, the chain-config blocks
/// #8..=#10 and their replays. Paid ([`config_run_chain_paid`], Story 9.3
/// review RD1): `mining_reward` is a chain-info program, so every block
/// from #2 carries the reward resolved at its parent (10 at #2, 60 after) —
/// one world for the joiner tests and deferred-work 870. Returns the
/// founder at the top (a genesis-anchored node), the blocks
/// #0..=[`JOINER_TOP`], `d` and `e`.
pub(super) fn joiner_world() -> (Chain16<LongStorage>, std::vec::Vec<Block>, Block, Block) {
    let (_, mut blocks, d, replays, e) = config_run_evidence_paid(0, true);
    let mut founder = peer_on(3, long_storage(3), &blocks);
    for block in core::iter::once(&d).chain(&replays).chain([&e]) {
        assert_eq!(
            receive(&mut founder, block),
            ReceiveBlockOutcome::AcceptedSilently
        );
        blocks.push(
            Block::from_bytes(block.view().serialized_bytes())
                .ok()
                .expect("a block"),
        );
    }
    while (blocks.len() as u32) <= JOINER_TOP {
        let seq = blocks.len() as u32;
        let block = top_extension(&founder, 1 + seq % 4, u64::from(seq));
        assert_eq!(
            receive(&mut founder, &block),
            ReceiveBlockOutcome::AcceptedSilently,
            "#{seq}"
        );
        blocks.push(block);
    }
    assert_eq!(head_of(&founder).0, JOINER_TOP);
    (founder, blocks, d, e)
}

/// A fresh node `node` that acquires `segment` (its lowest block first) as
/// a window-anchored candidate: Tier 1 admission, then the dominant chain's
/// acquisition (the FR3 pass, Ready on success).
pub(super) fn join_over(node: u32, segment: &[Block]) -> Chain16<LongStorage> {
    let mut joiner = local_node(node, long_storage(node));
    for block in segment {
        joiner
            .tier1_admit(&block.view(), &block.view().hash())
            .expect("admitted at Tier 1");
    }
    joiner.drive_dominant_chain_acquisition();
    joiner
}

/// The retained block at `idx`, read past the module's own reader (no note of
/// a corrupt slot); `None` when the slot cannot be read.
fn stored_block<S: StorageTrait>(storage: &S, idx: u32, len: u32) -> Option<Block> {
    let mut buf = [0u8; MAX_BLOCK_SIZE];
    storage.read_block_into(idx, &mut buf).ok()?;
    Block::from_bytes(&buf[..len as usize]).ok()
}

/// What every state-changing call leaves (DEC-594): each stored block index
/// names a held block of its kind (`run_obligation_tip` may name a freed
/// slot; a check of contents skips a slot that cannot be read), each tip has
/// one entry and each entry a
/// tip, and the reference counts equal a full recompute. The fields are
/// architecture §6.4's list.
pub(super) fn consistent<
    C: CryptoTrait,
    S: StorageTrait,
    G: ChainConfigTrait,
    const N: usize,
    const L: u32,
    const B: usize,
    const H: usize,
    const U: usize,
    const MB: usize,
    const ME: usize,
>(
    bc: &Blockchain<C, S, G, N, L, B, H, U, MB, ME>,
) {
    let held = |idx| bc.blocks.get(idx);
    let block = |idx| stored_block(&bc.storage, idx, held(idx)?.len());

    // `chain_heads`
    let tips = bc.tips();
    for (idx, tip) in tips.iter().enumerate() {
        assert_eq!(bc.chain_heads.is_head(idx as u32), *tip, "slot {idx}");
    }
    assert_eq!(
        bc.chain_heads.count(),
        tips.iter().filter(|tip| **tip).count()
    );
    for (head, tail_or_connection) in bc.chain_heads.occupied_heads() {
        assert!(
            held(tail_or_connection).is_some(),
            "the tail or connection point of head {head}"
        );
    }
    let mut recomputed = bc.blocks.clone();
    ChainHeadsTable::<H>::recompute_head_ref_counts(&mut recomputed);
    assert!(recomputed == bc.blocks, "reference counts");

    // `parent_ref`
    for idx in 0..B as u32 {
        let Some(entry) = held(idx).filter(|entry| entry.parent_ref() != NONE_REF) else {
            continue;
        };
        let parent = held(entry.parent_ref()).expect("a held parent");
        assert_eq!(parent.sequence() + 1, entry.sequence(), "slot {idx}");
        if let Some(child) = block(idx) {
            assert_eq!(child.view().previous_hash(), parent.hash(), "slot {idx}");
        }
    }

    // `active_chain_head_idx`, `snake_chain_tail_idx`
    let (head, tail) = (held(bc.active_chain_head_idx), bc.snake_chain_tail_idx);
    if bc.is_ready() {
        let (head, tail) = (head.expect("a held head"), held(tail).expect("a held tail"));
        assert!(head.is_on_active_chain() && tail.is_on_active_chain());
        assert!(tail.sequence() <= head.sequence());
    } else {
        assert!(head.is_some() || bc.active_chain_head_idx == NONE_REF);
        assert_eq!(tail, NONE_REF);
    }

    // The seed sources: in Ready blocks of the active chain, elsewhere none.
    let sources = (0..N as u32).filter_map(|node| bc.node_info.seed_source_of(node));
    if !bc.is_ready() {
        assert_eq!(sources.count(), 0);
    } else {
        assert!(sources.clone().any(|source| source != SEED_SOURCE_RELEASED));
        for source in sources {
            assert!(
                source == SEED_SOURCE_RELEASED
                    || held(source).is_some_and(|entry| entry.is_on_active_chain()),
                "seed source {source}"
            );
        }
    }

    // `tentative_config_block_idx`: none once the configuration is locked.
    if bc.tentative_config_block_idx != NONE_REF {
        assert!(!bc.chain_config.is_durable_locked());
        assert_eq!(
            held(bc.tentative_config_block_idx).map(|entry| entry.payload_type()),
            Some(PAYLOAD_TYPE_CHAIN_CONFIG),
            "the tentative configuration's block"
        );
    }

    // `run_obligation_tip`: a freed slot, or a block of the local node.
    if let Some(tip) = block(bc.run_obligation_tip) {
        assert_eq!(tip.view().creator(), bc.local_node_id, "the run's own tip");
    }

    assert_eq!(
        bc.slot_faults.corrupt.get(),
        NONE_REF,
        "released by the call"
    );
}
