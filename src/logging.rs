//! The module's log records (FR64). The one place outside the tests that knows
//! the `logging` feature (DEC-634); records go through the `log` crate
//! (DEC-625).
//!
//! A record is a constant name and `key=value` fields in a fixed order. It
//! names a block by sequence and whole hash (DEC-635), and contains neither
//! the node's own identifier, which the logger writes (DEC-626), nor a secret,
//! nor received text. Its arguments never read the storage and never draw a
//! random number: a read notes a corrupt slot, so the module would behave
//! differently with logging on.

use core::fmt;
#[cfg(not(feature = "logging"))]
use core::marker::PhantomData;

use moonblokz_chain_types::{
    BlockView, PAYLOAD_TYPE_APPROVAL, PAYLOAD_TYPE_BALANCE, PAYLOAD_TYPE_CHAIN_CONFIG,
    PAYLOAD_TYPE_TWIN_FACT, TransactionView, TwinFactView, calculate_hash,
};

use crate::blocks::BlockEntry;
use crate::lifecycle::LifecyclePhase;
use crate::why::Explain;

/// Whether records are written: for a loop that does nothing else.
pub(crate) const ON: bool = cfg!(feature = "logging");

/// `record!(level, "name key={}", value)` — one record. With logging off the
/// arguments are type-checked and never evaluated.
/// `record!(repeats => Level, …)` writes at `debug` when `repeats` holds,
/// `record!(holds => One / Other, …)` at one of two levels.
#[cfg(feature = "logging")]
macro_rules! record {
    ($repeats:expr => $level:ident, $($arg:tt)+) => {
        record!($repeats => Debug / $level, $($arg)+)
    };
    ($holds:expr => $level:ident / $other:ident, $($arg:tt)+) => {
        ::log::log!(
            if $holds { ::log::Level::$level } else { ::log::Level::$other },
            $($arg)+
        )
    };
    ($level:ident, $($arg:tt)+) => { ::log::$level!($($arg)+) };
}
#[cfg(not(feature = "logging"))]
macro_rules! record {
    ($holds:expr => $level:ident $(/ $other:ident)?, $($arg:tt)+) => {
        if false {
            let _ = $holds;
            let _ = ::core::format_args!($($arg)+);
        }
    };
    ($level:ident, $($arg:tt)+) => {
        if false {
            let _ = ::core::format_args!($($arg)+);
        }
    };
}
pub(crate) use record;

/// A value carried only for a record. With logging off it has no size and its
/// closure never runs.
#[derive(Clone, Copy)]
pub(crate) struct Note<T>(
    #[cfg(feature = "logging")] T,
    #[cfg(not(feature = "logging"))] PhantomData<T>,
);

#[cfg(not(feature = "logging"))]
const _: () = assert!(size_of::<Note<[u8; 32]>>() == 0);

impl<T> Note<T> {
    #[cfg(feature = "logging")]
    #[inline(always)]
    pub(crate) fn new(value: impl FnOnce() -> T) -> Self {
        Self(value())
    }

    /// The value, `None` with logging off.
    #[cfg(feature = "logging")]
    pub(crate) fn get(self) -> Option<T> {
        Some(self.0)
    }

    #[cfg(not(feature = "logging"))]
    pub(crate) fn get(self) -> Option<T> {
        None
    }

    #[cfg(feature = "logging")]
    pub(crate) fn value(&self) -> Option<&T> {
        Some(&self.0)
    }

    #[cfg(not(feature = "logging"))]
    pub(crate) fn value(&self) -> Option<&T> {
        None
    }

    #[cfg(feature = "logging")]
    fn value_mut(&mut self) -> Option<&mut T> {
        Some(&mut self.0)
    }

    #[cfg(not(feature = "logging"))]
    fn value_mut(&mut self) -> Option<&mut T> {
        None
    }

    #[cfg(not(feature = "logging"))]
    #[inline(always)]
    pub(crate) fn new(_value: impl FnOnce() -> T) -> Self {
        Self(PhantomData)
    }
}

#[cfg(test)]
impl<T: PartialEq> PartialEq for Note<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value() == other.value()
    }
}

#[cfg(test)]
impl<T> fmt::Debug for Note<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Note")
    }
}

impl<T: fmt::Display> fmt::Display for Note<T> {
    #[cfg(feature = "logging")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }

    #[cfg(not(feature = "logging"))]
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Ok(())
    }
}

/// Why something happened, in one word; `<word>:<code>` where the error carries
/// a number, `<group>:<word>` where a rule stands behind the cause.
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct Why {
    group: Option<&'static str>,
    word: &'static str,
    code: Option<u16>,
}

pub(crate) type Cause = Note<Why>;

/// A constant word.
#[inline(always)]
pub(crate) fn word(word: &'static str) -> Note<&'static str> {
    Note::new(|| word)
}

#[inline(always)]
pub(crate) fn cause(word: &'static str) -> Cause {
    Note::new(|| Why {
        group: None,
        word,
        code: None,
    })
}

/// The cause a typed error names (DEC-644).
#[inline(always)]
pub(crate) fn why(error: &impl Explain) -> Cause {
    Note::new(|| Why {
        group: None,
        word: error.word(),
        code: error.code(),
    })
}

/// A cause of the kind `group`, and the rule behind it.
#[inline(always)]
pub(crate) fn because(group: &'static str, error: &impl Explain) -> Cause {
    Note::new(|| Why {
        group: Some(group),
        word: error.word(),
        code: error.code(),
    })
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(group) = self.group {
            write!(f, "{group}:")?;
        }
        f.write_str(self.word)?;
        match self.code {
            Some(code) => write!(f, ":{code}"),
            None => Ok(()),
        }
    }
}

/// The phase's word.
pub(crate) fn phase(phase: &LifecyclePhase) -> Note<&'static str> {
    Note::new(|| match phase {
        LifecyclePhase::Collecting => "collecting",
        LifecyclePhase::Processing => "processing",
        LifecyclePhase::Ready => "ready",
    })
}

/// Bytes in hexadecimal, whole.
#[derive(Clone, Copy)]
pub(crate) struct Hex<const N: usize>(pub(crate) [u8; N]);

impl<const N: usize> fmt::Display for Hex<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// A block's name, `<sequence>:<hash>`, or `none` (DEC-639).
#[derive(Clone, Copy)]
pub(crate) struct Name(Option<(u32, [u8; 32])>);

#[inline(always)]
pub(crate) fn name<const N: usize>(entry: Option<&BlockEntry<N>>) -> Note<Name> {
    Note::new(|| Name(entry.map(|entry| (entry.sequence(), *entry.hash()))))
}

/// The name of a block that is not in the table.
#[inline(always)]
pub(crate) fn name_of(sequence: u32, hash: &[u8; 32]) -> Note<Name> {
    Note::new(|| Name(Some((sequence, *hash))))
}

/// No block: `none`.
#[inline(always)]
pub(crate) fn no_name() -> Note<Name> {
    Note::new(|| Name(None))
}

/// The name of the block `view` reads.
#[inline(always)]
pub(crate) fn name_in(view: &BlockView<'_>) -> Note<Name> {
    Note::new(|| Name(Some((view.sequence(), view.hash()))))
}

/// A transaction's name, its whole hash.
#[inline(always)]
pub(crate) fn tx_name(tx: &TransactionView<'_>) -> Note<Hex<32>> {
    Note::new(|| Hex(tx.hash()))
}

/// Record 27: the entry `tx` left the mempool, came back or changed its state.
#[inline(always)]
pub(crate) fn tx_state(
    tx: Note<Hex<32>>,
    change: &'static str,
    cause: impl fmt::Display,
    block: Note<Name>,
) {
    record!(
        debug,
        "tx-state tx={tx} change={change} cause={cause} block={block}"
    );
}

/// [`tx_state`] inside a predicate of the mempool, which is asked once for
/// each entry: gives `hit` back, and writes when it holds.
#[inline(always)]
pub(crate) fn changed(
    hit: bool,
    entry: &TransactionView<'_>,
    change: &'static str,
    cause: impl fmt::Display,
    block: Note<Name>,
) -> bool {
    if hit {
        tx_state(tx_name(entry), change, cause, block);
    }
    hit
}

/// Record 33: a trial starts. What it does to the state is undone.
#[inline(always)]
pub(crate) fn trial(reason: &'static str, of: impl fmt::Display) {
    record!(trace, "trial reason={reason} of={of}");
}

/// Record 33: the trial's end, on every way out.
#[inline(always)]
pub(crate) fn trial_end(
    reason: &'static str,
    of: impl fmt::Display,
    verdict: &'static str,
    cause: impl fmt::Display,
) {
    record!(
        trace,
        "trial-end reason={reason} of={of} verdict={verdict} cause={cause}"
    );
}

/// The kind of a created block, by its payload.
#[inline(always)]
pub(crate) fn kind(payload_type: u8) -> Note<&'static str> {
    Note::new(|| match payload_type {
        PAYLOAD_TYPE_BALANCE => "balance",
        PAYLOAD_TYPE_CHAIN_CONFIG => "chain-config",
        PAYLOAD_TYPE_APPROVAL => "approval",
        PAYLOAD_TYPE_TWIN_FACT => "twin-fact",
        _ => "ordinary",
    })
}

/// The digest of a configuration's content.
#[inline(always)]
pub(crate) fn digest(content: Option<&[u8]>) -> Note<OrNone<Hex<32>>> {
    Note::new(|| OrNone(content.map(|content| Hex(calculate_hash(content)))))
}

/// The last fault written, so that a repeating one is written when it changes
/// (DEC-645). With logging off it has no size.
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct Told<T: Copy + PartialEq>(Note<core::cell::Cell<Option<T>>>);

impl<T: Copy + PartialEq> Told<T> {
    pub(crate) fn new() -> Self {
        Self(Note::new(|| core::cell::Cell::new(None)))
    }

    /// Whether `fault` is another one than the last; remembers it.
    pub(crate) fn changes_to(&self, fault: T) -> bool {
        self.0
            .value()
            .is_some_and(|told| told.replace(Some(fault)) != Some(fault))
    }

    #[inline(always)]
    pub(crate) fn forget(&self) {
        if let Some(told) = self.0.value() {
            told.set(None);
        }
    }
}

#[cfg(not(feature = "logging"))]
const _: () = assert!(size_of::<Told<(u32, u32)>>() == 0);

/// The last things told, for an event that every scan meets again.
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct Seen(Note<core::cell::Cell<([u32; 8], usize)>>);

impl Seen {
    pub(crate) fn new() -> Self {
        Self(Note::new(|| core::cell::Cell::new(([0; 8], 0))))
    }

    /// Whether `key` is not among them; remembers it in the oldest one's place.
    pub(crate) fn is_new(&self, key: u32) -> bool {
        self.0.value().is_some_and(|seen| {
            let (mut keys, next) = seen.get();
            let new = !keys.contains(&key);
            if new {
                keys[next] = key;
                seen.set((keys, (next + 1) % keys.len()));
            }
            new
        })
    }
}

/// The fault of this node that ended the last full check. While the next
/// checks end in the same one, their records are `debug!` (DEC-650): every
/// received block can start a check.
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct CheckFault(Note<CheckState>);

#[cfg_attr(test, derive(PartialEq))]
struct CheckState {
    last: Option<Why>,
    repeats: bool,
}

impl CheckFault {
    pub(crate) fn new() -> Self {
        Self(Note::new(|| CheckState {
            last: None,
            repeats: false,
        }))
    }

    /// Whether the check's records now repeat the last one's.
    pub(crate) fn repeats(&self) -> bool {
        self.0.value().is_some_and(|state| state.repeats)
    }

    /// A check starts: it repeats the last one until it ends otherwise.
    #[inline(always)]
    pub(crate) fn begin(&mut self) {
        if let Some(state) = self.0.value_mut() {
            state.repeats = state.last.is_some();
        }
    }

    #[inline(always)]
    pub(crate) fn fail(&mut self, cause: Cause) {
        if let Some(state) = self.0.value_mut() {
            state.repeats = state.last == cause.get();
            state.last = cause.get();
        }
    }

    /// The check found the chain valid or invalid.
    #[inline(always)]
    pub(crate) fn settle(&mut self) {
        *self = Self::new();
    }
}

/// A value that may be missing: `none`.
pub(crate) struct OrNone<T>(pub(crate) Option<T>);

impl<T: fmt::Display> fmt::Display for OrNone<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(value) => value.fmt(f),
            None => f.write_str("none"),
        }
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some((sequence, hash)) => write!(f, "{sequence}:{}", Hex(*hash)),
            None => f.write_str("none"),
        }
    }
}

/// What record 7 says of a block that only its bytes hold.
pub(crate) struct HeadFacts {
    creator: u32,
    kind: u8,
    transactions: u16,
    /// What the block consumes: the creator's votes with this block's interest
    /// (DEC-640).
    votes: u64,
    /// UTXO outputs the block spends and adds.
    spent: u16,
    added: u16,
    /// A twin fact block's equivocator and its votes before.
    pub(crate) fact: Option<(u32, u32)>,
}

#[inline(always)]
pub(crate) fn head_facts(view: &BlockView<'_>) -> Note<HeadFacts> {
    Note::new(|| {
        let mut facts = HeadFacts {
            creator: view.creator(),
            kind: view.payload_type(),
            transactions: 0,
            votes: view.consumed_votes().into(),
            spent: 0,
            added: 0,
            fact: (view.payload_type() == PAYLOAD_TYPE_TWIN_FACT)
                .then(|| TwinFactView::from_payload(view.payload()))
                .flatten()
                .map(|fact| (fact.creator(), fact.snapshot())),
        };
        for tx in view.transactions().iter().flat_map(|list| list.iter()) {
            facts.transactions += 1;
            if let Some(tx) = tx.as_complex() {
                facts.spent += tx.inputs().filter(|i| i.as_utxo().is_some()).count() as u16;
                facts.added += tx.outputs().filter(|o| o.as_utxo().is_some()).count() as u16;
            }
        }
        facts
    })
}

impl fmt::Display for HeadFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "creator={} kind={} txs={} votes={} spent={} added={}",
            self.creator, self.kind, self.transactions, self.votes, self.spent, self.added
        )
    }
}
