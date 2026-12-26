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

use moonblokz_chain_types::BlockView;

use crate::blocks::BlockEntry;
use crate::lifecycle::LifecyclePhase;

/// Whether records are written: for a loop that does nothing else.
pub(crate) const ON: bool = cfg!(feature = "logging");

/// `record!(level, "name key={}", value)` — one record. With logging off the
/// arguments are type-checked and never evaluated.
#[cfg(feature = "logging")]
macro_rules! record {
    ($level:ident, $($arg:tt)+) => { ::log::$level!($($arg)+) };
}
#[cfg(not(feature = "logging"))]
macro_rules! record {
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

    #[cfg(not(feature = "logging"))]
    #[inline(always)]
    pub(crate) fn new(_value: impl FnOnce() -> T) -> Self {
        Self(PhantomData)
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

/// Why something happened, in one word.
pub(crate) type Cause = Note<&'static str>;

#[inline(always)]
pub(crate) fn cause(word: &'static str) -> Cause {
    Note::new(|| word)
}

/// The phase's word.
pub(crate) fn phase(phase: &LifecyclePhase) -> Note<&'static str> {
    Note::new(|| match phase {
        LifecyclePhase::Collecting => "collecting",
        LifecyclePhase::Processing => "processing",
        LifecyclePhase::Ready => "ready",
    })
}

struct Hex([u8; 32]);

impl fmt::Display for Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// A block's name, `<sequence>:<hash>`, or `none` (DEC-639).
pub(crate) struct Name(Option<(u32, Hex)>);

#[inline(always)]
pub(crate) fn name<const N: usize>(entry: Option<&BlockEntry<N>>) -> Note<Name> {
    Note::new(|| Name(entry.map(|entry| (entry.sequence(), Hex(*entry.hash())))))
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some((sequence, hash)) => write!(f, "{sequence}:{hash}"),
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
