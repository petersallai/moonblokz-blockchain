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

use moonblokz_chain_types::{BlockView, calculate_hash};

use crate::blocks::BlockEntry;
use crate::lifecycle::LifecyclePhase;
use crate::why::Explain;

/// Whether records are written: for a loop that does nothing else.
pub(crate) const ON: bool = cfg!(feature = "logging");

/// `record!(level, "name key={}", value)` — one record. With logging off the
/// arguments are type-checked and never evaluated.
/// `record!(repeats => Level, …)` writes at `debug` when `repeats` holds.
#[cfg(feature = "logging")]
macro_rules! record {
    ($repeats:expr => $level:ident, $($arg:tt)+) => {
        ::log::log!(
            if $repeats { ::log::Level::Debug } else { ::log::Level::$level },
            $($arg)+
        )
    };
    ($level:ident, $($arg:tt)+) => { ::log::$level!($($arg)+) };
}
#[cfg(not(feature = "logging"))]
macro_rules! record {
    ($repeats:expr => $level:ident, $($arg:tt)+) => {
        if false {
            let _ = $repeats;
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

/// The digest of a configuration's content.
#[inline(always)]
pub(crate) fn digest(content: Option<&[u8]>) -> Note<OrNone<Hex<32>>> {
    Note::new(|| OrNone(content.map(|content| Hex(calculate_hash(content)))))
}

/// The last fault written, so that a repeating one is written when it changes
/// (DEC-645). With logging off it has no size.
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

/// The fault of this node that ended the last full check. While the next
/// checks end in the same one, their records are `debug!` (DEC-650): every
/// received block can start a check.
pub(crate) struct CheckFault(Note<CheckState>);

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
