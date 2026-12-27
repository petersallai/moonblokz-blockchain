//! The words of the log for the module's typed errors (FR64, DEC-644).
//!
//! Every word comes from a match without a catch-all arm, so a new variant
//! does not compile without one. An error that carries another has the inner
//! one's word: the innermost cause says the most.

use moonblokz_configuration::ChainConfigError;
use moonblokz_storage::StorageError;
use moonblokz_vote::VoteEngineError;

use crate::api::{
    AdmitError, ApprovalEnd, CreationError, CreationFault, GateClosed, LockFailure, NotAnswered,
    NotOpened, ProcessingError, SaveFailure, SupportRefusal, SupportTaken, TxCause,
    ValidationReason, Withheld,
};
use crate::reconciliation::SwitchRefusal;
use crate::staged_validation::Tier1Failure;

/// An error a record can name.
pub(crate) trait Explain {
    fn word(&self) -> &'static str;

    /// The number the error carries: a storage backend's code, or the
    /// configuration parameter that was refused.
    fn code(&self) -> Option<u16> {
        None
    }
}

impl Explain for ValidationReason {
    fn word(&self) -> &'static str {
        match self {
            Self::BlockTooLarge => "block-too-large",
            Self::MalformedPayload => "malformed-payload",
            Self::PreviousHashMismatch => "previous-hash-mismatch",
            Self::CreatorSignatureInvalid => "creator-signature-invalid",
            Self::VoteHeaderMismatch => "vote-header-mismatch",
            Self::TransactionSignatureInvalid => "transaction-signature-invalid",
            Self::InputSignatureInvalid => "input-signature-invalid",
            Self::UtxoSignatureInvalid => "utxo-signature-invalid",
            Self::InsufficientBalance => "insufficient-balance",
            Self::RegistrationWatermark => "registration-watermark",
            Self::VoteTargetUnknown => "vote-target-unknown",
            Self::NodeIdOutOfRange => "node-id-out-of-range",
            Self::NodeCountExceeded => "node-count-exceeded",
            Self::UtxoUnresolvable => "utxo-unresolvable",
            Self::UtxoUnavailable => "utxo-unavailable",
            Self::TooManyUtxoOutputs => "too-many-utxo-outputs",
            Self::ChainConfigMismatch => "chain-config-mismatch",
            Self::MissingChainConfigBlock => "missing-chain-config-block",
            Self::BalanceMaxNodeIdMismatch => "balance-max-node-id-mismatch",
            Self::UnseededActor => "unseeded-actor",
            Self::DuplicatePublicKey => "duplicate-public-key",
            Self::UtxoAmountMismatch => "utxo-amount-mismatch",
            Self::ValueOverflow => "value-overflow",
            Self::BalanceOverflow => "balance-overflow",
            Self::BalanceSnapshotMismatch => "balance-snapshot-mismatch",
            Self::TailDropUnpreserved => "tail-drop-unpreserved",
            Self::CarryForwardUnowed => "carry-forward-unowed",
            Self::CarryForwardMismatch => "carry-forward-mismatch",
            Self::BalanceNotCanonical => "balance-not-canonical",
            Self::SegmentUncovered => "segment-uncovered",
            Self::RunCreator => "run-creator",
            Self::RunContent => "run-content",
            Self::RunHeader => "run-header",
            Self::EvidencePlacement => "evidence-placement",
            Self::RunBound => "run-bound",
            Self::SlotNotClean => "slot-not-clean",
            Self::CreatorNotTop => "creator-not-top",
            Self::EvidenceSubgroup => "evidence-subgroup",
            Self::EvidenceVoteSum => "evidence-vote-sum",
            Self::EvidenceLateList => "evidence-late-list",
            Self::EvidenceAggregate => "evidence-aggregate",
            Self::TwinFactProof => "twin-fact-proof",
            Self::TwinFactWindow => "twin-fact-window",
            Self::TwinFactSnapshot => "twin-fact-snapshot",
            Self::MinedAmountMismatch => "mined-amount-mismatch",
            Self::AnchorBelowWindow => "anchor-below-window",
            Self::FeeOutOfPolicy => "fee-out-of-policy",
            Self::RegistrationPriceMismatch => "registration-price-mismatch",
            Self::NodeZeroSelfVote => "node-zero-self-vote",
            Self::DuplicateTransaction => "duplicate-transaction",
        }
    }
}

impl Explain for VoteEngineError {
    fn word(&self) -> &'static str {
        match self {
            Self::AccumulatedVoteOverflow => "accumulated-vote-overflow",
            Self::AccumulatedVoteUnderflow => "accumulated-vote-underflow",
            Self::UnreachableInterestState => "unreachable-interest-state",
            Self::HoldCountOutOfRange => "hold-count-out-of-range",
            Self::NotParameterized => "not-parameterized",
        }
    }
}

impl Explain for ChainConfigError {
    fn word(&self) -> &'static str {
        match self {
            Self::MalformedContent => "malformed-content",
            Self::UnknownParameter(_) => "unknown-parameter",
            Self::ValueWidthMismatch(_) => "value-width-mismatch",
            Self::BytecodeNotPermitted(_) => "bytecode-not-permitted",
            Self::BoundViolation(_) => "bound-violation",
            Self::DurableLocked => "durable-locked",
            Self::NotLoaded => "not-loaded",
        }
    }

    fn code(&self) -> Option<u16> {
        match self {
            Self::UnknownParameter(key)
            | Self::ValueWidthMismatch(key)
            | Self::BytecodeNotPermitted(key)
            | Self::BoundViolation(key) => Some(u16::from(*key)),
            Self::MalformedContent | Self::DurableLocked | Self::NotLoaded => None,
        }
    }
}

impl Explain for StorageError {
    fn word(&self) -> &'static str {
        match self {
            Self::InvalidIndex => "invalid-index",
            Self::BlockAbsent => "block-absent",
            Self::IntegrityFailure => "integrity-failure",
            Self::ControlPlaneUninitialized => "control-plane-uninitialized",
            Self::ChainConfigurationAlreadySet => "chain-configuration-already-set",
            Self::ControlPlaneCorrupted => "control-plane-corrupted",
            Self::ControlPlaneIncompatible => "control-plane-incompatible",
            Self::InvalidConfiguration => "invalid-configuration",
            Self::BackendIo { .. } => "backend-io",
        }
    }

    fn code(&self) -> Option<u16> {
        match self {
            Self::BackendIo { code } => Some(*code),
            _ => None,
        }
    }
}

impl Explain for ProcessingError {
    fn word(&self) -> &'static str {
        match self {
            Self::MarkOverflow => "mark-overflow",
            Self::MissingBlock => "missing-block",
            Self::MissingSeedKey => "missing-seed-key",
            Self::StorageRead => "storage-read",
            Self::VoteFault => "vote-fault",
            Self::UndoMismatch => "undo-mismatch",
            Self::Vote(err) => err.word(),
            Self::Invalid { reason, .. } => reason.word(),
            Self::CurrencyOutOfRange => "currency-out-of-range",
        }
    }
}

impl Explain for Tier1Failure {
    fn word(&self) -> &'static str {
        match self {
            Self::UnsupportedVersion => "unsupported-version",
            Self::UnknownPayloadType => "unknown-payload-type",
            Self::MalformedPayload => "malformed-payload",
            Self::BlockTooLarge => "block-too-large",
            Self::SequenceCeiling => "sequence-ceiling",
            Self::RegistrationComplexMutualExclusion => "registration-complex-mutual-exclusion",
            Self::AnchorSequenceNotBeforeBlock => "anchor-sequence-not-before-block",
            Self::AnchorBelowWindow => "anchor-below-window",
            Self::AmountOverflow => "amount-overflow",
            Self::ComplexWithoutOutput => "complex-without-output",
            Self::CarryForwardMalformed => "carry-forward-malformed",
            Self::UtxoInputNotBeforeBlock => "utxo-input-not-before-block",
            Self::VoteHeaderForm => "vote-header-form",
            Self::CreatorSignatureInvalid => "creator-signature-invalid",
            Self::SelfVote => "self-vote",
            Self::InputsLessThanOutputs => "inputs-less-than-outputs",
            Self::DuplicateUtxoInput => "duplicate-utxo-input",
            Self::TooManyUtxoOutputs => "too-many-utxo-outputs",
            Self::InvalidNewKeySignature => "invalid-new-key-signature",
            Self::NodeZeroRegistrationKeyMismatch => "node-zero-registration-key-mismatch",
            Self::NodeZeroBalanceKeyMismatch => "node-zero-balance-key-mismatch",
            Self::ChainConfigContentSignatureInvalid => "chain-config-content-signature-invalid",
            Self::ChainConfigContentRejected(err) => err.word(),
            Self::DuplicateGenesis => "duplicate-genesis",
            Self::GenesisShape => "genesis-shape",
            Self::DeviationRun(reason) => reason.word(),
        }
    }

    fn code(&self) -> Option<u16> {
        match self {
            Self::ChainConfigContentRejected(err) => err.code(),
            _ => None,
        }
    }
}

impl Explain for SaveFailure {
    fn word(&self) -> &'static str {
        match self {
            Self::Unparsable => "unparsable",
            Self::Storage(err) => err.word(),
        }
    }

    fn code(&self) -> Option<u16> {
        match self {
            Self::Unparsable => None,
            Self::Storage(err) => err.code(),
        }
    }
}

impl Explain for AdmitError {
    fn word(&self) -> &'static str {
        match self {
            Self::Rejected(failure) => failure.word(),
            Self::TableFull => "no-room",
            Self::InvalidExtension(err) => err.word(),
            Self::StorageSaveFailed(failure) => failure.word(),
        }
    }

    fn code(&self) -> Option<u16> {
        match self {
            Self::Rejected(failure) => failure.code(),
            Self::StorageSaveFailed(failure) => failure.code(),
            Self::TableFull | Self::InvalidExtension(_) => None,
        }
    }
}

impl Explain for LockFailure {
    fn word(&self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::Unparsable => "unparsable",
            Self::Differs => "differs",
            Self::Storage(err) => err.word(),
            Self::Refused(err) => err.word(),
        }
    }

    fn code(&self) -> Option<u16> {
        match self {
            Self::Storage(err) => err.code(),
            Self::Refused(err) => err.code(),
            Self::Unreadable | Self::Unparsable | Self::Differs => None,
        }
    }
}

impl Explain for SwitchRefusal {
    fn word(&self) -> &'static str {
        match self {
            Self::OutOfBound => "out-of-bound",
            Self::HistoryMissing => "history-missing",
            Self::Local => "local",
        }
    }
}

impl Explain for GateClosed {
    fn word(&self) -> &'static str {
        match self {
            Self::NotReady => "not-ready",
            Self::ObligationUnknown => "obligation-unknown",
            Self::OpenRun => "open-run",
            Self::SequenceCeiling => "sequence-ceiling",
            Self::KeyNotRegistered => "key-not-registered",
            Self::OwnChild => "own-child",
        }
    }
}

/// The step at which a creation failed; its cause is [`CreationError::cause`].
impl Explain for CreationError {
    fn word(&self) -> &'static str {
        match self {
            Self::Header(_) => "header",
            Self::CarryForward(_) => "carry-forward",
            Self::Build(_) => "build",
            Self::Project(_) => "project",
            Self::Sign => "sign",
            Self::Admit(_) => "admit",
            Self::NotHead(_) => "not-head",
            Self::Restore => "restore",
        }
    }
}

impl Explain for CreationFault {
    fn word(&self) -> &'static str {
        match self {
            Self::MissingBlock => "missing-block",
            Self::Unreadable => "unreadable",
            Self::NoConfiguration => "no-configuration",
            Self::SequenceCeiling => "sequence-ceiling",
            Self::NoTop => "no-top",
            Self::Vote(err) => err.word(),
            Self::WrongKind => "wrong-kind",
            Self::FeeDeclined => "fee-declined",
            Self::NothingOwed => "nothing-owed",
            Self::CreditOverflow => "credit-overflow",
            Self::MissingKey => "missing-key",
            Self::NoRoom => "no-room",
            Self::Content => "content",
            Self::Step(err) => err.word(),
            Self::TwinUnjudged => "twin-unjudged",
            Self::NotDue => "not-due",
            Self::Aggregate => "aggregate",
            Self::Rewind => "rewind",
            Self::CreatorNotTop => "creator-not-top",
            Self::VoteSum => "vote-sum",
        }
    }
}

impl Explain for NotOpened {
    fn word(&self) -> &'static str {
        match self {
            Self::NotReady => "not-ready",
            Self::ActiveSetOff => "active-set-off",
            Self::NoConfiguration => "no-configuration",
            Self::MissingBlock => "missing-block",
            Self::Unreadable => "unreadable",
            Self::ParentNotActive => "parent-not-active",
            Self::RunBound => "run-bound",
            Self::BelowFloor => "below-floor",
            Self::NoDeviation => "no-deviation",
            Self::OtherBlockActive => "other-block-active",
            Self::NoSubgroup => "no-subgroup",
        }
    }
}

impl Explain for ApprovalEnd {
    fn word(&self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::NotReady => "not-ready",
            Self::RunBound => "run-bound",
            Self::BlockDeleted => "block-deleted",
            Self::ParentNotActive => "parent-not-active",
            Self::BelowFloor => "below-floor",
            Self::OwnEvidence => "own-evidence",
            Self::OtherEvidence => "other-evidence",
            Self::RegularBlock => "regular-block",
        }
    }
}

impl Explain for Withheld {
    fn word(&self) -> &'static str {
        match self {
            Self::NotReady => "not-ready",
            Self::ActiveSetOff => "active-set-off",
            Self::MissingBlock => "missing-block",
            Self::Unreadable => "unreadable",
            Self::BelowFloor => "below-floor",
            Self::OtherSupported => "other-supported",
            Self::Unverified => "unverified",
            Self::ParentNotActive => "parent-not-active",
            Self::NotAdmitted => "not-admitted",
            Self::Restore => "restore",
            Self::NotConnected => "not-connected",
            Self::ReplayMismatch => "replay-mismatch",
            Self::OtherBlockActive => "other-block-active",
            Self::NoDeviation => "no-deviation",
            Self::EvidenceHeld => "evidence-held",
            Self::RegularBlock => "regular-block",
            Self::NotMember => "not-member",
            Self::RingFull => "ring-full",
        }
    }
}

impl Explain for SupportTaken {
    fn word(&self) -> &'static str {
        match self {
            Self::Counted => "counted",
            Self::Verified => "verified",
            Self::Unverified => "unverified",
            Self::ApprovalOver => "approval-over",
            Self::HeldAlready => "held-already",
            Self::Surplus => "surplus",
            Self::MissingKey => "missing-key",
        }
    }
}

impl Explain for SupportRefusal {
    fn word(&self) -> &'static str {
        match self {
            Self::RestartRefused => "restart-refused",
            Self::Duplicate => "duplicate",
            Self::UnknownNode => "unknown-node",
            Self::EvidenceHeld => "evidence-held",
            Self::WrongProposer => "wrong-proposer",
            Self::RegularBlock => "regular-block",
            Self::NotMember => "not-member",
            Self::SignatureInvalid => "signature-invalid",
        }
    }
}

impl Explain for TxCause {
    fn word(&self) -> &'static str {
        match self {
            Self::NotReady => "not-ready",
            Self::MissingHead => "missing-head",
            Self::SequenceCeiling => "sequence-ceiling",
            Self::TooLarge => "too-large",
            Self::CarryForward => "carry-forward",
            Self::BeyondHorizon => "beyond-horizon",
            Self::Rule(err) => err.word(),
            Self::TooManyOutputs => "too-many-outputs",
            Self::HeldAlready => "held-already",
            Self::OnChain => "on-chain",
            Self::ScanUnread => "scan-unread",
            Self::FutureReference => "future-reference",
            Self::Step(err) => err.word(),
            Self::NoRoom => "no-room",
        }
    }
}

impl Explain for NotAnswered {
    fn word(&self) -> &'static str {
        match self {
            Self::NotReady => "not-ready",
            Self::TooSoon => "too-soon",
            Self::NoConfiguration => "no-configuration",
            Self::NoNextBlock => "no-next-block",
            Self::NothingToSend => "nothing-to-send",
        }
    }
}

/// Test comparison and output through the words: the errors of the storage and
/// the configuration crates have neither trait.
#[cfg(test)]
macro_rules! shown_by_word {
    ($($error:ty),+) => {$(
        impl PartialEq for $error {
            fn eq(&self, other: &Self) -> bool {
                core::mem::discriminant(self) == core::mem::discriminant(other)
                    && self.word() == other.word()
                    && self.code() == other.code()
            }
        }
        impl core::fmt::Debug for $error {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}{:?}", self.word(), self.code())
            }
        }
    )+};
}
#[cfg(test)]
shown_by_word!(AdmitError, LockFailure, SaveFailure, Tier1Failure);

#[cfg(test)]
mod tests {
    /// A word is its variant's name in lower case with hyphens, so no two
    /// variants share one and none has another's. They are read from this file,
    /// because an enum's variants cannot be listed.
    #[test]
    fn a_word_is_its_variants_name() {
        let source = include_str!("why.rs");
        let source = source.split("macro_rules!").next().expect("a first part");
        let (mut types, mut words) = (0, 0);
        for body in source.split("impl Explain for ").skip(1) {
            for arm in body.lines().filter(|line| line.contains("=> \"")) {
                let (variant, word) = arm.split_once(" => ").expect("an arm");
                let variant = variant.trim().trim_start_matches("Self::");
                let variant = variant.split(['(', ' ']).next().expect("a name");
                let mut name = std::string::String::new();
                for letter in variant.chars() {
                    if letter.is_ascii_uppercase() && !name.is_empty() {
                        name.push('-');
                    }
                    name.push(letter.to_ascii_lowercase());
                }
                if name == "table-full" {
                    // What it means for the block.
                    name = "no-room".into();
                }
                assert_eq!(word.trim_matches(['"', ',']), name);
                words += 1;
            }
            types += 1;
        }
        assert_eq!((types, words), (20, 212));
    }
}
