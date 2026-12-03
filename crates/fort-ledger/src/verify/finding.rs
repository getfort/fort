//! The fixed finding codes and severities of design/04 §3.10, and the collector the checks
//! report into. The table is the only place a code or its severity is written.

use fort_core::ledger::{Seq, StreamId};

use super::Finding;

/// How much a finding matters. Only `Error` makes an export invalid (design/04 §3.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// The export is invalid.
    Error,
    /// Worth a look; `fort ledger verify --strict` exits 3 on it.
    Warn,
    /// For the record only.
    Info,
}

macro_rules! codes {
    ($($variant:ident => $text:literal, $sev:ident;)+) => {
        /// A design/04 §3.10 finding code.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Code {
            $($variant,)+
        }

        impl Code {
            /// Every code, in the order of design/04 §3.10.
            pub(crate) const ALL: &'static [Self] = &[$(Self::$variant,)+];

            pub(crate) const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }

            pub(crate) const fn severity(self) -> Severity {
                match self {
                    $(Self::$variant => Severity::$sev,)+
                }
            }
        }
    };
}

codes! {
    FileDigestMismatch => "file_digest_mismatch", Error;
    ManifestSignatureInvalid => "manifest_signature_invalid", Error;
    KeyNotTrusted => "key_not_trusted", Error;
    NonCanonicalEntry => "non_canonical_entry", Error;
    UnknownField => "unknown_field", Error;
    UnknownKind => "unknown_kind", Error;
    GenesisMismatch => "genesis_mismatch", Error;
    AnchorMismatch => "anchor_mismatch", Error;
    SeqGap => "seq_gap", Error;
    SeqOutOfOrder => "seq_out_of_order", Error;
    SeqDuplicate => "seq_duplicate", Error;
    PrevHashMismatch => "prev_hash_mismatch", Error;
    HashMismatch => "hash_mismatch", Error;
    HeadMismatchManifest => "head_mismatch_manifest", Error;
    CheckpointSignatureInvalid => "checkpoint_signature_invalid", Error;
    CheckpointHeadMismatch => "checkpoint_head_mismatch", Error;
    CheckpointBeyondEntries => "checkpoint_beyond_entries", Error;
    CheckpointChainBroken => "checkpoint_chain_broken", Error;
    PurgeInvalid => "purge_invalid", Error;
    BaselineFork => "baseline_fork", Error;
    BaselineRollback => "baseline_rollback", Error;
    UnanchoredKeys => "unanchored_keys", Warn;
    UncoveredTail => "uncovered_tail", Warn;
    UncleanShutdown => "unclean_shutdown", Warn;
    ClockRegression => "clock_regression", Warn;
    BaselineStreamMissing => "baseline_stream_missing", Warn;
    BaselineUnverifiable => "baseline_unverifiable", Warn;
    BundleUnreferenced => "bundle_unreferenced", Warn;
    LossRecorded => "loss_recorded", Info;
    DuplicateOcsfUid => "duplicate_ocsf_uid", Info;
}

/// The severity of a code's text. A code this verifier does not know counts as `Error`, so a
/// report can never pass on a finding nobody can classify (fail closed).
pub(crate) fn severity_of(code: &str) -> Severity {
    Code::ALL
        .iter()
        .find(|c| c.as_str() == code)
        .map_or(Severity::Error, |c| c.severity())
}

/// Where the checks report.
#[derive(Default)]
pub(crate) struct Findings(Vec<Finding>);

impl Findings {
    /// Records one finding.
    pub(crate) fn push(
        &mut self,
        code: Code,
        stream: Option<&StreamId>,
        seq: Option<Seq>,
        detail: impl Into<String>,
    ) {
        self.0.push(Finding {
            code: code.as_str().to_owned(),
            stream: stream.cloned(),
            seq: seq.map(Seq::get),
            detail: detail.into(),
        });
    }

    /// Records a finding about the export as a whole.
    pub(crate) fn top(&mut self, code: Code, detail: impl Into<String>) {
        self.push(code, None, None, detail);
    }

    /// A reporter for findings about `stream`.
    pub(crate) fn on<'a>(&'a mut self, stream: &'a StreamId) -> On<'a> {
        On(self, stream)
    }

    /// True if any `error` finding was recorded.
    pub(crate) fn has_error(&self) -> bool {
        self.0.iter().any(|f| f.severity() == Severity::Error)
    }

    /// How many findings were recorded.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn into_vec(self) -> Vec<Finding> {
        self.0
    }
}

/// Reports findings about one stream.
pub(crate) struct On<'a>(&'a mut Findings, &'a StreamId);

impl On<'_> {
    /// The stream.
    pub(crate) fn stream(&self) -> &StreamId {
        self.1
    }

    /// Records one finding about the stream, at `seq` if given.
    pub(crate) fn add(&mut self, code: Code, seq: Option<Seq>, detail: impl Into<String>) {
        self.0.push(code, Some(self.1), seq, detail);
    }
}
