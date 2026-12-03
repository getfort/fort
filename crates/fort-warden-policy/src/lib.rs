//! Warden's policy language: YAML schema, validation, compiler, IR builders and `ir_hash`, the `PolicyEngine` trait, the reference evaluator and the agent card.
//!
//! Architecture §B; module layout design/01 §6.1. The IR types are `fort-core::policy_ir`'s,
//! re-exported by [`ir`] and never redeclared here (R69). This crate never depends on
//! `fort-warden-cedar`: the engine is injected through [`CompileEnv::engine`] (R78). Until the
//! M02 cards land, bodies return [`PolicyError::NotImplemented`], an `E0901` diagnostic or an
//! engine `Error` verdict, so nothing is ever accepted or allowed (fail closed). [`diff()`]
//! reports any change it cannot classify as a widening.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod authz_ir;
pub mod card;
pub mod compile;
pub mod diag;
pub mod engine;

/// Bundle source, canonical form and hash (design/01 §2.1, §2.3).
pub mod source {
    pub mod hash;
    pub mod layout;
    mod normalize;
    mod tar;
}

/// The strict YAML dialect and its spanned values (design/01 §2.2).
pub mod yaml {
    pub mod parse;
    pub mod spanned;

    pub use parse::parse;
    pub use spanned::{Pos, Span, Spanned, Value};
}

mod schema;

mod resolve {
    pub(crate) mod kinds;
    pub(crate) mod refs;
    mod tools;
}

mod checks {
    pub(crate) mod backends;
    pub(crate) mod env;
    pub(crate) mod hosts;
    pub(crate) mod providers;

    #[cfg(test)]
    mod security_tests;
}

#[cfg(test)]
mod compile_tests;

/// The policy IR: `fort-core::policy_ir` re-exported (R69), plus its builder, the runtime intent
/// derivation and the hashes.
pub mod ir {
    pub use fort_core::policy_ir::*;

    mod build;
    pub mod hash;
    pub mod runtime;

    pub use build::{COMPILER_VERSION, IrBuildError, IrParts, build_ir};
}

/// The reference evaluator (design/01 §3.2).
pub mod eval {
    pub mod check;
    pub mod convert;
    pub mod reference;
    pub mod resolve;

    #[cfg(test)]
    pub(crate) mod examples_tests;
    #[cfg(test)]
    pub(crate) mod fixture_tests;
    #[cfg(test)]
    pub(crate) mod property_tests;

    pub use check::{MatcherError, compile_glob, compile_regex};
    pub use reference::{ReferenceEngine, evaluate};
}

/// Diff and widening classification (design/01 §3.6).
pub mod diff {
    mod agents;
    mod egress;
    pub mod model;
    pub mod report;
    mod rules;

    #[cfg(test)]
    mod egress_tests;
    #[cfg(test)]
    mod property_tests;
    #[cfg(test)]
    mod report_tests;
    #[cfg(test)]
    mod vectors_tests;

    pub use model::{
        ChangeClass, DEFAULT_MAX_CHANGES, DiffChange, DiffCode, DiffReport, DiffSide, diff,
        diff_with_limit,
    };
    pub use report::to_json;
}

pub use authz_ir::{AuthzIr, AuthzRequest, AuthzVerdict};
pub use compile::{CompileEnv, Compiled, DnsCheck, DnsError, ServerCompileEnv, compile, validate};
pub use diag::{DiagCode, DiagOrigin, Diagnostic, RelatedSpan, Severity};
pub use diff::{DiffReport, diff};
pub use engine::{
    EngineArtifacts, EngineFailure, LoadedAuthz, LoadedPolicy, ModelCallContext, PolicyEngine,
    PolicyError, ToolCallContext, Verdict, VerdictOutcome,
};
pub use eval::ReferenceEngine;
pub use source::hash::{CanonicalBundle, bundle_hash, canonical_bundle};
pub use source::layout::BundleSource;

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
