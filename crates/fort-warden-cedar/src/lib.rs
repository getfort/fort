//! Warden's Cedar implementation of `PolicyEngine`, for agents and humans. The only crate that depends on `cedar-policy` (ARC-002).
//!
//! Architecture §B; module layout design/01 §6.1. Tool decisions are `tools` (design/01 §2.10).
//! Human authorization is `authz` (design/05 §2.13); any Cedar error there is an error verdict,
//! which is denied (fail closed).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod engine;
mod validate;

mod tools {
    pub(crate) mod context;
    pub(crate) mod facts;
    pub(crate) mod policy_gen;
    pub(crate) mod schema_gen;
    pub(crate) mod slots;
    pub(crate) mod verdict;
}

mod authz {
    pub(crate) mod policy_gen;
    pub(crate) mod request;
    pub(crate) mod schema_gen;
}

pub use engine::CedarEngine;
