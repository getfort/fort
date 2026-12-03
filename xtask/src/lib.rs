//! Repository automation for Fort (`cargo xtask`, build-plan M01b): the CI rule set of
//! engineering-standards §1–§3 and §8, with every rule table kept as data in [`rules`].
//!
//! xtask is repository tooling, not part of the architecture §B product graph: the product
//! rules scan `crates/` and `bins/`, and no product crate may depend on it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod check;
pub mod cmd;
pub mod console;
pub mod contracts;
pub mod deps;
pub mod e2e;
pub mod fsutil;
pub mod migrations;
pub mod modtree;
pub mod query_metadata;
pub mod query_scaffold;
pub mod reach;
pub mod release;
pub mod report;
pub mod root;
pub mod rules;
pub mod rust_lex;
pub mod schema;
pub mod size;
pub mod source_rules;
pub mod sql;
pub mod tools;
pub mod use_tree;
pub mod vectors;
pub mod workspace;
