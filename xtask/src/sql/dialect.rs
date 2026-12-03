//! P012: `arc:dialect sqlite` blocks are well formed, appear only in migrations, and hold
//! only `CREATE TRIGGER` statements (design/15 §2.1.4: "ledger immutability triggers only").

use super::lex::{Sql, is_trigger};
use super::portable::Hit;
use crate::rules::sql::DIALECT_PREFIX;

/// Dialect-block findings; `migration` is false for store SQL, where no block is allowed.
pub fn lint(sql: &Sql, migration: bool) -> Vec<Hit> {
    let p012 = |line: usize, why: &str| (line, "P012", why.to_owned());
    if !migration {
        return sql
            .comments
            .iter()
            .filter(|c| c.text.starts_with(DIALECT_PREFIX))
            .map(|c| p012(c.line, "dialect blocks belong in migrations only"))
            .collect();
    }
    let mut out: Vec<Hit> = sql
        .marker_errors
        .iter()
        .map(|(line, why)| p012(*line, why))
        .collect();
    for statement in &sql.statements {
        let inside = statement.tokens.iter().filter(|t| t.dialect).count();
        let line = statement.tokens.first().map(|t| t.line).unwrap_or_default();
        if inside > 0 && inside < statement.tokens.len() {
            out.push(p012(line, "a statement crosses a dialect marker"));
        } else if inside > 0 && !is_trigger(&statement.tokens) {
            out.push(p012(
                line,
                "only CREATE TRIGGER statements belong in a dialect block",
            ));
        }
    }
    out
}
