//! The gate bench's world (`world`, `seed`), its policy (`ir`) and its pure parts (`stats`).

pub mod ir;
pub mod seed;
pub mod stats;
pub mod world;

/// A setup error as text, naming the step that failed.
pub trait Ctx<T> {
    /// `what: <error>` on failure.
    fn ctx(self, what: &str) -> Result<T, String>;
}

impl<T, E: std::fmt::Display> Ctx<T> for Result<T, E> {
    fn ctx(self, what: &str) -> Result<T, String> {
        self.map_err(|e| format!("{what}: {e}"))
    }
}
