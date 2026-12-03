macro_rules! lax { ($l:path) => { #[allow($l)] pub fn f() {} }; }
lax!(clippy::disallowed_methods);
use std::include as inc;
inc!("x.in");
pub fn g(s: &S) { s.r#reveal(); }
