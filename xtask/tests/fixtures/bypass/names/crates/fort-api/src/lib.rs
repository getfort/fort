//! Lints and secrets under other spellings: ARC-010, TLH-014.

#[allow(clippy :: disallowed_methods)]
pub fn spaced() {}

#[allow(clippy::/* hidden */disallowed_methods)]
pub fn commented() {}

macro_rules! call {
    ($s:expr, $m:ident) => {
        $s.$m()
    };
}

pub fn leak(s: &Secrets) {
    call!(s, reveal);
    let f = <Secrets>::reveal;
    f(s);
}
