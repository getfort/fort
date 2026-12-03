//! Resume tokens: `<boot_id>.<revision>`; a token from another boot is no token.

use ulid::Ulid;

/// The token after `revision` in boot `boot`.
pub fn token(boot: Ulid, revision: u64) -> String {
    format!("{boot}.{revision}")
}

/// The revision of `token` if it was issued in boot `boot`.
pub fn parse(token: &str, boot: Ulid) -> Option<u64> {
    let (b, rev) = token.split_once('.')?;
    (b == boot.to_string()).then(|| rev.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_round_trip_within_one_boot() {
        let boot = Ulid::generate();
        assert_eq!(parse(&token(boot, 42), boot), Some(42));
        assert_eq!(parse(&token(boot, 42), Ulid::generate()), None);
        assert_eq!(parse("garbage", boot), None);
        assert_eq!(parse(&format!("{boot}.x"), boot), None);
    }
}
