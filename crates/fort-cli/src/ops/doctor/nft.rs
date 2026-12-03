//! D13: the loaded `inet fort` table against `firewall.nft`. Both sides are normalised before
//! they are compared: comments, the preamble and blank lines go, whitespace collapses, `{…}`
//! sets are sorted, and `meta skuid "<name>"` becomes the numeric uid `nft list` prints
//! (spike/evidence/L-J1: `meta skuid != 997`).

use fort_config::install_record::FirewallMode;

use super::ids::D13;
use super::{Check, Run};
use crate::ops::sys::{Cmd, Sys, bin, lookup_user};

/// The rendered rules (design/11 §3.3).
const FIREWALL_NFT: &str = "/etc/fort/firewall.nft";

/// The table header, normalised.
const HEADER: &str = "table inet fort {";

/// D13 (r): table `inet fort` is loaded and the same as `firewall.nft`; warn when the install
/// recorded `--firewall none`.
pub fn d13(r: &Run<'_>) -> Result<Check, String> {
    if !r.root {
        return Ok(D13.skip_not_root());
    }
    if r.record()?.firewall == FirewallMode::None {
        return Ok(D13.warn(
            "no host firewall (--firewall none recorded)",
            "run: sudo fort up --firewall nftables",
        ));
    }
    let path = r.ctx.layout.path(FIREWALL_NFT);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("{FIREWALL_NFT} cannot be read: {}", e.kind()))?;
    let sys = r.ctx.sys;
    let want = table(&text, sys)?
        .ok_or_else(|| format!("{FIREWALL_NFT} has no `table inet fort` block"))?;
    let listed = sys
        .run(&Cmd::read(bin::NFT, &["list", "table", "inet", "fort"]))
        .map_err(|e| e.to_string())?;
    // `nft -f` replaces the table in one transaction; restarting the unit would delete it first
    // (ExecStop) and leave the host open if the reload failed (design/11 §3.9).
    let fix = "run: sudo nft -c -f /etc/fort/firewall.nft && sudo nft -f /etc/fort/firewall.nft";
    if !listed.ok() {
        return Ok(D13.fail("table inet fort is not loaded", fix));
    }
    let Some(got) = table(&listed.stdout, sys)? else {
        return Ok(D13.fail("table inet fort is not loaded", fix));
    };
    if got == want {
        return Ok(D13.ok(format!("table inet fort matches {FIREWALL_NFT}")));
    }
    let differ = want.iter().filter(|l| !got.contains(l)).count()
        + got.iter().filter(|l| !want.contains(l)).count();
    Ok(D13.fail(
        format!("table inet fort differs from {FIREWALL_NFT} ({differ} lines)"),
        fix,
    ))
}

/// The normalised lines of the `table inet fort { … }` block, or `None` when there is none.
fn table(text: &str, sys: &dyn Sys) -> Result<Option<Vec<String>>, String> {
    let mut lines = text.lines().map(normalise).filter(|l| !l.is_empty());
    if !lines.any(|l| l == HEADER) {
        return Ok(None);
    }
    let (mut out, mut depth) = (vec![HEADER.to_owned()], 1_i32);
    for line in lines {
        depth += i32::from(line.ends_with('{')) - i32::from(line == "}");
        out.push(numeric_skuid(&sort_sets(&line), sys)?);
        if depth == 0 {
            return Ok(Some(out));
        }
    }
    Err("the `table inet fort` block is not closed".to_owned())
}

/// Drops a comment (outside quotes), trims and collapses whitespace.
fn normalise(line: &str) -> String {
    let mut quoted = false;
    let end = line
        .char_indices()
        .find(|&(_, c)| {
            quoted ^= c == '"';
            c == '#' && !quoted
        })
        .map_or(line.len(), |(i, _)| i);
    line.get(..end)
        .unwrap_or(line)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Sorts the elements of each inline `{ a, b }` set (not a block's opening brace).
fn sort_sets(line: &str) -> String {
    let Some((head, rest)) = line.split_once('{') else {
        return line.to_owned();
    };
    let Some((inner, tail)) = rest.rsplit_once('}') else {
        return line.to_owned();
    };
    let mut items: Vec<&str> = inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    items.sort_unstable();
    format!("{head}{{ {} }}{tail}", items.join(", "))
}

/// Rewrites `meta skuid [!=] "<name>"` to the user's numeric uid.
fn numeric_skuid(line: &str, sys: &dyn Sys) -> Result<String, String> {
    let mut words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    let Some(i) = words
        .windows(2)
        .position(|w| matches!(w, [a, b] if a == "meta" && b == "skuid"))
    else {
        return Ok(line.to_owned());
    };
    let j = if words.get(i + 2).is_some_and(|w| w == "!=") {
        i + 3
    } else {
        i + 2
    };
    let Some(word) = words.get_mut(j) else {
        return Ok(line.to_owned());
    };
    let value = word.trim_matches('"').to_owned();
    *word = if value.bytes().all(|b| b.is_ascii_digit()) {
        value
    } else {
        lookup_user(sys, &value)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("firewall user `{value}` does not exist"))?
            .uid
            .to_string()
    };
    Ok(words.join(" "))
}

#[cfg(test)]
mod tests {
    use super::{normalise, sort_sets};

    #[test]
    fn normalises_comments_whitespace_and_sets() {
        assert_eq!(
            normalise("  ct state  established # replies"),
            "ct state established"
        );
        assert_eq!(
            normalise("iifname \"a#b\" drop # x"),
            "iifname \"a#b\" drop"
        );
        assert_eq!(
            sort_sets("tcp dport { 7450, 7417, 7444 } drop"),
            "tcp dport { 7417, 7444, 7450 } drop"
        );
        assert_eq!(sort_sets("chain input {"), "chain input {");
    }
}
