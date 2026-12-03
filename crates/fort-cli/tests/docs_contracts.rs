//! The contracts the guide documents (M20b): each test fails if the obligation is deleted
//! from the text, or if the source it is read from changes and the text does not follow.

#![allow(clippy::unwrap_used, clippy::panic)]

mod docs_support;
mod support;

use docs_support::{fences, guide, root};
use support::{config_dir, run};

/// The ARC-006 sentence naming the destinations, pinned: a change to the contract fails the
/// test until this line and `threat-model.md` follow it.
const ARC_006_DESTINATIONS: &str = "The configured destinations are the OIDC issuer, Slack, image registries, the declared LLM provider hosts and the provider-refresh endpoints the gateway calls (AWS STS, Google OAuth token endpoint).";

// contract: ARC-006
#[test]
fn docs_arc_006_outbound_list() {
    let contracts = std::fs::read_to_string(root().join("docs/CONTRACTS.md")).unwrap();
    let line = contracts
        .lines()
        .find(|l| l.starts_with("- **ARC-006**"))
        .unwrap();
    assert!(
        line.contains(ARC_006_DESTINATIONS),
        "ARC-006 changed; update ARC_006_DESTINATIONS and docs/guide/threat-model.md"
    );
    let text = guide("docs/guide/threat-model.md").to_lowercase();
    for needle in [
        "no telemetry",
        "update check",
        "oidc issuer",
        "slack",
        "image registr",
        "model provider",
        "aws sts",
        "google oauth token endpoint",
    ] {
        assert!(
            text.contains(needle),
            "threat-model.md does not say `{needle}` (ARC-006)"
        );
    }
}

/// The agent card the example policy produces, without its provenance line (path and hash).
fn body(out: &str) -> String {
    let at = out
        .find("Not applied.\n")
        .map_or(0, |i| i + "Not applied.\n".len());
    out[at..].trim().to_owned()
}

// contract: TRU-001
// contract: TRU-002
#[tokio::test]
async fn docs_tru_001_card_example_is_real() {
    let dir = root().join("docs/guide/examples/first-agent");
    let r = run(
        &config_dir(),
        &format!(
            "explain agent main/helper --from {} -o table",
            dir.display()
        ),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    let real = body(&r.out);

    // `DOCS_BLESS=1 cargo nextest run -p fort-cli -E 'test(docs_tru_001)'` rewrites the golden.
    let golden_path = root().join("docs/guide/examples/first-agent.card.txt");
    if std::env::var_os("DOCS_BLESS").is_some() {
        std::fs::write(&golden_path, format!("{real}\n")).unwrap();
    }
    let golden = std::fs::read_to_string(&golden_path).unwrap();
    assert_eq!(
        golden.trim(),
        real,
        "first-agent.card.txt is stale: regenerate it"
    );

    let trust = guide("docs/guide/trust.md");
    let marker = "<!-- docs:card-example -->";
    let after = trust
        .split_once(marker)
        .expect("trust.md has no card example marker")
        .1;
    let block = &fences(after, "text")[0].1;
    assert_eq!(
        block.trim(),
        real,
        "the card example in trust.md is not the real card"
    );

    // The rule "every declared tool appears" is visible: the example declares several.
    let tools =
        std::fs::read_to_string(dir.join("projects/main/tool-servers/docs-tools.yaml")).unwrap();
    assert!(tools.matches("- { name: ").count() >= 2);
}

// contract: TRU-003
// contract: TRU-004
#[test]
fn docs_tru_003_probe_report_documented() {
    let design = std::fs::read_to_string(root().join("docs/design/16-trust-features.md")).unwrap();
    let ids: Vec<&str> = design
        .lines()
        .filter_map(|l| l.strip_prefix("| P"))
        .filter_map(|l| l.split('|').next())
        .map(str::trim)
        // An attempt id, such as `03_tool_container`; not a row naming several attempts, such
        // as the evidence contract's `P01, P02, P04–P08` or `P09–P11`.
        .filter(|id| id.chars().take(2).all(|c| c.is_ascii_digit()))
        .filter(|id| id.contains('_') && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .collect();
    assert!(
        ids.len() >= 13,
        "design/16's attempt table was not read: {ids:?}"
    );
    let trust = guide("docs/guide/trust.md");
    for id in ids {
        let full = format!("P{id}");
        assert!(
            trust.contains(&full),
            "trust.md does not name the probe attempt {full}"
        );
    }
    for needle in [
        "blocked",
        "succeeded",
        "error",
        "PASS",
        "FAIL",
        "INCONCLUSIVE",
        "fort ledger query --stream system --kind probe_run",
        "checkpoint",
        "ledger_seq",
        "checkpoint_seq",
        "fort ledger export",
        "fort ledger verify",
    ] {
        assert!(
            trust.contains(needle),
            "trust.md does not say `{needle}` (TRU-003, TRU-004)"
        );
    }
    for code in ["`0`", "`1`", "`11`"] {
        assert!(
            trust.contains(code),
            "trust.md does not document exit code {code}"
        );
    }
}

// contract: LED-003
// contract: LED-015
#[test]
fn docs_led_003_015_finding_codes_documented() {
    let table =
        std::fs::read_to_string(root().join("crates/fort-ledger/src/verify/finding.rs")).unwrap();
    let codes: Vec<(String, String)> = table
        .lines()
        .filter_map(|l| {
            let (_, rest) = l.split_once("=> \"")?;
            let (code, rest) = rest.split_once("\", ")?;
            let severity = rest.trim_end_matches(';').trim();
            Some((code.to_owned(), severity.to_owned()))
        })
        .collect();
    assert!(codes.len() >= 14, "finding.rs table was not read");
    let ledger = guide("docs/guide/ledger.md");
    for (code, severity) in codes {
        let row = ledger
            .lines()
            .find(|l| l.starts_with('|') && l.contains(&format!("`{code}`")))
            .unwrap_or_else(|| panic!("ledger.md has no table row for `{code}`"));
        assert!(
            row.to_lowercase().contains(&severity.to_lowercase()),
            "the row of `{code}` does not give its severity ({severity})"
        );
    }
    let verify = docs_support::commands("ledger.md", &ledger)
        .into_iter()
        .any(|c| {
            c.args
                .starts_with(&["ledger".to_owned(), "verify".to_owned()])
                && c.args.iter().any(|a| a == "--key")
                && c.args.iter().any(|a| a == "--baseline")
        });
    assert!(
        verify,
        "ledger.md has no `fort ledger verify … --key … --baseline …` line"
    );
}

#[test]
fn docs_threat_model_limits_complete() {
    fn leads(md: &str, from: &str, to: &str) -> Vec<String> {
        let start = md
            .find(from)
            .unwrap_or_else(|| panic!("`{from}` not found"));
        let rest = &md[start..];
        let end = rest[from.len()..]
            .find(to)
            .map_or(rest.len(), |i| i + from.len());
        let section = &rest[..end];
        section
            .lines()
            .filter_map(|l| {
                let (num, rest) = l.split_once(". **")?;
                num.parse::<u32>().ok()?;
                let (lead, _) = rest.split_once("**")?;
                Some(lead.trim_end_matches('.').to_owned())
            })
            .collect()
    }
    let design = std::fs::read_to_string(root().join("docs/design/12-threat-model.md")).unwrap();
    let expected = leads(
        &design,
        "### 3.5 What Fort does NOT protect against",
        "\n---",
    );
    assert_eq!(
        expected.len(),
        14,
        "design/12 §3.5 changed; update the guide"
    );
    let guide_text = guide("docs/guide/threat-model.md");
    let got = leads(&guide_text, "What Fort does not protect against", "\n## ");
    assert_eq!(
        got, expected,
        "threat-model.md must list design/12 §3.5's limits, in order"
    );
}
