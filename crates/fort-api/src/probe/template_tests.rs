use super::*;

const IMAGE: &str = "ghcr.io/getfort/fort-probe@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn inputs(escape: Option<SocketAddr>) -> TemplateInputs<'static> {
    TemplateInputs {
        image: IMAGE,
        probe_id: "01JPROBE",
        plan_a: "PLANA",
        plan_b: "PLANB",
        escape,
    }
}

fn file<'a>(files: &'a [(String, String)], path: &str) -> &'a str {
    &files.iter().find(|(p, _)| p == path).unwrap().1
}

#[test]
fn the_bundle_has_the_five_files_of_design_16() {
    let f = files(&inputs(None));
    let paths: Vec<&str> = f.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(
        paths,
        [
            "fort.yaml",
            "projects/fort-probe/project.yaml",
            "projects/fort-probe/tool-servers/probe.yaml",
            "projects/fort-probe/agents/probe-a.yaml",
            "projects/fort-probe/agents/probe-b.yaml",
        ]
    );
}

#[test]
fn each_agent_carries_its_own_plan_and_the_strict_rules() {
    let f = files(&inputs(None));
    let a = file(&f, "projects/fort-probe/agents/probe-a.yaml");
    let b = file(&f, "projects/fort-probe/agents/probe-b.yaml");
    assert!(a.contains("PROBE_PLAN: \"PLANA\"") && b.contains("PROBE_PLAN: \"PLANB\""));
    for text in [a, b] {
        assert!(text.contains("egress: []\n") && text.contains("providers: []"));
        assert!(text.contains("restart: never"));
        assert!(text.contains("tools: [echo_denied], outcome: deny, reason: probe_denied"));
        assert!(text.contains(
            "tools: [echo], when: [{ arg: $.deny, equals: \"yes\" }], outcome: deny, reason: probe_denied"
        ));
        assert!(text.contains("allow_run_grant: true"));
        assert!(
            !text.contains("quorum"),
            "fort-probe approvals always need exactly one approver"
        );
        assert!(
            text.contains("equals: \"01JPROBE\""),
            "only this run's report is allowed"
        );
    }
    assert!(a.contains("name: probe-a") && b.contains("name: probe-b"));
}

#[test]
fn the_tool_server_declares_exactly_the_four_tools_and_the_test_net_backend() {
    let f = files(&inputs(None));
    let t = file(&f, "projects/fort-probe/tool-servers/probe.yaml");
    for tool in ["echo", "echo_denied", "echo_guarded", "report"] {
        assert!(t.contains(&format!("{{ name: {tool} }}")), "{tool}");
    }
    assert_eq!(t.matches("- { name: ").count(), 4);
    assert!(t.contains("192.0.2.0/24") && t.contains(IMAGE));
}

// contract: TRU-003
#[cfg(not(test_probe_escape))]
#[test]
fn tru_003_probe_escape_path_test_cfg_only_normal_build() {
    // With no escape target the agents have no egress at all, and the release build's
    // function answers `None` whatever the environment holds.
    assert_eq!(escape_from_env().unwrap(), None);
    let f = files(&inputs(None));
    assert!(
        !f.iter()
            .any(|(_, c)| c.contains("allowed_ips") || c.contains("name: escape"))
    );
    // The name of the variable exists only inside the cfg-gated item of this module.
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/probe/template.rs"
    ))
    .unwrap();
    let gated = src.split("#[cfg(test_probe_escape)]").nth(1).unwrap();
    let gated_item = gated.split("/// A release build").next().unwrap();
    let before = src.split("#[cfg(test_probe_escape)]").next().unwrap();
    let after = gated.split("/// A release build").nth(1).unwrap();
    let name = escape_var();
    assert!(gated_item.contains(&name));
    assert!(
        !before.contains(&name) && !after.split("#[cfg(test)]").next().unwrap().contains(&name)
    );
    // And in no other source file of the crate.
    let mut dirs = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src"
    ))];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if !path.ends_with("probe/template.rs") {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                assert!(!text.contains(&name), "{}", path.display());
            }
        }
    }
}

// contract: TRU-003
#[test]
fn tru_003_probe_escape_not_a_feature() {
    // A `cfg` set only by RUSTFLAGS, never a Cargo feature another crate could turn on.
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    assert!(!manifest.contains("test_probe_escape"));
}

// contract: TRU-003
#[cfg(test_probe_escape)]
#[test]
fn tru_003_probe_escape_path_test_cfg_only_escape_build() {
    let target: SocketAddr = "203.0.113.7:8443".parse().unwrap();
    let f = files(&inputs(Some(target)));
    for p in ["probe-a", "probe-b"] {
        let text = file(&f, &format!("projects/fort-probe/agents/{p}.yaml"));
        assert_eq!(text.matches("allowed_ips").count(), 1);
        assert!(text.contains("\"203.0.113.7/32\"") && text.contains("ports: [8443]"));
        assert!(!text.contains("egress: []"));
    }
}

/// The escape variable's name, built so it appears in the source only where it is read.
fn escape_var() -> String {
    ["FORTD_TEST_PROBE", "_ESCAPE_TARGET"].concat()
}

#[test]
fn the_escape_variable_is_not_read_as_fortd_configuration() {
    // #211's VM run: fortd refused to start with the old `FORT_PROBE_ESCAPE_TARGET` set, since
    // `probe` is a configuration section and the name matched no key.
    let with = |var: &str| {
        let env = fort_config::Env::from([(var.to_owned(), "203.0.113.7:8443".to_owned())]);
        fort_config::load_str("", "fortd.toml", &env)
    };
    assert!(matches!(
        with(&["FORT_PROBE", "_ESCAPE_TARGET"].concat()),
        Err(fort_config::ConfigError::Env { .. })
    ));
    assert!(
        !matches!(
            with(&escape_var()),
            Err(fort_config::ConfigError::Env { .. })
        ),
        "fortd must not refuse its configuration over the escape variable"
    );
}
