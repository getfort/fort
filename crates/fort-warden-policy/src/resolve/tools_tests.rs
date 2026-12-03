use super::*;
use crate::yaml::Pos;

fn declared(names: &[&str]) -> BTreeMap<ToolName, ToolDeclIr> {
    names
        .iter()
        .map(|n| {
            let name: ToolName = n.parse().unwrap();
            let decl = ToolDeclIr {
                name: name.clone(),
                description: String::new(),
                destructive: false,
            };
            (name, decl)
        })
        .collect()
}

fn pat(s: &str, line: u32) -> Spanned<ToolPattern> {
    let at = Pos { line, column: 3 };
    Spanned {
        value: s.parse().unwrap(),
        span: Span { start: at, end: at },
    }
}

#[test]
fn patterns_match_whole_names() {
    let cases = [
        ("get_logs", "get_logs", true),
        ("get_*", "get_logs", true),
        ("*delete*", "delete_pod", true),
        ("*", "a.b", true),
        ("a.*", "a.b.c", true),
        ("get_?ogs", "get_logs", true),
        ("get_?", "get_logs", false),
        ("get", "get_logs", false),
        ("logs", "get_logs", false),
    ];
    for (p, n, want) in cases {
        assert_eq!(matches(p, n), want, "{p} vs {n}");
    }
}

#[test]
fn pol_023_patterns_expand_to_declared_tools_only() {
    // contract: POL-023 (a pattern expands only to declared tools; one that names none is E0405)
    let file: RepoPath = "projects/p/rulesets/r.yaml".parse().unwrap();
    let tools = declared(&["get_logs", "delete_pod", "scale_deployment"]);
    let got = expand(&file, &[pat("*delete*", 4), pat("scale*", 5)], &tools).unwrap();
    let names: Vec<&str> = got.iter().map(ToolName::as_str).collect();
    assert_eq!(names, ["delete_pod", "scale_deployment"]);
    let err = expand(&file, &[pat("get_logs", 4), pat("drop_db", 7)], &tools).unwrap_err();
    assert_eq!(err.len(), 1);
    assert_eq!(
        (err[0].code, err[0].line, err[0].column),
        (DiagCode::E0405, 7, 3)
    );
}
