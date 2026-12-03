use fort_core::policy_ir::RepoPath;
use proptest::prelude::*;

use super::{MAX_DEPTH, parse};
use crate::diag::DiagCode;
use crate::yaml::spanned::{Pos, Span, Value};

fn file() -> RepoPath {
    RepoPath::new("projects/p/agents/a.yaml").unwrap()
}

fn ok(text: &str) -> Value {
    parse(&file(), text).unwrap().value
}

/// The codes and start positions of the diagnostics for `text`.
fn errs(text: &str) -> Vec<(DiagCode, u32, u32)> {
    parse(&file(), text)
        .unwrap_err()
        .into_iter()
        .map(|d| (d.code, d.line, d.column))
        .collect()
}

fn codes(text: &str) -> Vec<DiagCode> {
    errs(text).into_iter().map(|e| e.0).collect()
}

#[test]
fn pol_021_anchors_aliases_merge_keys_tags_duplicates_and_nulls() {
    // contract: POL-021 (T-POL-021-a: E0103/E0103/E0103/E0104/E0102/E0203)
    assert_eq!(errs("a: &x 1\n"), [(DiagCode::E0103, 1, 7)]);
    assert_eq!(errs("a: 1\nb: *x\n"), [(DiagCode::E0103, 2, 4)]);
    assert_eq!(
        errs("a: { b: 1 }\nc:\n  <<: {}\n"),
        [(DiagCode::E0103, 3, 3)]
    );
    assert_eq!(errs("a: !!str 1\n"), [(DiagCode::E0104, 1, 10)]);
    assert_eq!(errs("a: !foo x\n"), [(DiagCode::E0104, 1, 9)]);
    assert_eq!(errs("a: 1\nb: 2\na: 3\n"), [(DiagCode::E0102, 3, 1)]);
    assert_eq!(errs("a: null\n"), [(DiagCode::E0203, 1, 4)]);
    assert_eq!(codes("a: ~\n"), [DiagCode::E0203]);
    assert_eq!(codes("a:\n"), [DiagCode::E0203]);
    assert_eq!(codes("- \n- x\n"), [DiagCode::E0203]);
    assert_eq!(
        codes("a: &x [1]\nb: *x\n"),
        [DiagCode::E0103, DiagCode::E0103]
    );
    assert_eq!(codes("&x a: 1\n"), [DiagCode::E0103]);
    assert_eq!(codes("--- !tag\na: 1\n"), [DiagCode::E0104]);
}

#[test]
fn pol_021_duplicate_key_points_at_the_first() {
    // contract: POL-021
    let d = parse(&file(), "x:\n  k: 1\n  k: 2\n").unwrap_err();
    assert_eq!(d.len(), 1);
    assert_eq!((d[0].line, d[0].column), (3, 3));
    assert_eq!((d[0].related[0].line, d[0].related[0].column), (2, 3));
    assert_eq!(d[0].file, Some(file()));
    assert_eq!(codes("{ a: 1, 'a': 2 }\n"), [DiagCode::E0102]);
}

#[test]
fn pol_021_multiple_documents_are_refused() {
    // contract: POL-021
    assert_eq!(errs("a: 1\n---\nb: 2\n"), [(DiagCode::E0101, 2, 1)]);
    assert_eq!(codes("---\na: 1\n---\n"), [DiagCode::E0101]);
    assert_eq!(ok("---\na: 1\n").get("a").unwrap().value, Value::Int(1));
    assert_eq!(ok("a: 1\n...\n").get("a").unwrap().value, Value::Int(1));
    assert_eq!(codes(""), [DiagCode::E0101]);
    assert_eq!(codes("# only a comment\n"), [DiagCode::E0101]);
}

#[test]
fn pol_021_size_and_depth_limits() {
    // contract: POL-021 (E0106, E0107)
    let deep = |n: usize| format!("{}1{}\n", "[".repeat(n), "]".repeat(n));
    assert!(parse(&file(), &deep(MAX_DEPTH)).is_ok());
    assert_eq!(codes(&deep(MAX_DEPTH + 1)), [DiagCode::E0107]);
    assert_eq!(codes(&deep(100_000)), [DiagCode::E0107]);
    let block = (0..=MAX_DEPTH).fold(String::new(), |s, i| format!("{s}{}k:\n", "  ".repeat(i)));
    assert_eq!(
        codes(&format!("{block}{}v\n", "  ".repeat(MAX_DEPTH + 1))),
        [DiagCode::E0107]
    );
    let big = "x".repeat(64 << 10);
    assert!(parse(&file(), &format!("a: {big}\n")).is_ok());
    assert_eq!(codes(&format!("a: {big}x\n")), [DiagCode::E0106]);
    assert_eq!(codes(&format!("a: \"{big}x\"\n")), [DiagCode::E0106]);
    let file_limit = format!("a: 1\n# {}\n", "x".repeat((256 << 10) - 8));
    assert_eq!(file_limit.len(), 256 << 10);
    assert!(parse(&file(), &file_limit).is_ok());
    let too_big = parse(&file(), &format!("{file_limit} ")).unwrap_err();
    assert_eq!((too_big[0].code, too_big[0].line), (DiagCode::E0106, 0));
}

#[test]
fn pol_021_core_schema_without_coercion() {
    // contract: POL-021 (E0203/E0204 rules of design/01 §2.2)
    let doc = ok("s: yes\nq: '1'\nb: true\nB: FALSE\ni: -42\nf: 1.5\ne: 1e3\nd: .5\nz: 0\n");
    let get = |k: &str| doc.get(k).unwrap().value.clone();
    assert_eq!(get("s"), Value::String("yes".into()));
    assert_eq!(get("q"), Value::String("1".into()));
    assert_eq!(get("b"), Value::Bool(true));
    assert_eq!(get("B"), Value::Bool(false));
    assert_eq!(get("i"), Value::Int(-42));
    assert_eq!(get("f"), Value::Float(1.5));
    assert_eq!(get("e"), Value::Float(1000.0));
    assert_eq!(get("d"), Value::Float(0.5));
    assert_eq!(get("z"), Value::Int(0));
}

#[test]
fn pol_021_hex_octal_inf_nan_and_out_of_range_numbers() {
    // contract: POL-021 (E0204, E0205)
    for bad in [
        "0x1F", "0o17", ".inf", "-.inf", "+.Inf", ".nan", ".NaN", "017", "01.5", "-00.5",
    ] {
        assert_eq!(codes(&format!("a: {bad}\n")), [DiagCode::E0204], "{bad}");
    }
    for big in ["9223372036854775808", "1e400"] {
        assert_eq!(codes(&format!("a: {big}\n")), [DiagCode::E0205], "{big}");
    }
    assert_eq!(
        ok("a: '0x1F'\n").get("a").unwrap().value,
        Value::String("0x1F".into())
    );
    assert_eq!(
        ok("a: 1.2.3\n").get("a").unwrap().value,
        Value::String("1.2.3".into())
    );
    assert_eq!(
        ok("a: 0x\n").get("a").unwrap().value,
        Value::String("0x".into())
    );
}

#[test]
fn pol_021_keys_are_strings() {
    // contract: POL-021 (E0101: mapping keys are plain strings)
    assert_eq!(codes("1: a\n"), [DiagCode::E0101]);
    assert_eq!(codes("true: a\n"), [DiagCode::E0101]);
    assert_eq!(codes("? [a]\n: b\n"), [DiagCode::E0101]);
    assert_eq!(codes("? {a: 1}\n: b\n"), [DiagCode::E0101]);
    assert_eq!(
        ok("'1': a\n").get("1").unwrap().value,
        Value::String("a".into())
    );
}

#[test]
fn pol_021_non_string_keys_report_once() {
    // contract: POL-021
    assert_eq!(codes("1: a\n2: b\n"), [DiagCode::E0101, DiagCode::E0101]);
    assert_eq!(codes("~: a\n"), [DiagCode::E0101]);
    assert_eq!(codes("null: a\n"), [DiagCode::E0101]);
    assert_eq!(codes("0x1: a\n"), [DiagCode::E0101]);
    assert_eq!(codes("a: *x\nb: *y\n"), [DiagCode::E0103]);
}

#[test]
fn pol_021_directives_are_refused() {
    // contract: POL-021 (a `%YAML 1.1` file would still be read as 1.2: refuse it outright)
    assert_eq!(errs("%YAML 1.1\n---\na: yes\n"), [(DiagCode::E0101, 1, 1)]);
    assert_eq!(
        errs("# c\n\n%TAG ! tag:x,2000:\n---\na: 1\n"),
        [(DiagCode::E0101, 3, 1)]
    );
    assert_eq!(
        ok("a: |\n  %not a directive\n").get("a").unwrap().value,
        Value::String("%not a directive\n".into())
    );
}

#[test]
fn pol_021_invalid_yaml_is_e0101() {
    // contract: POL-021
    assert_eq!(codes("a: [1\n"), [DiagCode::E0101]);
    assert_eq!(codes("a: 'x\n"), [DiagCode::E0101]);
    assert_eq!(codes("a: b: c\n"), [DiagCode::E0101]);
}

#[test]
fn spans_are_one_based_and_count_characters() {
    let root = parse(&file(), "kind: Agent\nname: \"é-x\"\nlist:\n  - a\n").unwrap();
    assert_eq!(root.span.start, Pos { line: 1, column: 1 });
    let Value::Map(entries) = &root.value else {
        panic!("not a map")
    };
    let (k, v) = &entries[1];
    assert_eq!(k.value, "name");
    assert_eq!(k.span.start, Pos { line: 2, column: 1 });
    assert_eq!(
        v.span,
        Span {
            start: Pos { line: 2, column: 7 },
            end: Pos {
                line: 2,
                column: 12
            }
        }
    );
    let list = &entries[2].1;
    let Value::Seq(items) = &list.value else {
        panic!("not a list")
    };
    assert_eq!(items[0].span.start, Pos { line: 4, column: 5 });
    assert_eq!(errs("name: \"é\"\nx: &a 1\n"), [(DiagCode::E0103, 2, 7)]);
    assert_eq!(errs("é: 1\nb: *a\n"), [(DiagCode::E0103, 2, 4)]);
    assert_eq!(errs("é: [*a]\n"), [(DiagCode::E0103, 1, 5)]);
}

#[test]
fn worked_example_shapes_parse() {
    let v = ok(
        "tools:\n  - { name: get_logs }\n  - { name: delete_pod, destructive: true }\nresources: { cpus: 1.0, memory_mb: 1024 }\n",
    );
    let Value::Seq(tools) = &v.get("tools").unwrap().value else {
        panic!("not a list")
    };
    assert_eq!(
        tools[1].value.get("destructive").unwrap().value,
        Value::Bool(true)
    );
    let res = &v.get("resources").unwrap().value;
    assert_eq!(res.get("cpus").unwrap().value, Value::Float(1.0));
    assert_eq!(res.get("memory_mb").unwrap().value, Value::Int(1024));
    assert_eq!(res.kind(), "mapping");
    assert_eq!(res.get("nope"), None);
    assert_eq!(Value::Int(1).get("x"), None);
}

proptest! {
    #[test]
    fn pol_021_parser_never_panics(s in any::<String>()) {
        // contract: POL-021
        let _ = parse(&file(), &s);
    }

    #[test]
    fn pol_021_parser_never_panics_on_yamlish(s in "[-:{}\\[\\],&*!|>'\" \na-z0-9#?.~]{0,200}") {
        // contract: POL-021
        let _ = parse(&file(), &s);
    }
}
