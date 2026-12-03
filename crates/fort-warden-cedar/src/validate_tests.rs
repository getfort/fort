use super::*;
use crate::engine::tests::fixture;

#[test]
fn entities_follow_the_schema_shapes() {
    let ir = fixture("example-b");
    let entities = static_entities(&ir).unwrap();
    let project = entities
        .iter()
        .find(|e| e.uid().type_name().to_string() == "Fort::Tools::Project")
        .unwrap();
    assert!(
        project.attr("name").is_none(),
        "the schema declares `entity Project;`"
    );
    let tools = entities
        .iter()
        .filter(|e| e.uid().type_name().to_string() == "Fort::Tools::Tool")
        .count();
    let declared: usize = ir
        .projects
        .values()
        .flat_map(|p| p.tool_servers.values())
        .map(|s| s.tools.len())
        .sum();
    assert_eq!(tools, declared);
    assert!(uid("Agent", "support/support-triage").is_ok());
}
