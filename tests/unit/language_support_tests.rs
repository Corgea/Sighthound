use sighthound::language::get_language_support;
use sighthound::parser::{LanguageParser, get_node_text};
use tree_sitter::Node;

#[cfg(test)]
mod language_support_tests {
    use super::*;

    /// Depth-first search for the first descendant of `node` (including `node`
    /// itself) whose text contains `needle` and whose kind is `kind`.
    fn find_node_containing<'a>(
        node: Node<'a>,
        kind: &str,
        source: &[u8],
        needle: &str,
    ) -> Option<Node<'a>> {
        if node.kind() == kind && get_node_text(&node, source).contains(needle) {
            return Some(node);
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if let Some(found) = find_node_containing(child, kind, source, needle) {
                return Some(found);
            }
        }
        None
    }

    /// Depth-first search for the first descendant of `node` (including `node`
    /// itself) with the given `kind`, regardless of content.
    fn find_node_of_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
        if node.kind() == kind {
            return Some(node);
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if let Some(found) = find_node_of_kind(child, kind) {
                return Some(found);
            }
        }
        None
    }

    fn parse(language: &str, source: &str) -> (tree_sitter::Tree, Vec<u8>) {
        let mut parser = LanguageParser::new(language).expect("language support available");
        let bytes = source.as_bytes().to_vec();
        let tree = parser.parse(&bytes).expect("parse should succeed");
        (tree, bytes)
    }

    // ---- Django `get_function_name` (text node pattern matching) ----

    #[test]
    fn django_text_node_detects_safe_filter() {
        let support = get_language_support("django").unwrap();
        let (tree, source) = parse("django", "<p>{{ note|safe }}</p>");
        let node = find_node_containing(tree.root_node(), "text", &source, "|safe")
            .expect("expected a text node containing |safe");
        assert_eq!(support.get_function_name(&node, &source), Some("|safe"));
    }

    #[test]
    fn django_text_node_detects_mark_safe_filter() {
        let support = get_language_support("django").unwrap();
        let (tree, source) = parse("django", "<p>{{ note|mark_safe }}</p>");
        let node = find_node_containing(tree.root_node(), "text", &source, "|mark_safe")
            .expect("expected a text node containing |mark_safe");
        assert_eq!(support.get_function_name(&node, &source), Some("|mark_safe"));
    }

    #[test]
    fn django_text_node_detects_autoescape_off() {
        let support = get_language_support("django").unwrap();
        let (tree, source) =
            parse("django", "<p>{% autoescape off %}{{ note }}{% endautoescape %}</p>");
        let node = find_node_containing(tree.root_node(), "text", &source, "autoescape off")
            .expect("expected a text node containing the autoescape tag");
        assert_eq!(support.get_function_name(&node, &source), Some("{% autoescape off %}"));
    }

    #[test]
    fn django_text_node_detects_variable_interpolation() {
        let support = get_language_support("django").unwrap();
        let (tree, source) = parse("django", "<p>{{ username }}</p>");
        let node = find_node_containing(tree.root_node(), "text", &source, "{{")
            .expect("expected a text node containing {{");
        assert_eq!(support.get_function_name(&node, &source), Some("{{"));
    }

    #[test]
    fn django_text_node_detects_include_tag() {
        let support = get_language_support("django").unwrap();
        let (tree, source) = parse("django", "<div>{% include \"partial.html\" %}</div>");
        let node = find_node_containing(tree.root_node(), "text", &source, "{% include")
            .expect("expected a text node containing {% include");
        assert_eq!(support.get_function_name(&node, &source), Some("{% include"));
    }

    #[test]
    fn django_text_node_detects_generic_tag() {
        let support = get_language_support("django").unwrap();
        let (tree, source) =
            parse("django", "<div>{% if user.is_authenticated %}hi{% endif %}</div>");
        let node = find_node_containing(tree.root_node(), "text", &source, "{% if")
            .expect("expected a text node containing {% if");
        assert_eq!(support.get_function_name(&node, &source), Some("django_template"));
    }

    #[test]
    fn django_text_node_with_no_template_syntax_is_none() {
        let support = get_language_support("django").unwrap();
        let (tree, source) = parse("django", "<p>plain text with no template syntax</p>");
        let node = find_node_containing(tree.root_node(), "text", &source, "plain text")
            .expect("expected a plain text node");
        assert_eq!(support.get_function_name(&node, &source), None);
    }

    #[test]
    fn django_attribute_node_has_no_name_field_in_current_grammar() {
        // Unlike `HTMLLanguage::get_function_name`, the Django "attribute" arm
        // looks up `child_by_field_name("name")` with no `attribute_name`
        // fallback. The tree-sitter HTML grammar (v0.23) does not label
        // attribute children with fields at all, so this lookup is always
        // `None` today; this test documents that real, current behavior.
        let support = get_language_support("django").unwrap();
        let (tree, source) = parse("django", "<div data-role=\"panel\"></div>");
        let node =
            find_node_of_kind(tree.root_node(), "attribute").expect("expected an attribute node");
        assert_eq!(support.get_function_name(&node, &source), None);
    }

    #[test]
    fn django_script_element_returns_script() {
        let support = get_language_support("django").unwrap();
        let (tree, source) = parse("django", "<script>alert(1)</script>");
        let node = find_node_of_kind(tree.root_node(), "script_element")
            .expect("expected a script_element node");
        assert_eq!(support.get_function_name(&node, &source), Some("script"));
    }

    #[test]
    fn django_unmatched_node_kind_returns_none() {
        let support = get_language_support("django").unwrap();
        let (tree, source) = parse("django", "<div><span>x</span></div>");
        // `element` is not one of the matched kinds (text/attribute/script_element).
        let node =
            find_node_of_kind(tree.root_node(), "element").expect("expected an element node");
        assert_eq!(support.get_function_name(&node, &source), None);
    }

    // ---- Django `get_arguments_node` ----

    #[test]
    fn django_arguments_node_for_text_is_itself() {
        let support = get_language_support("django").unwrap();
        let (tree, source) = parse("django", "<p>{{ note|safe }}</p>");
        let node = find_node_containing(tree.root_node(), "text", &source, "note")
            .expect("expected a text node");
        let args = support.get_arguments_node(&node).expect("text node yields itself");
        assert_eq!(args.kind(), "text");
        assert_eq!(get_node_text(&args, &source), get_node_text(&node, &source));
    }

    #[test]
    fn django_arguments_node_for_quoted_attribute_value() {
        let support = get_language_support("django").unwrap();
        let (tree, source) = parse("django", "<div data-role=\"panel\"></div>");
        let node =
            find_node_of_kind(tree.root_node(), "attribute").expect("expected an attribute node");
        let args = support.get_arguments_node(&node).expect("attribute has a value");
        assert!(matches!(args.kind(), "quoted_attribute_value" | "attribute_value"));
        assert!(get_node_text(&args, &source).contains("panel"));
    }

    #[test]
    fn django_arguments_node_for_valueless_attribute_is_none() {
        let support = get_language_support("django").unwrap();
        let (tree, _source) = parse("django", "<input disabled>");
        let node =
            find_node_of_kind(tree.root_node(), "attribute").expect("expected an attribute node");
        assert_eq!(support.get_arguments_node(&node), None);
    }

    #[test]
    fn django_arguments_node_for_other_kind_falls_back_to_value_field() {
        let support = get_language_support("django").unwrap();
        let (tree, _source) = parse("django", "<div><span>x</span></div>");
        let node =
            find_node_of_kind(tree.root_node(), "element").expect("expected an element node");
        // `element` has no `value` field in the HTML grammar.
        assert_eq!(support.get_arguments_node(&node), None);
    }

    // ---- SQL registry wiring ----
    //
    // SQL vanished from `main` once already because nothing under `tests/` referenced
    // it. These three tests pin the registries themselves — language lookup, extension
    // detection, and the embedded rule pack — so a second silent disappearance fails
    // here rather than in production.

    #[cfg(feature = "sql")]
    #[test]
    fn sql_language_support_reports_text_matching_shape() {
        let support = get_language_support("sql").expect("sql language support available");
        assert_eq!(support.name(), "sql");
        assert_eq!(support.file_extension(), ".sql");
        // Naming the parse-tree root makes `traverse_calls_only` yield exactly one node
        // per file, which is what turns the AST scanner into a whole-file text scanner.
        assert_eq!(support.call_node_types(), ["program"]);
    }

    // 0.1.3 exported this type; callers import and construct it.
    #[cfg(feature = "sql")]
    #[test]
    fn sql_language_type_stays_constructible() {
        use sighthound::language::{LanguageSupport, SQLLanguage};

        let direct = SQLLanguage;
        let registered = get_language_support("sql").expect("sql language support available");
        assert_eq!(direct.name(), registered.name());
        assert_eq!(direct.file_extension(), registered.file_extension());
        assert_eq!(direct.call_node_types(), registered.call_node_types());
        assert!(direct.matches_whole_file());
    }

    #[cfg(feature = "sql")]
    #[test]
    fn sql_extensions_detect_as_sql() {
        use sighthound::scanner::utils::detect_language_from_path;
        use std::path::Path;

        for name in ["a.sql", "a.ddl", "a.dml"] {
            assert_eq!(
                detect_language_from_path(Path::new(name)),
                Some("sql"),
                "{name} should be detected as sql"
            );
        }
    }

    #[cfg(feature = "sql")]
    #[test]
    fn sql_embedded_rules_include_both_injection_rules() {
        use sighthound::rules::Rules;

        let rules =
            Rules::load_embedded_rules("sql", None).expect("embedded sql rules should load");
        let ids: Vec<&str> = rules.rules.iter().filter_map(|r| r.id.as_deref()).collect();
        // Assert on identity, not on a count: the pack may grow, but losing either of
        // these is the regression worth catching. `sql-injection-002` carries the `||`
        // pattern at Low/Low that `sql-injection-001` used to report as Critical.
        for id in ["sql-injection-001", "sql-injection-002"] {
            assert!(ids.contains(&id), "embedded sql rules should contain {id}, got {ids:?}");
        }
    }

    // ---- XML / properties / config registry wiring ----
    //
    // Ported from the 0.1.2 fork fusion vendors. Like SQL, these pin the registries so a
    // pack that silently drops out of `main` fails here, not in production.

    #[cfg(all(feature = "xml", feature = "properties", feature = "config"))]
    #[test]
    fn text_matched_ports_report_text_matching_shape() {
        for (name, ext) in [("xml", ".xml"), ("properties", ".properties"), ("config", ".config")] {
            let support = get_language_support(name).expect("language support available");
            assert_eq!(support.name(), name);
            assert_eq!(support.file_extension(), ext);
            assert_eq!(support.call_node_types(), ["program"]);
            assert!(support.matches_whole_file(), "{name} is matched as whole-file text");
        }
    }

    #[cfg(all(feature = "xml", feature = "properties", feature = "config"))]
    #[test]
    fn text_matched_port_extensions_are_detected() {
        use sighthound::scanner::utils::detect_language_from_path;
        use std::path::Path;

        let cases = [
            ("xml", &["xml", "xsd", "xsl", "xslt", "wsdl", "svg", "pom"][..]),
            ("properties", &["properties", "props"][..]),
            ("config", &["config", "conf", "cfg", "ini", "env", "json", "yaml", "yml", "toml"][..]),
        ];
        for (language, exts) in cases {
            for ext in exts {
                let name = format!("a.{ext}");
                assert_eq!(detect_language_from_path(Path::new(&name)), Some(language), "{name}");
            }
        }
    }

    #[cfg(all(feature = "xml", feature = "properties", feature = "config"))]
    #[test]
    fn text_matched_port_embedded_rules_load() {
        use sighthound::rules::Rules;

        for (language, id) in [
            ("xml", "xml-xxe-001"),
            ("properties", "props-crypto-001"),
            ("config", "config-http-001"),
        ] {
            let rules = Rules::load_embedded_rules(language, None).expect("embedded rules load");
            let ids: Vec<&str> = rules.rules.iter().filter_map(|r| r.id.as_deref()).collect();
            assert!(
                ids.contains(&id),
                "embedded {language} rules should contain {id}, got {ids:?}"
            );
        }
    }

    // Every rule that lists an extension must load for the language that extension is
    // detected as, or auto-detect never runs it (properties and XML rules list `.config`,
    // `.cfg`, `.ini`, ... which are detected as `config`).
    #[cfg(all(feature = "xml", feature = "properties", feature = "config"))]
    #[test]
    fn text_matched_port_rules_load_for_every_extension_they_list() {
        use sighthound::rules::Rules;
        use sighthound::scanner::utils::detect_language_from_path;
        use std::path::Path;

        for pack in ["xml", "properties", "config"] {
            let pack_rules = Rules::load_embedded_rules(pack, None).expect("embedded rules load");
            for rule in pack_rules.rules.iter().filter(|r| {
                r.id.as_deref().is_some_and(|id| {
                    id.starts_with(pack) || (pack == "properties" && id.starts_with("props-"))
                })
            }) {
                let id = rule.id.as_deref().unwrap();
                let extensions = rule.file_types.as_ref().and_then(|f| f.extensions.as_ref());
                for ext in extensions.into_iter().flatten() {
                    let language = detect_language_from_path(Path::new(&format!("a{ext}")))
                        .unwrap_or_else(|| panic!("{id}: {ext} is not detected"));
                    let loaded = Rules::load_embedded_rules(language, None).expect("rules load");
                    assert!(
                        loaded.rules.iter().any(|r| r.id.as_deref() == Some(id)),
                        "{id} lists {ext}, detected as {language}, but does not load for it"
                    );
                }
            }
        }
    }

    // ---- HTML `get_arguments_node` ----

    #[test]
    fn html_arguments_node_for_quoted_attribute_value() {
        let support = get_language_support("html").unwrap();
        let (tree, source) = parse("html", "<div class=\"container\"></div>");
        let node =
            find_node_of_kind(tree.root_node(), "attribute").expect("expected an attribute node");
        let args = support.get_arguments_node(&node).expect("attribute has a value");
        assert!(get_node_text(&args, &source).contains("container"));
    }

    #[test]
    fn html_arguments_node_for_valueless_attribute_is_none() {
        let support = get_language_support("html").unwrap();
        let (tree, _source) = parse("html", "<input disabled>");
        let node =
            find_node_of_kind(tree.root_node(), "attribute").expect("expected an attribute node");
        assert_eq!(support.get_arguments_node(&node), None);
    }

    #[test]
    fn html_arguments_node_for_non_attribute_is_none() {
        let support = get_language_support("html").unwrap();
        let (tree, _source) = parse("html", "<div><span>x</span></div>");
        let node =
            find_node_of_kind(tree.root_node(), "element").expect("expected an element node");
        assert_eq!(support.get_arguments_node(&node), None);
    }
}
