use crate::parser::get_node_text_slice;
use anyhow::Result;
use std::path::Path;
use tree_sitter::{Language, Node};

/// How search-mode rules are matched against the parse tree.
///
/// `Ast` is the default every language inherits: the prefilter and the final match both
/// run against the resolved "function" name. `Markup` matches against the full text of
/// the candidate node instead, which is what lets a pattern span two attributes or sit
/// inside a `<script>` body — neither of which a name is able to express.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchSemantics {
    Ast,
    Markup,
}

pub trait LanguageSupport: Send + Sync {
    fn name(&self) -> &'static str;
    fn file_extension(&self) -> &'static str;
    fn tree_sitter_language(&self) -> Language;
    fn call_node_types(&self) -> &[&'static str];
    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str>;
    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>>;
    fn search_semantics(&self) -> SearchSemantics {
        SearchSemantics::Ast
    }
    /// Whether rules match the whole file as text, with no grammar of the language's own.
    /// Such a finding carries the whole file as its node, so it is clamped to its matched line.
    fn matches_whole_file(&self) -> bool {
        false
    }
}

pub fn get_language_support(language_name: &str) -> Result<Box<dyn LanguageSupport>> {
    match language_name.to_lowercase().as_str() {
        #[cfg(feature = "python")]
        "python" => Ok(Box::new(PythonLanguage)),
        #[cfg(feature = "java")]
        "java" => Ok(Box::new(JavaLanguage)),
        #[cfg(feature = "javascript")]
        "javascript" | "js" | "jsx" => Ok(Box::new(JavaScriptLanguage)),
        #[cfg(feature = "tsx")]
        "tsx" | "typescript-jsx" => Ok(Box::new(TSXLanguage)),
        #[cfg(feature = "typescript")]
        "typescript" => Ok(Box::new(TypeScriptLanguage)),
        #[cfg(feature = "go")]
        "go" => Ok(Box::new(GoLanguage)),
        #[cfg(feature = "ruby")]
        "ruby" => Ok(Box::new(RubyLanguage)),
        #[cfg(feature = "csharp")]
        "csharp" => Ok(Box::new(CSharpLanguage)),
        #[cfg(feature = "html")]
        "html" => Ok(Box::new(HTMLLanguage)),
        #[cfg(feature = "django")]
        "django" | "django-html" => Ok(Box::new(DjangoTemplateLanguage)),
        #[cfg(feature = "php")]
        "php" => Ok(Box::new(PHPLanguage)),
        #[cfg(feature = "objectscript")]
        "objectscript" => Ok(Box::new(ObjectScriptLanguage::udl())),
        #[cfg(feature = "sql")]
        "sql" => Ok(Box::new(SQLLanguage)),
        #[cfg(feature = "xml")]
        "xml" => Ok(Box::new(TextLanguage { name: "xml", extension: ".xml" })),
        #[cfg(feature = "properties")]
        "properties" => Ok(Box::new(TextLanguage { name: "properties", extension: ".properties" })),
        #[cfg(feature = "config")]
        "config" => Ok(Box::new(TextLanguage { name: "config", extension: ".config" })),
        _ => {
            let mut supported = Vec::new();
            #[cfg(feature = "python")]
            supported.push("python");
            #[cfg(feature = "java")]
            supported.push("java");
            #[cfg(feature = "javascript")]
            supported.push("javascript");
            #[cfg(feature = "tsx")]
            supported.push("tsx");
            #[cfg(feature = "typescript")]
            supported.push("typescript");
            #[cfg(feature = "go")]
            supported.push("go");
            #[cfg(feature = "ruby")]
            supported.push("ruby");
            #[cfg(feature = "csharp")]
            supported.push("csharp");
            #[cfg(feature = "html")]
            supported.push("html");
            #[cfg(feature = "django")]
            supported.push("django");
            #[cfg(feature = "php")]
            supported.push("php");
            #[cfg(feature = "objectscript")]
            supported.push("objectscript");
            #[cfg(feature = "sql")]
            supported.push("sql");
            #[cfg(feature = "xml")]
            supported.push("xml");
            #[cfg(feature = "properties")]
            supported.push("properties");
            #[cfg(feature = "config")]
            supported.push("config");

            anyhow::bail!(
                "Unsupported language: {}. Supported languages: {}",
                language_name,
                supported.join(", ")
            )
        }
    }
}

pub fn get_language_support_for_path(
    language_name: &str,
    path: &Path,
) -> Result<Box<dyn LanguageSupport>> {
    #[cfg(feature = "objectscript")]
    if language_name.eq_ignore_ascii_case("objectscript") {
        let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or_default();
        let grammar =
            if matches!(extension.to_ascii_lowercase().as_str(), "mac" | "inc" | "int" | "rtn") {
                ObjectScriptGrammar::Routine
            } else {
                ObjectScriptGrammar::Udl
            };
        return Ok(Box::new(ObjectScriptLanguage { grammar }));
    }

    get_language_support(language_name)
}

/// Match Django/Jinja filter text so search rules can key off `|safe` even
/// when auto-detect classifies the file as `html` (`.html` → html, not django).
#[cfg(any(feature = "html", feature = "django"))]
fn django_template_name_from_text(text: &str) -> Option<&str> {
    if text.contains("|safe") {
        Some("|safe")
    } else if text.contains("|mark_safe") {
        Some("|mark_safe")
    } else if text.contains("{% autoescape off %}") {
        Some("{% autoescape off %}")
    } else if text.contains("{{") && text.contains("}}") {
        Some("{{")
    } else if text.contains("{% include") {
        Some("{% include")
    } else if text.contains("{{") || text.contains("{%") {
        Some("django_template")
    } else {
        None
    }
}

fn direct_named_child_of_kind<'a>(node: &Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut cursor = node.walk();

    node.named_children(&mut cursor).find(|child| child.kind() == kind)
}

// Python Implementation
#[cfg(feature = "python")]
pub struct PythonLanguage;

#[cfg(feature = "python")]
impl LanguageSupport for PythonLanguage {
    fn name(&self) -> &'static str {
        "python"
    }
    fn file_extension(&self) -> &'static str {
        ".py"
    }
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_python::LANGUAGE.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &["call"]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        node.child_by_field_name("function").map(|child| get_node_text_slice(&child, source))
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        node.child_by_field_name("arguments")
    }
}

// Java Implementation
#[cfg(feature = "java")]
pub struct JavaLanguage;

#[cfg(feature = "java")]
impl LanguageSupport for JavaLanguage {
    fn name(&self) -> &'static str {
        "java"
    }
    fn file_extension(&self) -> &'static str {
        ".java"
    }
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_java::LANGUAGE.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &["method_invocation", "object_creation_expression"]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        match node.kind() {
            "method_invocation" => {
                node.child_by_field_name("name").map(|child| get_node_text_slice(&child, source))
            }
            "object_creation_expression" => {
                node.child_by_field_name("type").map(|child| get_node_text_slice(&child, source))
            }
            _ => None,
        }
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        node.child_by_field_name("arguments")
    }
}

// JavaScript Implementation
#[cfg(feature = "javascript")]
pub struct JavaScriptLanguage;

#[cfg(feature = "javascript")]
impl LanguageSupport for JavaScriptLanguage {
    fn name(&self) -> &'static str {
        "javascript"
    }
    fn file_extension(&self) -> &'static str {
        ".js"
    }
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_javascript::LANGUAGE.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &["call_expression", "new_expression"]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        match node.kind() {
            "call_expression" => node
                .child_by_field_name("function")
                .map(|child| get_node_text_slice(&child, source)),
            "new_expression" => node
                .child_by_field_name("constructor")
                .map(|child| get_node_text_slice(&child, source)),
            _ => None,
        }
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        node.child_by_field_name("arguments")
    }
}

// TSX Implementation
#[cfg(feature = "tsx")]
pub struct TSXLanguage;

#[cfg(feature = "tsx")]
impl LanguageSupport for TSXLanguage {
    fn name(&self) -> &'static str {
        "tsx"
    }
    fn file_extension(&self) -> &'static str {
        ".tsx"
    } // Primary extension, but handles both .ts and .tsx
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_typescript::LANGUAGE_TSX.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &["call_expression", "new_expression", "jsx_expression", "jsx_attribute"]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        match node.kind() {
            "jsx_attribute" => {
                node.child_by_field_name("name").map(|child| get_node_text_slice(&child, source))
            }
            "call_expression" => node
                .child_by_field_name("function")
                .map(|child| get_node_text_slice(&child, source)),
            "new_expression" => node
                .child_by_field_name("constructor")
                .map(|child| get_node_text_slice(&child, source)),
            _ => None,
        }
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        node.child_by_field_name("arguments").or_else(|| node.child_by_field_name("value"))
    }
}

// TypeScript Implementation
#[cfg(feature = "typescript")]
pub struct TypeScriptLanguage;

#[cfg(feature = "typescript")]
impl LanguageSupport for TypeScriptLanguage {
    fn name(&self) -> &'static str {
        "typescript"
    }
    fn file_extension(&self) -> &'static str {
        ".ts"
    }
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &["call_expression", "new_expression"]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        match node.kind() {
            "call_expression" => node
                .child_by_field_name("function")
                .map(|child| get_node_text_slice(&child, source)),
            "new_expression" => node
                .child_by_field_name("constructor")
                .map(|child| get_node_text_slice(&child, source)),
            _ => None,
        }
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        node.child_by_field_name("arguments")
    }
}

// Go Implementation
#[cfg(feature = "go")]
pub struct GoLanguage;

#[cfg(feature = "go")]
impl LanguageSupport for GoLanguage {
    fn name(&self) -> &'static str {
        "go"
    }
    fn file_extension(&self) -> &'static str {
        ".go"
    }
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_go::LANGUAGE.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &["call_expression"]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        node.child_by_field_name("function").map(|function| {
            if function.kind() == "selector_expression" {
                function
                    .child_by_field_name("field")
                    .map(|field| get_node_text_slice(&field, source))
                    .unwrap_or_else(|| get_node_text_slice(&function, source))
            } else {
                get_node_text_slice(&function, source)
            }
        })
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        node.child_by_field_name("arguments")
    }
}

// Ruby Implementation
#[cfg(feature = "ruby")]
pub struct RubyLanguage;

#[cfg(feature = "ruby")]
impl LanguageSupport for RubyLanguage {
    fn name(&self) -> &'static str {
        "ruby"
    }
    fn file_extension(&self) -> &'static str {
        ".rb"
    }
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_ruby::LANGUAGE.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &["method_call", "call"]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        match node.kind() {
            "method_call" | "call" => {
                node.child_by_field_name("method").map(|child| get_node_text_slice(&child, source))
            }
            _ => None,
        }
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        node.child_by_field_name("arguments")
    }
}

// C# Implementation
#[cfg(feature = "csharp")]
pub struct CSharpLanguage;

#[cfg(feature = "csharp")]
impl LanguageSupport for CSharpLanguage {
    fn name(&self) -> &'static str {
        "csharp"
    }
    fn file_extension(&self) -> &'static str {
        ".cs"
    }
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_c_sharp::LANGUAGE.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &["invocation_expression", "object_creation_expression"]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        match node.kind() {
            // `invocation_expression` exposes the callee under the `function` field
            // (there is no `name` field). For `obj.Method(...)` the function is a
            // `member_access_expression`; resolve its `name` child so method-name
            // rules match. Plain `Method(...)` has an identifier function.
            "invocation_expression" => node.child_by_field_name("function").map(|func| {
                if func.kind() == "member_access_expression" {
                    func.child_by_field_name("name")
                        .map(|name| get_node_text_slice(&name, source))
                        .unwrap_or_else(|| get_node_text_slice(&func, source))
                } else {
                    get_node_text_slice(&func, source)
                }
            }),
            "object_creation_expression" => {
                node.child_by_field_name("type").map(|child| get_node_text_slice(&child, source))
            }
            _ => None,
        }
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        node.child_by_field_name("argument_list")
    }
}

// PHP Implementation
#[cfg(feature = "php")]
pub struct PHPLanguage;

#[cfg(feature = "php")]
impl LanguageSupport for PHPLanguage {
    fn name(&self) -> &'static str {
        "php"
    }
    fn file_extension(&self) -> &'static str {
        ".php"
    }
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_php::LANGUAGE_PHP.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &[
            "function_call_expression",
            "member_call_expression",
            "nullsafe_member_call_expression",
            "scoped_call_expression",
            "object_creation_expression",
        ]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        match node.kind() {
            // foo(...) / namespaced\foo(...)
            "function_call_expression" => node
                .child_by_field_name("function")
                .map(|child| get_node_text_slice(&child, source)),
            // $obj->method(...) / $obj?->method(...) / Class::method(...)
            "member_call_expression"
            | "nullsafe_member_call_expression"
            | "scoped_call_expression" => {
                node.child_by_field_name("name").map(|child| get_node_text_slice(&child, source))
            }
            // new Class(...)
            "object_creation_expression" => {
                node.named_child(0).map(|child| get_node_text_slice(&child, source))
            }
            _ => None,
        }
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        node.child_by_field_name("arguments")
    }
}

#[cfg(feature = "objectscript")]
#[derive(Clone, Copy)]
enum ObjectScriptGrammar {
    Udl,
    Routine,
}

#[cfg(feature = "objectscript")]
pub struct ObjectScriptLanguage {
    grammar: ObjectScriptGrammar,
}

#[cfg(feature = "objectscript")]
impl ObjectScriptLanguage {
    fn udl() -> Self {
        Self { grammar: ObjectScriptGrammar::Udl }
    }
}

#[cfg(feature = "objectscript")]
impl LanguageSupport for ObjectScriptLanguage {
    fn name(&self) -> &'static str {
        "objectscript"
    }

    fn file_extension(&self) -> &'static str {
        ".cls"
    }

    fn tree_sitter_language(&self) -> Language {
        match self.grammar {
            ObjectScriptGrammar::Udl => tree_sitter_objectscript::LANGUAGE_OBJECTSCRIPT_UDL.into(),
            ObjectScriptGrammar::Routine => {
                tree_sitter_objectscript_routine::LANGUAGE_OBJECTSCRIPT_ROUTINE.into()
            }
        }
    }

    fn call_node_types(&self) -> &[&'static str] {
        &[
            "class_method_call",
            "oref_method",
            "superclass_method_call",
            "extrinsic_function",
            "system_defined_function",
            "routine_tag_call",
            "command_xecute",
        ]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        match node.kind() {
            "class_method_call" | "oref_method" => direct_named_child_of_kind(node, "method_name")
                .map(|child| get_node_text_slice(&child, source)),
            "extrinsic_function" | "routine_tag_call" => {
                direct_named_child_of_kind(node, "line_ref")
                    .map(|child| get_node_text_slice(&child, source))
            }
            "superclass_method_call" => Some("##SUPER"),
            "command_xecute" => Some("XECUTE"),
            "system_defined_function" => {
                let text = get_node_text_slice(node, source);
                Some(text.split_once('(').map_or(text, |(name, _)| name))
            }
            _ => None,
        }
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        match node.kind() {
            "class_method_call"
            | "oref_method"
            | "superclass_method_call"
            | "extrinsic_function"
            | "routine_tag_call" => direct_named_child_of_kind(node, "method_args"),
            "command_xecute" => direct_named_child_of_kind(node, "xecute_argument"),
            "system_defined_function" => node.named_child(0),
            _ => None,
        }
    }
}

// HTML Implementation
#[cfg(feature = "html")]
pub struct HTMLLanguage;

#[cfg(feature = "html")]
impl LanguageSupport for HTMLLanguage {
    fn search_semantics(&self) -> SearchSemantics {
        SearchSemantics::Markup
    }

    fn name(&self) -> &'static str {
        "html"
    }
    fn file_extension(&self) -> &'static str {
        ".html"
    }
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_html::LANGUAGE.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &["attribute", "start_tag", "script_element", "element", "text"]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        // The tree-sitter HTML grammar (v0.23) does not label child nodes with
        // fields, so `child_by_field_name` returns None for attributes/tags. Fall
        // back to the named child (`attribute_name` / `tag_name`) so directive
        // names like `th:utext`, `th:replace`, or tag names like `textarea`
        // resolve as the matchable "function" name for search rules.
        match node.kind() {
            "text" => django_template_name_from_text(get_node_text_slice(node, source)),
            "attribute" => {
                let attr_text = get_node_text_slice(node, source);
                django_template_name_from_text(attr_text).or_else(|| {
                    node.child_by_field_name("name")
                        .or_else(|| {
                            crate::common::CommonUtils::find_child(node, |c| {
                                c.kind() == "attribute_name"
                            })
                        })
                        .map(|child| get_node_text_slice(&child, source))
                })
            }
            "start_tag" | "element" => node
                .child_by_field_name("name")
                .or_else(|| {
                    crate::common::CommonUtils::find_child(node, |c| c.kind() == "tag_name")
                })
                .map(|child| get_node_text_slice(&child, source)),
            "script_element" => Some("script"),
            _ => None,
        }
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        if node.kind() == "text" {
            return Some(*node);
        }
        if node.kind() == "attribute" {
            if let Some(value_node) = node.child_by_field_name("value") {
                return Some(value_node);
            }

            // Fallback: look for value-like children
            for i in 0..node.child_count() {
                if let Some(child) = node.child(i as u32) {
                    match child.kind() {
                        "attribute_value" | "quoted_attribute_value" | "string" => {
                            return Some(child);
                        }
                        _ => continue,
                    }
                }
            }
        }

        node.child_by_field_name("value")
    }
}

// Django Template Implementation
#[cfg(feature = "django")]
pub struct DjangoTemplateLanguage;

#[cfg(feature = "django")]
impl LanguageSupport for DjangoTemplateLanguage {
    fn search_semantics(&self) -> SearchSemantics {
        SearchSemantics::Markup
    }

    fn name(&self) -> &'static str {
        "django"
    }
    fn file_extension(&self) -> &'static str {
        ".html"
    }
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_html::LANGUAGE.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &["attribute", "text", "script_element"]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        match node.kind() {
            "text" => django_template_name_from_text(get_node_text_slice(node, source)),
            "attribute" => {
                let attr_text = get_node_text_slice(node, source);
                django_template_name_from_text(attr_text).or_else(|| {
                    node.child_by_field_name("name")
                        .map(|child| get_node_text_slice(&child, source))
                })
            }
            "script_element" => Some("script"),
            _ => None,
        }
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        match node.kind() {
            "text" => Some(*node),
            "attribute" => {
                if let Some(value_node) = node.child_by_field_name("value") {
                    return Some(value_node);
                }
                for i in 0..node.child_count() {
                    if let Some(child) = node.child(i as u32) {
                        match child.kind() {
                            "attribute_value" | "quoted_attribute_value" | "string" => {
                                return Some(child);
                            }
                            _ => continue,
                        }
                    }
                }
                None
            }
            _ => node.child_by_field_name("value"),
        }
    }
}

// SQL, XML, properties and config — text-based matching; the JS grammar is a no-op host.
// `call_node_types()` names the parse-tree root, so `traverse_calls_only` yields
// exactly one node per file and `get_function_name` hands rules the whole file
// as the text to match against.
#[cfg(any(feature = "sql", feature = "xml", feature = "properties", feature = "config"))]
pub struct TextLanguage {
    name: &'static str,
    extension: &'static str,
}

#[cfg(any(feature = "sql", feature = "xml", feature = "properties", feature = "config"))]
impl LanguageSupport for TextLanguage {
    fn name(&self) -> &'static str {
        self.name
    }
    fn file_extension(&self) -> &'static str {
        self.extension
    }
    fn matches_whole_file(&self) -> bool {
        true
    }
    fn tree_sitter_language(&self) -> Language {
        tree_sitter_javascript::LANGUAGE.into()
    }
    fn call_node_types(&self) -> &[&'static str] {
        &["program"]
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        let text = &source[node.start_byte()..node.end_byte()];
        std::str::from_utf8(text).ok()
    }

    fn get_arguments_node<'a>(&self, _node: &'a Node) -> Option<Node<'a>> {
        None // Not used for simple text matching
    }
}

#[cfg(feature = "sql")]
static SQL_TEXT: TextLanguage = TextLanguage { name: "sql", extension: ".sql" };

/// SQL as its own type, as released before `TextLanguage` existed. Kept for callers that
/// import or construct it; removing it is for a minor release.
#[cfg(feature = "sql")]
pub struct SQLLanguage;

#[cfg(feature = "sql")]
impl LanguageSupport for SQLLanguage {
    fn name(&self) -> &'static str {
        SQL_TEXT.name()
    }
    fn file_extension(&self) -> &'static str {
        SQL_TEXT.file_extension()
    }
    fn matches_whole_file(&self) -> bool {
        SQL_TEXT.matches_whole_file()
    }
    fn tree_sitter_language(&self) -> Language {
        SQL_TEXT.tree_sitter_language()
    }
    fn call_node_types(&self) -> &[&'static str] {
        SQL_TEXT.call_node_types()
    }

    fn get_function_name<'a>(&self, node: &Node, source: &'a [u8]) -> Option<&'a str> {
        SQL_TEXT.get_function_name(node, source)
    }

    fn get_arguments_node<'a>(&self, node: &'a Node) -> Option<Node<'a>> {
        SQL_TEXT.get_arguments_node(node)
    }
}
