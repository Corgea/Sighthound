use anyhow::{Context, Result};
use include_dir::{Dir, include_dir};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::common::CommonUtils;
use crate::language::LanguageSupport;

// Re-export for backward compatibility
pub use crate::models::{Condition, FileTypes, UnifiedRule};

pub(crate) const FRONTEND_DOM_XSS_TAINT_RULE_ID: &str = "js-dom-xss-taint-001";

pub(crate) fn is_frontend_dom_xss_taint_rule(rule: &UnifiedRule) -> bool {
    rule.id.as_deref() == Some(FRONTEND_DOM_XSS_TAINT_RULE_ID)
}

// Embedded rule directories - every `.ron` rule document under each language dir is
// embedded at compile time. New rule files auto-wire: drop a `.ron` into the relevant
// dir and it loads with no edits here. `exclusion_patterns.ron` uses a different RON
// schema (see `ExclusionPatterns`) and is skipped at load time in `parse_embedded_dir`.
static RULES_PYTHON: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/python");
// Always-on JavaScript/TypeScript rules (frontend + Node backend).
static RULES_JAVASCRIPT: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/javascript");
// Additional backend JS rules, loaded only when code_type is not "frontend".
static RULES_BACKEND_JAVASCRIPT: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/backend_javascript");
static RULES_JAVA: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/java");
static RULES_CSHARP: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/csharp");
static RULES_GO: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/go");
static RULES_RUBY: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/ruby");
static RULES_HTML: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/html");
static RULES_PHP: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/php");
static RULES_OBJECTSCRIPT: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/objectscript");
static RULES_SQL: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/sql");
static RULES_XML: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/xml");
static RULES_PROPERTIES: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/properties");
static RULES_CONFIG: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules/config");

/// Embedded rule pack per language: the languages it serves, the pack, and its label for
/// errors. `load_embedded_rules` adds the JavaScript backend pack on top.
static EMBEDDED_PACKS: &[(&[&str], &Dir<'static>, &str)] = &[
    (&["python"], &RULES_PYTHON, "Python"),
    (&["javascript", "tsx", "typescript"], &RULES_JAVASCRIPT, "JavaScript"),
    (&["java"], &RULES_JAVA, "Java"),
    (&["csharp"], &RULES_CSHARP, "C#"),
    (&["go"], &RULES_GO, "Go"),
    (&["ruby"], &RULES_RUBY, "Ruby"),
    (&["html", "django"], &RULES_HTML, "HTML"),
    (&["php"], &RULES_PHP, "PHP"),
    (&["objectscript"], &RULES_OBJECTSCRIPT, "ObjectScript"),
    (&["sql"], &RULES_SQL, "SQL"),
    (&["xml"], &RULES_XML, "XML"),
    (&["properties"], &RULES_PROPERTIES, "properties"),
    (&["config"], &RULES_CONFIG, "config"),
];

/// Rule packs a language loads beyond its own: packs whose rules also list some of its
/// extensions (properties rules cover `.cfg`, `.ini`, `.env`, ...; XML rules cover
/// `.config`). Each rule's `file_types` still decides which files it scans. Shared by the
/// embedded and file-rule loaders.
pub fn shared_rule_packs(language: &str) -> &'static [&'static str] {
    match language {
        "config" => &["properties", "xml"],
        _ => &[],
    }
}

// Structure for centralized exclusion patterns
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ExclusionPatterns {
    pub frontend_exclusions: Option<Vec<String>>,
    pub backend_exclusions: Option<Vec<String>>,
    pub common_exclusions: Option<Vec<String>>,
}

impl ExclusionPatterns {
    pub fn load_from_file(file_path: &str) -> Result<Self> {
        let content = fs::read_to_string(file_path)
            .context(format!("Failed to read exclusion patterns file: {}", file_path))?;

        ron::from_str(&content).context("Failed to parse exclusion patterns RON")
    }

    pub fn get_patterns(&self, pattern_type: &str) -> Vec<String> {
        match pattern_type {
            "frontend" => {
                let mut patterns = Vec::new();
                if let Some(common) = &self.common_exclusions {
                    patterns.extend(common.clone());
                }
                if let Some(frontend) = &self.frontend_exclusions {
                    patterns.extend(frontend.clone());
                }
                patterns
            }
            "backend" => {
                let mut patterns = Vec::new();
                if let Some(common) = &self.common_exclusions {
                    patterns.extend(common.clone());
                }
                if let Some(backend) = &self.backend_exclusions {
                    patterns.extend(backend.clone());
                }
                patterns
            }
            "common" => self.common_exclusions.clone().unwrap_or_default(),
            _ => Vec::new(),
        }
    }
}

// Simple injection pattern checking for basic patterns
pub fn check_for_injection_pattern(text: &str, _language_support: &dyn LanguageSupport) -> bool {
    // Basic injection indicators that are language-agnostic
    let basic_patterns = [
        ";",
        "&&",
        "||",
        "`",
        "$(", // Command separators/chaining
        "eval(",
        "exec(",
        "system(", // Dangerous functions
        "{{",
        "{%", // Template injection
        "javascript:",
        "data:", // URL schemes
    ];

    basic_patterns.iter().any(|&pattern| text.contains(pattern))
}

// Simplified Rules structure - only unified rules
#[derive(Debug, Deserialize, Serialize, Default)]
pub struct Rules {
    #[serde(default)]
    pub rules: Vec<UnifiedRule>,
}

impl Rules {
    /// Parse every embedded `.ron` rule document in `dir` into `Rules` instances.
    ///
    /// Files are sorted by name for deterministic rule order. `exclusion_patterns.ron`
    /// uses a different RON schema (`ExclusionPatterns`) and is skipped.
    fn parse_embedded_dir(dir: &Dir, language: &str) -> Result<Vec<Self>> {
        let mut files: Vec<_> = dir
            .files()
            .filter(|file| {
                let path = file.path();
                path.extension().and_then(|ext| ext.to_str()) == Some("ron")
                    && path.file_name().and_then(|name| name.to_str())
                        != Some("exclusion_patterns.ron")
            })
            .collect();
        files.sort_by(|a, b| a.path().cmp(b.path()));

        let mut parsed = Vec::with_capacity(files.len());
        for file in files {
            let filename = file.path().display();
            let content = file.contents_utf8().with_context(|| {
                format!("Embedded {} rule {} is not valid UTF-8", language, filename)
            })?;
            let rules: Rules = ron::from_str(content).with_context(|| {
                format!("Failed to parse embedded {} rule {}", language, filename)
            })?;
            parsed.push(rules);
        }
        Ok(parsed)
    }

    /// Load embedded rules for a specific language
    pub fn load_embedded_rules(language: &str, code_type: Option<&str>) -> Result<Self> {
        let pack = |name: &str| {
            EMBEDDED_PACKS
                .iter()
                .find(|(languages, ..)| languages.contains(&name))
                .map(|(_, pack, label)| (*pack, *label))
        };
        let Some((own_pack, own_label)) = pack(language) else {
            return Err(anyhow::anyhow!("No embedded rules available for language: {}", language));
        };
        let mut all_rules = Self::parse_embedded_dir(own_pack, own_label)?;
        for (shared_pack, shared_label) in
            shared_rule_packs(language).iter().filter_map(|s| pack(s))
        {
            all_rules.extend(Self::parse_embedded_dir(shared_pack, shared_label)?);
        }

        // Legacy backend JS rules load only when explicitly non-frontend,
        // matching the file-rules auto-detect path the benchmark measured.
        if matches!(language, "javascript" | "tsx" | "typescript")
            && code_type.is_some_and(|ct| ct != "frontend")
        {
            all_rules
                .extend(Self::parse_embedded_dir(&RULES_BACKEND_JAVASCRIPT, "JavaScript backend")?);
        }

        // HTML also carries the JavaScript pack's DOM-XSS taint rule for its <script> blocks.
        if matches!(language, "html" | "django") {
            let javascript_rules =
                Self::merge_rules(Self::parse_embedded_dir(&RULES_JAVASCRIPT, "JavaScript")?)?;
            let embedded_dom_xss_rule =
                javascript_rules.frontend_dom_xss_rule_only().ok_or_else(|| {
                    anyhow::anyhow!("Canonical frontend DOM-XSS taint rule is missing")
                })?;
            all_rules.push(embedded_dom_xss_rule);
        }

        if all_rules.is_empty() {
            return Ok(Self::default());
        }

        Self::merge_rules(all_rules)
    }

    /// Load embedded rules for all detected languages
    pub fn load_all_embedded_rules(languages: &[String], code_type: Option<&str>) -> Result<Self> {
        let mut all_rules = Vec::new();

        for language in languages {
            match Self::load_embedded_rules(language, code_type) {
                Ok(rules) => all_rules.push(rules),
                Err(e) => {
                    // Log warning but continue with other languages
                    eprintln!("Warning: Failed to load embedded rules for {}: {}", language, e);
                }
            }
        }

        if all_rules.is_empty() {
            return Err(anyhow::anyhow!(
                "No embedded rules found for any of the detected languages"
            ));
        }

        let mut merged = Self::merge_rules(all_rules)?;
        merged.dedupe_frontend_dom_xss_rule();
        Ok(merged)
    }

    pub fn dedupe_frontend_dom_xss_rule(&mut self) {
        let mut seen = false;
        self.rules.retain(|rule| {
            if !is_frontend_dom_xss_taint_rule(rule) {
                return true;
            }
            let keep = !seen;
            seen = true;
            keep
        });
    }

    pub fn frontend_dom_xss_rule_only(&self) -> Option<Self> {
        self.rules
            .iter()
            .find(|rule| is_frontend_dom_xss_taint_rule(rule))
            .map(|rule| Self { rules: vec![rule.clone()] })
    }

    pub fn load_from_file(rules_file: &str) -> Result<Self> {
        let content = fs::read_to_string(rules_file)
            .context(format!("Failed to read rules file: {}", rules_file))?;

        let path = Path::new(rules_file);
        let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("").to_lowercase();

        match extension.as_str() {
            "ron" => ron::from_str(&content).context("Failed to parse rules RON"),
            _ => Err(anyhow::anyhow!(
                "Unsupported file format. Only .ron files are supported for rules."
            )),
        }
    }

    /// Load rules from a file or directory
    /// If path is a file, loads that single RON file
    /// If path is a directory, loads all .ron files and merges them
    pub fn load_from_path(rules_path: &str) -> Result<Self> {
        let path = Path::new(rules_path);

        if path.is_file() {
            Self::load_from_file(rules_path)
        } else if path.is_dir() {
            Self::load_from_directory(rules_path)
        } else {
            Err(anyhow::anyhow!("Rules path '{}' is neither a file nor a directory", rules_path))
        }
    }

    /// Load all .ron files from a directory and merge them
    pub fn load_from_directory(rules_dir: &str) -> Result<Self> {
        let dir_path = Path::new(rules_dir);

        if !dir_path.is_dir() {
            return Err(anyhow::anyhow!("Path '{}' is not a directory", rules_dir));
        }

        let entries =
            fs::read_dir(dir_path).context(format!("Failed to read directory: {}", rules_dir))?;

        let mut all_rules = Vec::new();
        let mut loaded_files = Vec::new();

        for entry in entries {
            let entry = entry.context("Failed to read directory entry")?;
            let file_path = entry.path();

            // Only process .ron files
            if let Some(extension) = file_path.extension() {
                let ext_str = extension.to_string_lossy().to_lowercase();
                if ext_str == "ron" {
                    let file_path_str = file_path.to_string_lossy();

                    match Self::load_from_file(&file_path_str) {
                        Ok(rules) => {
                            all_rules.push(rules);
                            loaded_files.push(file_path_str.to_string());
                        }
                        Err(e) => {
                            eprintln!(
                                "Warning: Failed to load rules from {}: {}",
                                file_path_str, e
                            );
                        }
                    }
                }
            }
        }

        if all_rules.is_empty() {
            return Err(anyhow::anyhow!(
                "No valid .ron rules files found in directory: {}",
                rules_dir
            ));
        }

        // Merge all rules into a single Rules instance
        Self::merge_rules(all_rules)
    }

    /// Merge multiple Rules instances into one
    pub fn merge_rules(rules_list: Vec<Self>) -> Result<Self> {
        if rules_list.is_empty() {
            return Ok(Self::default());
        }

        let mut merged = Self::default();

        for rules in rules_list {
            merged.rules.extend(rules.rules);
        }

        Ok(merged)
    }

    /// Get all search mode rules
    pub fn get_search_rules(&self) -> Vec<&UnifiedRule> {
        self.rules.iter().filter(|rule| rule.is_search_rule()).collect()
    }

    /// Get all taint mode rules
    pub fn get_taint_rules(&self) -> Vec<&UnifiedRule> {
        self.rules.iter().filter(|rule| rule.is_taint_rule()).collect()
    }

    /// Count total number of rules
    pub fn count_rules(&self) -> usize {
        self.rules.len()
    }

    /// Get rules by category
    pub fn get_rules_by_category(&self, category: &str) -> Vec<&UnifiedRule> {
        self.rules
            .iter()
            .filter(|rule| rule.category.as_ref().map(|c| c == category).unwrap_or(false))
            .collect()
    }

    /// Apply centralized exclusion patterns to all rules
    pub fn apply_centralized_exclusions(
        &mut self,
        exclusion_patterns: &ExclusionPatterns,
        pattern_type: &str,
    ) {
        let patterns = exclusion_patterns.get_patterns(pattern_type);

        for rule in &mut self.rules {
            if let Some(file_types) = &mut rule.file_types {
                // If rule doesn't have exclusion patterns, add the centralized ones
                if file_types.exclude_patterns.is_none() {
                    file_types.exclude_patterns = Some(patterns.clone());
                } else {
                    // If rule has exclusion patterns, merge with centralized ones
                    if let Some(existing_patterns) = &mut file_types.exclude_patterns {
                        let mut merged_patterns = patterns.clone();
                        merged_patterns.extend(existing_patterns.clone());
                        *existing_patterns = merged_patterns;
                    }
                }
            } else {
                // If rule doesn't have file_types, create one with centralized exclusions
                rule.file_types = Some(FileTypes {
                    python: None,
                    java: None,
                    javascript: None,
                    tsx: None,
                    html: None,
                    extensions: Some(vec![
                        ".js".to_string(),
                        ".jsx".to_string(),
                        ".ts".to_string(),
                        ".tsx".to_string(),
                    ]),
                    include_patterns: None,
                    exclude_patterns: Some(patterns.clone()),
                });
            }
        }
    }

    /// Load rules from directory with centralized exclusions applied
    pub fn load_from_directory_with_exclusions(
        rules_dir: &str,
        pattern_type: &str,
    ) -> Result<Self> {
        let mut rules = Self::load_from_directory(rules_dir)?;

        // Try to load exclusion patterns from the same directory
        let exclusion_file = format!("{}/exclusion_patterns.ron", rules_dir);
        if Path::new(&exclusion_file).exists() {
            match ExclusionPatterns::load_from_file(&exclusion_file) {
                Ok(exclusion_patterns) => {
                    rules.apply_centralized_exclusions(&exclusion_patterns, pattern_type);
                }
                Err(e) => {
                    eprintln!(
                        "Warning: Failed to load exclusion patterns from {}: {}",
                        exclusion_file, e
                    );
                }
            }
        }

        Ok(rules)
    }
}

pub fn match_pattern(pattern: &str, text: &str) -> bool {
    CommonUtils::matches_unified_pattern(pattern, text)
}

// Enhanced pattern matching with multiple patterns
pub fn match_any_pattern(patterns: &[String], text: &str) -> bool {
    CommonUtils::matches_any_pattern(patterns, text)
}

/// True when the rule matches `text` and no `unless` entry vetoes the match.
///
/// A veto is *match-scoped*: each `unless` entry is tested against the byte span the
/// matching pattern covers, never against the whole line. Scoping matters —
/// `el.addEventListener('x', h); div.innerHTML = userInput;` must still report the
/// innerHTML sink even though `addEventListener` is an `unless` entry of that rule.
/// Within one pattern a veto is per occurrence: an allowlisted `http://localhost` early in
/// a file must not hide a plain `http://` URL later in it.
pub fn rule_matches_pattern_unified(rule: &UnifiedRule, text: &str) -> bool {
    let mut matched = matching_patterns(rule, text).peekable();
    if matched.peek().is_none() {
        return false;
    }

    if rule.unless.is_none() {
        return true;
    }

    // Every pattern that matched gets its spans checked: a rule's patterns overlap, and a
    // sanitizer sitting outside the narrowest match still belongs to the same expression.
    // A pattern is vetoed only when every one of its occurrences is.
    !matched.any(|pattern| match unless_scope_ranges(pattern, text) {
        Some(ranges) => ranges.into_iter().all(|range| is_vetoed(rule, &text[range])),
        None => is_vetoed(rule, text),
    })
}

/// `rule_matches_pattern_unified` for a whole-file language. An AST node is one expression,
/// so there one vetoed pattern suppresses the rule. A file holds many, so here a veto
/// suppresses only the occurrences that overlap it.
pub(crate) fn whole_file_rule_matches(rule: &UnifiedRule, text: &str) -> bool {
    if first_reported_match_start(rule, text).is_some() {
        return true;
    }
    // Nothing reportable: a match still counts only if no pattern's span could be recovered.
    rule_matches_pattern_unified(rule, text)
        && matching_patterns(rule, text).all(|pattern| unless_scope_ranges(pattern, text).is_none())
}

/// Byte offset of the earliest occurrence the rule reports in `text`: neither vetoed by
/// `unless` nor overlapping an occurrence that is. `None` when no matching pattern resolves one.
///
/// Whole-file languages use it to put a finding on the line it was matched on.
pub(crate) fn first_reported_match_start(rule: &UnifiedRule, text: &str) -> Option<usize> {
    let (vetoed, mut reportable): (Vec<_>, Vec<_>) = matching_patterns(rule, text)
        .filter_map(|pattern| Some((pattern, unless_scope_ranges(pattern, text)?)))
        .flat_map(|(pattern, spans)| {
            spans.into_iter().map(move |span| (match_start(pattern, text, &span), span))
        })
        .partition(|(_, span)| is_vetoed(rule, &text[span.clone()]));
    reportable.sort_by_key(|(start, _)| *start);
    reportable
        .into_iter()
        .find(|(_, span)| {
            !vetoed.iter().any(|(_, veto)| span.start < veto.end && veto.start < span.end)
        })
        .map(|(start, _)| start)
}

/// Where the match behind `span` starts. A glob without a leading `*` is anchored to the
/// start of `text`; `tightest_segment_span` drops that anchor to keep `unless` narrow.
fn match_start(pattern: &str, text: &str, span: &std::ops::Range<usize>) -> usize {
    let is_glob = !pattern.starts_with("regex:") && !pattern.contains('\\');
    match pattern.split_once('*') {
        Some((prefix, _)) if is_glob && !prefix.is_empty() && text.starts_with(prefix) => 0,
        _ => span.start,
    }
}

fn is_vetoed(rule: &UnifiedRule, scope: &str) -> bool {
    rule.unless.as_ref().is_some_and(|unless| match_any_pattern(unless, scope))
}

/// The rule's patterns that match `text`: `pattern` before `patterns`, in file order.
fn matching_patterns<'a>(
    rule: &'a UnifiedRule,
    text: &'a str,
) -> impl Iterator<Item = &'a str> + 'a {
    rule.pattern
        .as_deref()
        .into_iter()
        .chain(rule.patterns.as_deref().unwrap_or_default().iter().map(String::as_str))
        .filter(move |pattern| match_pattern(pattern, text))
}

/// Byte spans of `pattern`'s matches inside `text`, used to scope `unless`: every
/// occurrence for regex and substring patterns, the tightest span for globs.
///
/// `None` means "no span recoverable for this pattern form"; the caller then widens the
/// scope to the whole `text`, which is how `unless` behaved before match scoping.
///
/// Deliberately separate from `pattern_match_range` below: that one feeds markup line
/// attribution and must keep mirroring `matches_unified_pattern`'s "no range for glob"
/// behaviour, or findings move lines.
fn unless_scope_ranges(pattern: &str, text: &str) -> Option<Vec<std::ops::Range<usize>>> {
    let regex_ranges = |regex: &str| -> Option<Vec<std::ops::Range<usize>>> {
        Some(Regex::new(regex).ok()?.find_iter(text).map(|m| m.range()).collect())
    };
    let ranges = if pattern == text {
        std::iter::once(0..text.len()).collect()
    } else if let Some(stripped) = pattern.strip_prefix("regex:") {
        regex_ranges(stripped)?
    } else if pattern.contains("\\\\") || pattern.contains("\\.") {
        regex_ranges(pattern)?
    } else if pattern.contains('\\') {
        // Escaped taint form: matched by string surgery, no span to recover.
        return None;
    } else if pattern.contains('*') {
        vec![tightest_segment_span(pattern, text)?]
    } else {
        text.match_indices(pattern).map(|(start, found)| start..start + found.len()).collect()
    };
    (!ranges.is_empty()).then_some(ranges)
}

/// Tightest in-order span of a glob pattern's literal segments.
///
/// Anchored right-to-left: the last segment is taken at its *last* occurrence and each
/// earlier segment at its last occurrence before the one that follows it. Leftmost-first
/// would stretch the span across unrelated code — for `document.write(*user*` against
/// `document.write("safe"); document.write(userInput);` it would swallow the quoted first
/// call and let the `document\.write\(['\"]` exclusion veto the real finding.
fn tightest_segment_span(pattern: &str, text: &str) -> Option<std::ops::Range<usize>> {
    let mut end = text.len();
    let mut span_end = None;
    let mut start = None;

    for segment in pattern.split('*').filter(|segment| !segment.is_empty()).rev() {
        let found = text[..end].rfind(segment)?;
        span_end.get_or_insert(found + segment.len());
        start = Some(found);
        end = found;
    }

    Some(start?..span_end?)
}

/// Byte range of the first match of `pattern` inside `text`, when the pattern form can
/// express one.
///
/// Mirrors `CommonUtils::matches_unified_pattern` (src/common.rs) branch for branch, in
/// its exact order. If match and range dispatch disagree, a finding lands on the wrong
/// line.
fn pattern_match_range(pattern: &str, text: &str) -> Option<std::ops::Range<usize>> {
    if pattern == text {
        return Some(0..text.len());
    }
    if let Some(stripped) = pattern.strip_prefix("regex:") {
        return Regex::new(stripped).ok()?.find(text).map(|m| m.range());
    }
    if pattern.contains("\\\\") || pattern.contains("\\.") {
        return Regex::new(pattern).ok()?.find(text).map(|m| m.range());
    }
    if pattern.contains('\\') || pattern.contains('*') {
        // Escaped and glob forms are not range-resolvable; the caller falls back to
        // today's line attribution when no pattern resolves.
        return None;
    }
    text.find(pattern).map(|start| start..start + pattern.len())
}

/// Byte range of the first of the rule's patterns that resolves one against `text`.
///
/// Because `find_map` skips `None`, a `None` from the escaped/glob branch is
/// indistinguishable from "this pattern did not match" — iteration simply continues.
/// The caller therefore falls back to heuristic line attribution only when *every*
/// pattern returns `None`.
pub(crate) fn first_positive_match_range(
    rule: &UnifiedRule,
    text: &str,
) -> Option<std::ops::Range<usize>> {
    // Same pattern order as rule_matches_pattern_unified: `pattern` then `patterns`,
    // returning the first pattern that resolves a range.
    rule.pattern.as_deref().and_then(|pattern| pattern_match_range(pattern, text)).or_else(|| {
        rule.patterns.as_ref()?.iter().find_map(|pattern| pattern_match_range(pattern, text))
    })
}

pub fn validate_unified_rule_patterns(rule: &UnifiedRule) -> Result<(), String> {
    if rule.is_search_rule() {
        if let Some(pattern) = &rule.pattern
            && let Some(regex_pattern) = pattern.strip_prefix("regex:")
        {
            Regex::new(regex_pattern)
                .map_err(|e| format!("Invalid regex pattern '{}': {}", regex_pattern, e))?;
        }

        if let Some(patterns) = &rule.patterns {
            for pattern in patterns {
                if let Some(regex_pattern) = pattern.strip_prefix("regex:") {
                    Regex::new(regex_pattern)
                        .map_err(|e| format!("Invalid regex pattern '{}': {}", regex_pattern, e))?;
                }
            }
        }
    }
    Ok(())
}

pub fn is_literal_node(node: &tree_sitter::Node) -> bool {
    matches!(
        node.kind(),
        "string"
            | "string_literal"
            | "number"
            | "integer"
            | "float"
            | "boolean"
            | "true"
            | "false"
            | "null"
            | "none"
    )
}

pub fn is_in_protective_context(node: &tree_sitter::Node) -> bool {
    let mut current = node.parent();
    let mut depth = 0;
    const MAX_DEPTH: usize = 10;

    while let Some(parent) = current {
        if depth > MAX_DEPTH {
            break;
        }

        match parent.kind() {
            "try_statement" | "except_clause" | "if_statement" | "conditional_expression" => {
                return true;
            }
            "function_definition" | "method_definition" => {
                // Check if function name suggests validation/sanitization
                if let Some(_name_node) = parent.child_by_field_name("name") {
                    // This would need source bytes to extract the actual name
                    // For now, assume protective if in a function
                    return true;
                }
            }
            _ => {}
        }

        current = parent.parent();
        depth += 1;
    }

    false
}

#[cfg(test)]
mod embedded_rules_tests {
    use super::*;

    #[test]
    fn python_embedded_rules_load_and_skip_exclusion_patterns() {
        // Directory embedding must skip `exclusion_patterns.ron` (different RON schema);
        // if it were parsed as a `Rules` doc this would error instead of returning rules.
        let rules = Rules::load_embedded_rules("python", None).expect("python rules should load");
        assert!(rules.count_rules() > 0, "python embedded rules should not be empty");
    }

    #[test]
    fn javascript_backend_gate_respects_code_type() {
        let frontend = Rules::load_embedded_rules("javascript", Some("frontend"))
            .expect("frontend js rules should load");
        let backend = Rules::load_embedded_rules("javascript", Some("backend"))
            .expect("backend js rules should load");
        // Backend adds the extra backend_javascript rules on top of the always-on set.
        assert!(
            backend.count_rules() > frontend.count_rules(),
            "non-frontend code_type must load additional backend JS rules"
        );
    }
}

#[cfg(test)]
mod whole_file_match_tests {
    use super::*;

    #[test]
    fn veto_suppresses_only_overlapping_whole_file_matches() {
        // Two overlapping patterns: the tag, and the URL inside it.
        let rules: Rules = ron::from_str(
            r##"(rules: [(
                mode: "search",
                patterns: Some(["regex:<a [^>]*>", "http://"]),
                unless: Some(["safe"]),
            )])"##,
        )
        .expect("rule should parse");
        let rule = &rules.rules[0];
        let overlapping = "<a safe href=\"http://x\">";
        let independent = format!("{overlapping}\nhttp://y");

        assert!(!whole_file_rule_matches(rule, overlapping));
        assert!(whole_file_rule_matches(rule, &independent));
        assert_eq!(
            first_reported_match_start(rule, &independent),
            Some(overlapping.len() + 1),
            "the line reported is the independent match's"
        );
        // An AST node is one expression, where a vetoed pattern still suppresses the rule.
        assert!(!rule_matches_pattern_unified(rule, overlapping));
    }

    // Each pattern has an unvetoed occurrence, but each of those overlaps a vetoed one.
    #[test]
    fn rule_with_no_reportable_occurrence_does_not_match() {
        let rules: Rules = ron::from_str(
            r##"(rules: [(
                mode: "search",
                patterns: Some(["regex:<a [^>]*>", "regex:http://[^ ]+"]),
                unless: Some(["safe"]),
            )])"##,
        )
        .expect("rule should parse");
        let text = "<a safe href=http://x >\n<a href=http://q>safe";

        assert_eq!(first_reported_match_start(&rules.rules[0], text), None);
        assert!(!whole_file_rule_matches(&rules.rules[0], text));
    }
}
