use std::path::PathBuf;
use std::sync::OnceLock;

use sighthound::VulnerabilityScanner;
use sighthound::rules::Rules;

const URL_SOURCE_LINE: usize = 5;
const URL_SINK_LINE: usize = 9;
const REMOTE_SOURCE_LINE: usize = 17;
const REMOTE_SINK_LINE: usize = 25;
const OVERLAP_LINE: usize = 6;
const FALLBACK_LINE: usize = 11;
const MARKUP_FALLBACK_LINE: usize = 13;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/test_files/html")
}

fn scan_html_fixtures() -> &'static [sighthound::Finding] {
    static FINDINGS: OnceLock<Vec<sighthound::Finding>> = OnceLock::new();
    FINDINGS.get_or_init(|| {
        let rules = Rules::load_embedded_rules("html", None).expect("HTML rules should load");
        let scanner = VulnerabilityScanner::new("html", rules).expect("scanner should initialize");
        scanner
            .find_vulnerabilities_unified_with_filters_and_options(
                fixture_dir().to_str().expect("UTF-8 fixture path"),
                "html",
                false,
                None,
                None,
                true,
            )
            .expect("fixture scan should succeed")
    })
}

#[test]
fn embedded_js_dom_xss_rules_load_once() {
    let html_rules = Rules::load_embedded_rules("html", None).expect("HTML rules should load");
    let taint_rules = html_rules.get_taint_rules();
    assert_eq!(taint_rules.len(), 1);
    assert_eq!(taint_rules[0].id.as_deref(), Some("js-dom-xss-taint-001"));

    let languages = vec!["html".to_string(), "javascript".to_string()];
    let mixed_rules =
        Rules::load_all_embedded_rules(&languages, None).expect("mixed rules should load");
    let canonical_count = mixed_rules
        .rules
        .iter()
        .filter(|rule| rule.id.as_deref() == Some("js-dom-xss-taint-001"))
        .count();
    assert_eq!(canonical_count, 1);
}

#[test]
fn embedded_js_dom_xss_reports_precise_flows() {
    let findings = scan_html_fixtures();
    let precise = findings
        .iter()
        .filter(|finding| {
            finding.file.ends_with("embedded_dom_xss_vulnerable.html")
                && finding.cwe_id.as_deref() == Some("cwe-79")
                && finding.has_tag("taint_analysis")
        })
        .collect::<Vec<_>>();
    let mut lines = precise.iter().map(|finding| finding.line).collect::<Vec<_>>();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            URL_SINK_LINE,
            REMOTE_SINK_LINE,
            32,
            33,
            34,
            38,
            45,
            49,
            50,
            51,
            52,
            54,
            55,
            56,
            57,
            58,
            59,
            61,
            63
        ],
        "URL, remote, direct-assignment, fetch-callback, outer-scope, cross-script, direct-argument, sink-named-string, `this.value`, indexed and nested-property, selector and default-parameter flows; \
         the trusted callback reusing a parameter name on line 39 stays clean"
    );

    let url_flow = precise.iter().find(|finding| finding.line == URL_SINK_LINE).unwrap();
    let url_source = url_flow.source_info.as_ref().expect("URL source evidence");
    let url_sink = url_flow.sink_info.as_ref().expect("URL sink evidence");
    assert!(url_source.location.ends_with(&format!(":{URL_SOURCE_LINE}")));
    assert!(url_sink.location.ends_with(&format!(":{URL_SINK_LINE}")));

    let remote_flow = precise.iter().find(|finding| finding.line == REMOTE_SINK_LINE).unwrap();
    let remote_source = remote_flow.source_info.as_ref().expect("remote source evidence");
    assert_eq!(remote_source.source_type, "fetch(*).then");
    assert!(remote_source.location.ends_with(&format!(":{REMOTE_SOURCE_LINE}")));
}

fn attribution_source_at(line: usize) -> &'static sighthound::models::SourceInfo {
    let findings = scan_html_fixtures();
    findings
        .iter()
        .find(|finding| {
            finding.file.ends_with("embedded_dom_xss_attribution.html")
                && finding.line == line
                && finding.has_tag("taint_analysis")
        })
        .and_then(|finding| finding.source_info.as_ref())
        .unwrap_or_else(|| panic!("expected a taint flow at line {line}: {findings:#?}"))
}

#[test]
fn embedded_js_dom_xss_keeps_direct_source_over_propagated_taint() {
    let source = attribution_source_at(7);
    assert_eq!(source.source_type, "params.get(");
    assert_eq!(source.context, "userInput = params.get('q')");
}

#[test]
fn embedded_js_dom_xss_records_the_propagating_assignment() {
    let source = attribution_source_at(10);
    assert_eq!(source.source_type, "location.hash");
    assert_eq!(source.context, "Propagated from hash via: copied = hash");
}

#[test]
fn embedded_js_dom_xss_safe_boundaries_stay_clean() {
    let findings = scan_html_fixtures();
    let unsafe_findings = findings
        .iter()
        .filter(|finding| {
            finding.file.ends_with("embedded_dom_xss_safe.html")
                && (finding.has_tag("taint_analysis") || finding.has_tag("html-inline-dom-xss-001"))
        })
        .collect::<Vec<_>>();
    assert!(unsafe_findings.is_empty(), "safe boundaries produced findings: {unsafe_findings:#?}");
}

#[test]
fn embedded_js_dom_xss_search_only_filters_ineligible_scripts() {
    let rules = Rules::load_embedded_rules("html", None).expect("HTML rules should load");
    let scanner = VulnerabilityScanner::new("html", rules).expect("scanner should initialize");
    let findings = scanner
        .find_vulnerabilities_parallel_with_options(
            fixture_dir().to_str().expect("UTF-8 fixture path"),
            "html",
            false,
            true,
        )
        .expect("search-only scan should succeed");
    let unsafe_findings = findings
        .iter()
        .filter(|finding| {
            finding.file.ends_with("embedded_dom_xss_safe.html")
                && finding.has_tag("html-inline-dom-xss-001")
        })
        .collect::<Vec<_>>();
    assert!(
        unsafe_findings.is_empty(),
        "ineligible scripts produced fallbacks: {unsafe_findings:#?}"
    );

    let mut kept_fallback_lines = findings
        .iter()
        .filter(|finding| {
            finding.file.ends_with("embedded_dom_xss_fallback.html")
                && finding.has_tag("html-inline-dom-xss-001")
        })
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    kept_fallback_lines.sort_unstable();
    assert_eq!(
        kept_fallback_lines,
        vec![OVERLAP_LINE, FALLBACK_LINE, MARKUP_FALLBACK_LINE],
        "fallbacks inside executable scripts and outside any script must survive the search-only scan"
    );
}

#[test]
fn embedded_js_dom_xss_prefers_taint_and_retains_unmatched_fallback() {
    let findings = scan_html_fixtures();
    let overlap = findings
        .iter()
        .filter(|finding| {
            finding.file.ends_with("embedded_dom_xss_fallback.html")
                && finding.line == OVERLAP_LINE
                && finding.cwe_id.as_deref() == Some("cwe-79")
        })
        .collect::<Vec<_>>();
    assert_eq!(overlap.len(), 1, "overlap should collapse to one finding: {findings:#?}");
    assert!(overlap[0].has_tag("taint_analysis"));
    assert!(overlap[0].source_info.is_some());
    assert!(overlap[0].sink_info.is_some());

    let fallback = findings
        .iter()
        .filter(|finding| {
            finding.file.ends_with("embedded_dom_xss_fallback.html")
                && finding.line == FALLBACK_LINE
                && finding.cwe_id.as_deref() == Some("cwe-79")
        })
        .collect::<Vec<_>>();
    assert_eq!(fallback.len(), 1, "unknown source should retain fallback: {findings:#?}");
    assert!(fallback[0].has_tag("html-inline-dom-xss-001"));
}

#[cfg(all(feature = "typescript", feature = "tsx"))]
#[test]
fn explicit_typescript_taint_scan_keeps_dom_xss_rule() {
    let dir = tempfile::tempdir().expect("temp dir");
    let page = dir.path().join("page.ts");
    std::fs::write(
        &page,
        "const params = new URLSearchParams(window.location.search);\nconst v = params.get(\"q\");\nel.innerHTML = v;\n",
    )
    .expect("write page.ts");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sighthound"))
        .args([page.to_str().expect("UTF-8 path"), "typescript", "--taint-analysis"])
        .args(["--output-format", "json"])
        .output()
        .expect("run sighthound");
    let findings: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert!(
        findings.as_array().expect("array").iter().any(|finding| finding["line"] == 3),
        "{findings:#}"
    );
}

#[cfg(feature = "html")]
#[test]
fn embedded_scan_honours_rule_path_exclusions() {
    let dir = tempfile::tempdir().expect("temp dir");
    for folder in ["app", "cypress"] {
        std::fs::create_dir(dir.path().join(folder)).expect("create folder");
        std::fs::write(
            dir.path().join(folder).join("page.html"),
            "<script>document.getElementById(\"o\").innerHTML = location.hash;</script>\n",
        )
        .expect("write page.html");
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sighthound"))
        .current_dir(dir.path())
        .args([".", "--use-file-rules", "--taint-analysis"])
        .args(["--rules-dir", concat!(env!("CARGO_MANIFEST_DIR"), "/rules")])
        .args(["--output-format", "json"])
        .output()
        .expect("run sighthound");
    let findings: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    let files = findings
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|finding| finding["file"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(files, ["./app/page.html"]);
}
