//! Fixture-driven rule tests.
//!
//! Every rule has `tests/fixtures/rules/<rule>/bad.conf` and `good.conf`.
//! Lines of `bad.conf` that carry a trailing `# expect` comment are exactly
//! the lines the rule must report; `good.conf` must not trigger the rule.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use ngxlint::loader::{load_file, load_str, LoadOptions};
use ngxlint::rules::{lint, Finding, RULES};

fn fixture(rule: &str, name: &str) -> PathBuf {
    PathBuf::from("tests/fixtures/rules").join(rule).join(name)
}

fn lines_for(findings: &[Finding], rule: &str) -> Vec<usize> {
    let mut lines: Vec<usize> = findings
        .iter()
        .filter(|f| f.rule == rule)
        .map(|f| f.line)
        .collect();
    lines.sort_unstable();
    lines.dedup();
    lines
}

fn check_rule(rule: &str) {
    for name in ["bad.conf", "good.conf"] {
        let path = fixture(rule, name);
        let src = fs::read_to_string(&path).expect("fixture exists");
        let expected: Vec<usize> = src
            .lines()
            .enumerate()
            .filter(|(_, l)| l.contains("# expect"))
            .map(|(i, _)| i + 1)
            .collect();
        if name == "bad.conf" {
            assert!(
                !expected.is_empty(),
                "{rule}/{name} has no # expect markers"
            );
        } else {
            assert!(expected.is_empty(), "{rule}/{name} must not have markers");
        }
        let cfg = load_file(&path, &LoadOptions::default()).expect("fixture loads");
        let findings = lint(&cfg, &HashSet::new());
        assert!(
            findings.iter().all(|f| f.rule != "parse-error"),
            "{rule}/{name} does not parse: {findings:?}"
        );
        assert_eq!(
            lines_for(&findings, rule),
            expected,
            "{rule}/{name}: reported lines differ; findings: {findings:#?}"
        );
    }
}

macro_rules! rule_tests {
    ($($name:ident => $rule:literal),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                check_rule($rule);
            }
        )*

        #[test]
        fn every_rule_has_fixtures() {
            let tested: HashSet<&str> = [$($rule),*].into_iter().collect();
            for r in RULES {
                if r.id == "parse-error" || r.id == "include-error" {
                    continue;
                }
                assert!(tested.contains(r.id), "rule {} has no fixture test", r.id);
                assert!(fixture(r.id, "bad.conf").is_file());
                assert!(fixture(r.id, "good.conf").is_file());
            }
        }
    };
}

rule_tests! {
    server_tokens => "server-tokens",
    ssl_protocols => "ssl-protocols",
    weak_ssl_ciphers => "weak-ssl-ciphers",
    missing_hsts => "missing-hsts",
    add_header_inheritance => "add-header-inheritance",
    alias_traversal => "alias-traversal",
    uri_crlf_injection => "uri-crlf-injection",
    proxy_pass_resolver => "proxy-pass-resolver",
    autoindex => "autoindex",
    if_is_evil => "if-is-evil",
    client_max_body_size => "client-max-body-size",
    root_in_location => "root-in-location",
    open_proxy => "open-proxy",
    real_ip_trust => "real-ip-trust",
    listen_ssl => "listen-ssl",
    duplicate_server_name => "duplicate-server-name",
}

fn lint_str(src: &str) -> Vec<Finding> {
    lint(&load_str("inline.conf", src), &HashSet::new())
}

#[test]
fn real_ip_header_without_trusted_proxies() {
    let findings = lint_str("http {\n    real_ip_header X-Real-IP;\n}\n");
    assert_eq!(lines_for(&findings, "real-ip-trust"), vec![2]);
}

#[test]
fn severity_depends_on_protocol() {
    let findings = lint_str("ssl_protocols SSLv3 TLSv1.2;\nproxy_ssl_protocols TLSv1;\n");
    let sev: Vec<&str> = findings
        .iter()
        .filter(|f| f.rule == "ssl-protocols")
        .map(|f| f.severity.as_str())
        .collect();
    assert_eq!(sev, vec!["high", "medium"]);
}

#[test]
fn map_bodies_are_not_directives() {
    let findings = lint_str("map $uri $x {\n    autoindex on;\n    default 0;\n}\n");
    assert!(lines_for(&findings, "autoindex").is_empty());
}

#[test]
fn disabled_rules_are_skipped() {
    let cfg = load_str("inline.conf", "autoindex on;\nserver_tokens on;\n");
    let disabled: HashSet<String> = ["autoindex".to_string()].into_iter().collect();
    let findings = lint(&cfg, &disabled);
    assert!(lines_for(&findings, "autoindex").is_empty());
    assert_eq!(lines_for(&findings, "server-tokens"), vec![2]);
}

#[test]
fn file_wide_suppression() {
    let findings = lint_str(
        "# ngxlint:disable-file=autoindex,server-tokens\nautoindex on;\nserver_tokens on;\n",
    );
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn disable_all_on_one_line() {
    let findings = lint_str("autoindex on; # ngxlint:disable\nautoindex on;\n");
    assert_eq!(lines_for(&findings, "autoindex"), vec![2]);
}

#[test]
fn parse_errors_are_findings() {
    let findings = lint_str("http {\n    server {\n        listen 80\n    }\n}\n");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "parse-error");
    assert_eq!(findings[0].line, 4);
}

#[test]
fn stream_servers_are_not_http_servers() {
    let findings = lint_str(
        "stream {\n    server {\n        listen 443;\n        proxy_pass 192.0.2.90:443;\n    }\n}\n",
    );
    assert!(lines_for(&findings, "listen-ssl").is_empty());
    assert!(lines_for(&findings, "missing-hsts").is_empty());
    assert!(lines_for(&findings, "server-tokens").is_empty());
}

#[test]
fn snippet_without_http_block() {
    let findings = lint_str("server {\n    listen 80;\n    server_name example.com;\n}\n");
    assert_eq!(lines_for(&findings, "server-tokens"), vec![1]);
}
