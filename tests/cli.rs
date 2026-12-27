//! End-to-end tests of the command-line interface.

use std::fs;
use std::process::{Command, Output};

const BAD: &str = "tests/fixtures/rules/autoindex/bad.conf";

fn ngxlint(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ngxlint"))
        .args(args)
        .output()
        .expect("binary runs")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn version_and_help() {
    let o = ngxlint(&["--version"]);
    assert!(o.status.success());
    assert_eq!(
        stdout(&o).trim(),
        format!("ngxlint {}", env!("CARGO_PKG_VERSION"))
    );
    let o = ngxlint(&["--help"]);
    assert!(o.status.success());
    assert!(stdout(&o).contains("--fail-on"));
}

#[test]
fn list_and_explain_rules() {
    let o = ngxlint(&["--list-rules"]);
    assert!(o.status.success());
    let out = stdout(&o);
    for id in [
        "alias-traversal",
        "missing-hsts",
        "open-proxy",
        "if-is-evil",
    ] {
        assert!(out.contains(id), "{id} missing from --list-rules");
    }
    let o = ngxlint(&["--explain", "alias-traversal"]);
    assert!(o.status.success());
    assert!(stdout(&o).contains("Fix:"));
    assert_eq!(ngxlint(&["--explain", "nope"]).status.code(), Some(2));
}

#[test]
fn exit_code_follows_threshold() {
    let o = ngxlint(&[BAD]);
    assert_eq!(o.status.code(), Some(1));
    let out = stdout(&o);
    assert!(out.contains("bad.conf:6: low [autoindex]"), "{out}");
    assert!(out.contains("hint:"));

    assert_eq!(
        ngxlint(&["--fail-on", "medium", BAD]).status.code(),
        Some(0)
    );
    assert_eq!(ngxlint(&["--fail-on=never", BAD]).status.code(), Some(0));
    assert_eq!(ngxlint(&["--fail-on", "info", BAD]).status.code(), Some(1));
}

#[test]
fn disable_option() {
    let o = ngxlint(&["--disable", "autoindex,server-tokens", BAD]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    assert!(!stdout(&o).contains("[autoindex]"));
}

#[test]
fn clean_file_exits_zero() {
    let o = ngxlint(&["tests/fixtures/rules/server-tokens/good.conf"]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
}

#[test]
fn json_and_sarif_formats() {
    let o = ngxlint(&["-f", "json", BAD]);
    let out = stdout(&o);
    assert!(out.contains("\"rule\": \"autoindex\""), "{out}");
    assert!(out.contains("\"line\": 6"));
    let o = ngxlint(&["--format=sarif", BAD]);
    let out = stdout(&o);
    assert!(out.contains("\"version\": \"2.1.0\""));
    assert!(out.contains("\"ruleId\": \"autoindex\""));
}

#[test]
fn output_file() {
    let dir = std::env::temp_dir().join(format!("ngxlint-cli-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("report.sarif");
    let o = ngxlint(&["-f", "sarif", "-o", path.to_str().unwrap(), BAD]);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    assert!(fs::read_to_string(&path).unwrap().contains("\"runs\""));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn usage_errors_exit_two() {
    assert_eq!(ngxlint(&[]).status.code(), Some(2));
    assert_eq!(
        ngxlint(&["--disable", "no-such-rule", BAD]).status.code(),
        Some(2)
    );
    assert_eq!(ngxlint(&["--format", "xml", BAD]).status.code(), Some(2));
    assert_eq!(ngxlint(&["--bogus", BAD]).status.code(), Some(2));
    assert_eq!(
        ngxlint(&["tests/fixtures/does-not-exist.conf"])
            .status
            .code(),
        Some(2)
    );
}
