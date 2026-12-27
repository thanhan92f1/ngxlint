//! Output formats: human-readable text, JSON and SARIF 2.1.0.

use std::fmt::Write as _;

use crate::loader::Config;
use crate::rules::{find_rule, Finding, Severity, RULES};

/// Project home page, used in SARIF output.
pub const INFORMATION_URI: &str = "https://github.com/thanhan92f1/ngxlint";

/// A finding resolved to a printable file path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub rule: &'static str,
    pub severity: Severity,
    pub path: String,
    pub line: usize,
    pub message: String,
}

/// Resolve findings of one configuration to printable items.
pub fn items(cfg: &Config, findings: &[Finding]) -> Vec<Item> {
    findings
        .iter()
        .map(|f| Item {
            rule: f.rule,
            severity: f.severity,
            path: cfg
                .files
                .get(f.file)
                .map_or_else(|| "<unknown>".to_string(), |sf| sf.display.clone()),
            line: f.line,
            message: f.message.clone(),
        })
        .collect()
}

fn hint(rule: &str) -> &'static str {
    find_rule(rule).map_or("", |r| r.hint)
}

/// Count of items per severity: [high, medium, low, info].
fn counts(items: &[Item]) -> [usize; 4] {
    let mut c = [0usize; 4];
    for i in items {
        let idx = match i.severity {
            Severity::High => 0,
            Severity::Medium => 1,
            Severity::Low => 2,
            Severity::Info => 3,
        };
        c[idx] += 1;
    }
    c
}

/// Plain text, one finding per line followed by its fix hint.
pub fn render_text(items: &[Item]) -> String {
    let mut out = String::new();
    for i in items {
        let _ = writeln!(
            out,
            "{}:{}: {} [{}] {}",
            i.path,
            i.line,
            i.severity.as_str(),
            i.rule,
            i.message
        );
        let h = hint(i.rule);
        if !h.is_empty() {
            let _ = writeln!(out, "    hint: {h}");
        }
    }
    if items.is_empty() {
        out.push_str("no findings\n");
    } else {
        let [high, medium, low, info] = counts(items);
        let total = items.len();
        let noun = if total == 1 { "finding" } else { "findings" };
        let _ = writeln!(
            out,
            "\n{total} {noun}: {high} high, {medium} medium, {low} low, {info} info"
        );
    }
    out
}

/// A minimal JSON value with a deterministic pretty printer.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn obj(fields: Vec<(&str, Json)>) -> Json {
        Json::Obj(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    fn str(s: &str) -> Json {
        Json::Str(s.to_string())
    }

    fn num(n: usize) -> Json {
        Json::Num(i64::try_from(n).unwrap_or(i64::MAX))
    }

    /// Serialise with two-space indentation and a trailing newline.
    pub fn pretty(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0);
        out.push('\n');
        out
    }

    fn write(&self, out: &mut String, indent: usize) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Num(n) => {
                let _ = write!(out, "{n}");
            }
            Json::Str(s) => write_json_string(out, s),
            Json::Arr(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    pad(out, indent + 1);
                    item.write(out, indent + 1);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                pad(out, indent);
                out.push(']');
            }
            Json::Obj(fields) => {
                if fields.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (i, (key, value)) in fields.iter().enumerate() {
                    pad(out, indent + 1);
                    write_json_string(out, key);
                    out.push_str(": ");
                    value.write(out, indent + 1);
                    if i + 1 < fields.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                pad(out, indent);
                out.push('}');
            }
        }
    }
}

fn pad(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str("  ");
    }
}

/// Append `s` as a JSON string literal.
pub fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// JSON report: findings with hints plus a severity summary.
pub fn render_json(items: &[Item]) -> String {
    let findings = items
        .iter()
        .map(|i| {
            Json::obj(vec![
                ("rule", Json::str(i.rule)),
                ("severity", Json::str(i.severity.as_str())),
                ("file", Json::Str(i.path.clone())),
                ("line", Json::num(i.line)),
                ("message", Json::Str(i.message.clone())),
                ("hint", Json::str(hint(i.rule))),
            ])
        })
        .collect();
    let [high, medium, low, info] = counts(items);
    Json::obj(vec![
        ("tool", Json::str("ngxlint")),
        ("version", Json::str(env!("CARGO_PKG_VERSION"))),
        ("findings", Json::Arr(findings)),
        (
            "summary",
            Json::obj(vec![
                ("total", Json::num(items.len())),
                ("high", Json::num(high)),
                ("medium", Json::num(medium)),
                ("low", Json::num(low)),
                ("info", Json::num(info)),
            ]),
        ),
    ])
    .pretty()
}

/// Turn a report path into a SARIF artifact URI.
fn artifact_uri(path: &str) -> String {
    let encoded = path.replace('%', "%25").replace(' ', "%20");
    let bytes = encoded.as_bytes();
    if encoded.starts_with('/') {
        format!("file://{encoded}")
    } else if bytes.len() > 1 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        format!("file:///{encoded}")
    } else {
        encoded
    }
}

/// SARIF 2.1.0 log with one run.
pub fn render_sarif(items: &[Item]) -> String {
    let rules = RULES
        .iter()
        .map(|r| {
            Json::obj(vec![
                ("id", Json::str(r.id)),
                ("name", Json::str(r.id)),
                (
                    "shortDescription",
                    Json::obj(vec![("text", Json::str(r.summary))]),
                ),
                (
                    "fullDescription",
                    Json::obj(vec![("text", Json::str(r.explanation))]),
                ),
                ("help", Json::obj(vec![("text", Json::str(r.hint))])),
                (
                    "defaultConfiguration",
                    Json::obj(vec![("level", Json::str(r.severity.sarif_level()))]),
                ),
                (
                    "properties",
                    Json::obj(vec![
                        ("tags", Json::Arr(vec![Json::str(r.category)])),
                        ("security-severity", Json::str(r.severity.security_score())),
                    ]),
                ),
            ])
        })
        .collect();
    let results = items
        .iter()
        .map(|i| {
            let index = RULES.iter().position(|r| r.id == i.rule).unwrap_or(0);
            Json::obj(vec![
                ("ruleId", Json::str(i.rule)),
                ("ruleIndex", Json::num(index)),
                ("level", Json::str(i.severity.sarif_level())),
                (
                    "message",
                    Json::obj(vec![("text", Json::Str(i.message.clone()))]),
                ),
                (
                    "locations",
                    Json::Arr(vec![Json::obj(vec![(
                        "physicalLocation",
                        Json::obj(vec![
                            (
                                "artifactLocation",
                                Json::obj(vec![("uri", Json::Str(artifact_uri(&i.path)))]),
                            ),
                            ("region", Json::obj(vec![("startLine", Json::num(i.line))])),
                        ]),
                    )])]),
                ),
                (
                    "properties",
                    Json::obj(vec![("severity", Json::str(i.severity.as_str()))]),
                ),
            ])
        })
        .collect();
    Json::obj(vec![
        (
            "$schema",
            Json::str("https://json.schemastore.org/sarif-2.1.0.json"),
        ),
        ("version", Json::str("2.1.0")),
        (
            "runs",
            Json::Arr(vec![Json::obj(vec![
                (
                    "tool",
                    Json::obj(vec![(
                        "driver",
                        Json::obj(vec![
                            ("name", Json::str("ngxlint")),
                            ("version", Json::str(env!("CARGO_PKG_VERSION"))),
                            ("informationUri", Json::str(INFORMATION_URI)),
                            ("rules", Json::Arr(rules)),
                        ]),
                    )]),
                ),
                ("results", Json::Arr(results)),
            ])]),
        ),
    ])
    .pretty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(severity: Severity) -> Item {
        Item {
            rule: "autoindex",
            severity,
            path: "conf/nginx.conf".to_string(),
            line: 7,
            message: "say \"hi\"\n".to_string(),
        }
    }

    #[test]
    fn json_strings_are_escaped() {
        let mut s = String::new();
        write_json_string(&mut s, "a\"b\\c\nd\u{1}é");
        assert_eq!(s, "\"a\\\"b\\\\c\\nd\\u0001é\"");
    }

    #[test]
    fn pretty_printer_layout() {
        let v = Json::obj(vec![
            ("a", Json::Arr(vec![Json::Num(1), Json::Bool(true)])),
            ("b", Json::Obj(Vec::new())),
            ("c", Json::Null),
        ]);
        assert_eq!(
            v.pretty(),
            "{\n  \"a\": [\n    1,\n    true\n  ],\n  \"b\": {},\n  \"c\": null\n}\n"
        );
    }

    #[test]
    fn text_output() {
        let text = render_text(&[item(Severity::Low)]);
        assert!(text.starts_with("conf/nginx.conf:7: low [autoindex] say"));
        assert!(text.contains("    hint: "));
        assert!(text.ends_with("1 finding: 0 high, 0 medium, 1 low, 0 info\n"));
        assert_eq!(render_text(&[]), "no findings\n");
    }

    #[test]
    fn json_output_has_summary() {
        let json = render_json(&[item(Severity::High), item(Severity::Info)]);
        assert!(json.contains("\"total\": 2"));
        assert!(json.contains("\"high\": 1"));
        assert!(json.contains("\"message\": \"say \\\"hi\\\"\\n\""));
    }

    #[test]
    fn sarif_uris() {
        assert_eq!(artifact_uri("conf/a b.conf"), "conf/a%20b.conf");
        assert_eq!(
            artifact_uri("/etc/nginx/nginx.conf"),
            "file:///etc/nginx/nginx.conf"
        );
        assert_eq!(
            artifact_uri("C:/nginx/conf/nginx.conf"),
            "file:///C:/nginx/conf/nginx.conf"
        );
    }

    #[test]
    fn sarif_has_every_rule() {
        let sarif = render_sarif(&[item(Severity::Medium)]);
        for r in RULES {
            assert!(sarif.contains(&format!("\"id\": \"{}\"", r.id)));
        }
        assert!(sarif.contains("\"level\": \"warning\""));
        assert!(sarif.contains("\"startLine\": 7"));
    }
}
