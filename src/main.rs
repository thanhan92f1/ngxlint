use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use ngxlint::loader::{load_file, LoadOptions};
use ngxlint::report::{render_json, render_sarif, render_text, Item};
use ngxlint::rules::{find_rule, Severity, RULES};

const USAGE: &str = "\
ngxlint - offline security and correctness linter for nginx configuration

USAGE:
    ngxlint [OPTIONS] <FILE>...

ARGS:
    <FILE>...    Main configuration file(s), e.g. /etc/nginx/nginx.conf

OPTIONS:
    -f, --format <FORMAT>    Output format: text, json, sarif [default: text]
    -o, --output <PATH>      Write the report to PATH instead of stdout
        --fail-on <LEVEL>    Exit with 1 if a finding is at or above LEVEL:
                             high, medium, low, info, never [default: low]
        --disable <RULES>    Comma-separated rule ids to skip (repeatable)
    -p, --prefix <DIR>       Resolve relative includes against DIR
                             [default: directory of each FILE]
        --no-includes        Do not follow include directives
        --list-rules         Print the rule table and exit
        --explain <RULE>     Describe one rule and exit
    -h, --help               Print help
    -V, --version            Print version

Inline suppression: `# ngxlint:disable=RULE[,RULE]` after a directive or on
the line before it, `# ngxlint:disable-file=RULE` anywhere in a file.

EXIT CODES:
    0  no finding at or above the --fail-on level
    1  at least one finding at or above the --fail-on level
    2  usage error or unreadable input file
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(Debug)]
struct Options {
    files: Vec<PathBuf>,
    format: Format,
    output: Option<PathBuf>,
    fail_on: Option<Severity>,
    disabled: HashSet<String>,
    prefix: Option<PathBuf>,
    follow_includes: bool,
}

#[derive(Debug)]
enum Action {
    Lint(Options),
    Help,
    Version,
    ListRules,
    Explain(String),
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(args).and_then(run) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("ngxlint: {e}");
            ExitCode::from(2)
        }
    }
}

fn parse_args(args: Vec<String>) -> Result<Action, String> {
    let mut opts = Options {
        files: Vec::new(),
        format: Format::Text,
        output: None,
        fail_on: Some(Severity::Low),
        disabled: HashSet::new(),
        prefix: None,
        follow_includes: true,
    };
    let mut iter = args.into_iter();
    let mut positional_only = false;
    while let Some(arg) = iter.next() {
        if positional_only || !arg.starts_with('-') {
            opts.files.push(PathBuf::from(arg));
            continue;
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            match inline.clone() {
                Some(v) => Ok(v),
                None => iter.next().ok_or_else(|| format!("{name} needs a value")),
            }
        };
        match flag.as_str() {
            "--" => positional_only = true,
            "-h" | "--help" => return Ok(Action::Help),
            "-V" | "--version" => return Ok(Action::Version),
            "--list-rules" => return Ok(Action::ListRules),
            "--explain" => return Ok(Action::Explain(value("--explain")?)),
            "-f" | "--format" => {
                opts.format = match value("--format")?.as_str() {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    "sarif" => Format::Sarif,
                    other => return Err(format!("unknown format \"{other}\" (text, json, sarif)")),
                }
            }
            "-o" | "--output" => opts.output = Some(PathBuf::from(value("--output")?)),
            "--fail-on" => {
                let v = value("--fail-on")?;
                opts.fail_on = if v.eq_ignore_ascii_case("never") || v.eq_ignore_ascii_case("none")
                {
                    None
                } else {
                    Some(Severity::parse(&v).ok_or_else(|| {
                        format!("unknown level \"{v}\" (high, medium, low, info, never)")
                    })?)
                };
            }
            "--disable" => {
                for id in value("--disable")?.split(',') {
                    let id = id.trim().to_ascii_lowercase();
                    if id.is_empty() {
                        continue;
                    }
                    if find_rule(&id).is_none() {
                        return Err(format!("unknown rule \"{id}\" (see --list-rules)"));
                    }
                    opts.disabled.insert(id);
                }
            }
            "-p" | "--prefix" => opts.prefix = Some(PathBuf::from(value("--prefix")?)),
            "--no-includes" => opts.follow_includes = false,
            other => return Err(format!("unknown option \"{other}\"; try --help")),
        }
    }
    if opts.files.is_empty() {
        return Err("no configuration file given; try --help".to_string());
    }
    Ok(Action::Lint(opts))
}

fn run(action: Action) -> Result<u8, String> {
    let opts = match action {
        Action::Help => {
            print!("{USAGE}");
            return Ok(0);
        }
        Action::Version => {
            println!("ngxlint {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        Action::ListRules => {
            print!("{}", rule_table());
            return Ok(0);
        }
        Action::Explain(id) => {
            let rule = find_rule(&id.to_ascii_lowercase())
                .ok_or_else(|| format!("unknown rule \"{id}\" (see --list-rules)"))?;
            println!(
                "{} ({}, {})\n",
                rule.id,
                rule.severity.as_str(),
                rule.category
            );
            println!("{}\n", rule.summary);
            println!("{}\n", rule.explanation);
            println!("Fix: {}", rule.hint);
            return Ok(0);
        }
        Action::Lint(opts) => opts,
    };

    let load = LoadOptions {
        prefix: opts.prefix.clone(),
        follow_includes: opts.follow_includes,
    };
    let mut items: Vec<Item> = Vec::new();
    for file in &opts.files {
        let cfg = load_file(file, &load).map_err(|e| format!("{}: {e}", file.display()))?;
        items.extend(ngxlint::check(&cfg, &opts.disabled));
    }

    let report = match opts.format {
        Format::Text => render_text(&items),
        Format::Json => render_json(&items),
        Format::Sarif => render_sarif(&items),
    };
    match &opts.output {
        Some(path) => {
            fs::write(path, report).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        None => {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(report.as_bytes())
                .and_then(|()| stdout.flush())
                .map_err(|e| format!("writing report: {e}"))?;
        }
    }

    let failed = opts
        .fail_on
        .is_some_and(|level| items.iter().any(|i| i.severity >= level));
    Ok(u8::from(failed))
}

fn rule_table() -> String {
    let mut out = format!(
        "{:<24} {:<8} {:<12} SUMMARY\n",
        "ID", "SEVERITY", "CATEGORY"
    );
    for r in RULES {
        out.push_str(&format!(
            "{:<24} {:<8} {:<12} {}\n",
            r.id,
            r.severity.as_str(),
            r.category,
            r.summary
        ));
    }
    out
}
