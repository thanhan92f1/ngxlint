//! Loads a configuration file, expands `include` directives and collects
//! inline suppression comments.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::lexer::{self, Comment, Token};
use crate::parser::{self, Directive};
use crate::rules::{Finding, Severity};

/// Maximum depth of nested includes.
const MAX_INCLUDE_DEPTH: usize = 16;

/// Rules disabled by `# ngxlint:disable=...` comments in one file.
#[derive(Debug, Clone, Default)]
pub struct Suppressions {
    /// Rules disabled for the whole file (`all` disables every rule).
    pub file_wide: HashSet<String>,
    /// Rules disabled for findings reported on a given line.
    pub lines: HashMap<usize, HashSet<String>>,
}

impl Suppressions {
    /// Build suppressions from the comments of a file.
    ///
    /// A marker comment that follows a directive on the same line applies to
    /// that line; a marker on a line of its own applies to the next line that
    /// holds a token.
    pub fn from_lexed(tokens: &[Token], comments: &[Comment]) -> Self {
        let mut s = Self::default();
        for c in comments {
            let Some((file_wide, rules)) = parse_marker(&c.text) else {
                continue;
            };
            if file_wide {
                s.file_wide.extend(rules);
                continue;
            }
            let target = if c.trailing {
                Some(c.line)
            } else {
                tokens.iter().find(|t| t.line > c.line).map(|t| t.line)
            };
            if let Some(line) = target {
                s.lines.entry(line).or_default().extend(rules);
            }
        }
        s
    }

    /// True when `rule` is suppressed for a finding on `line`.
    pub fn is_suppressed(&self, rule: &str, line: usize) -> bool {
        let hit = |set: &HashSet<String>| set.contains(rule) || set.contains("all");
        hit(&self.file_wide) || self.lines.get(&line).is_some_and(hit)
    }
}

/// Parse `ngxlint:disable=a,b`, `ngxlint:disable`, `ngxlint:disable-file=a`.
fn parse_marker(text: &str) -> Option<(bool, Vec<String>)> {
    let rest = text.trim().strip_prefix("ngxlint:")?;
    let word = rest.split_whitespace().next().unwrap_or("");
    let (kind, list) = word.split_once('=').unwrap_or((word, ""));
    let file_wide = match kind {
        "disable" => false,
        "disable-file" => true,
        _ => return None,
    };
    let rules: Vec<String> = if list.is_empty() {
        vec!["all".to_string()]
    } else {
        list.split(',')
            .map(|r| r.trim().to_ascii_lowercase())
            .filter(|r| !r.is_empty())
            .collect()
    };
    Some((file_wide, rules))
}

/// One loaded source file.
#[derive(Debug, Clone)]
pub struct SourceFile {
    /// Path as shown in reports (forward slashes).
    pub display: String,
    pub suppressions: Suppressions,
}

/// A fully loaded configuration: the directive tree with includes expanded.
#[derive(Debug, Clone, Default)]
pub struct Config {
    pub files: Vec<SourceFile>,
    pub root: Vec<Directive>,
    /// Problems found while loading (syntax errors, missing includes).
    pub diagnostics: Vec<Finding>,
}

/// Options for [`load_file`].
#[derive(Debug, Clone)]
pub struct LoadOptions {
    /// Directory relative `include` paths are resolved against. Defaults to
    /// the directory of the main file, like nginx's `--conf-path` prefix.
    pub prefix: Option<PathBuf>,
    /// Expand `include` directives.
    pub follow_includes: bool,
}

impl Default for LoadOptions {
    fn default() -> Self {
        Self {
            prefix: None,
            follow_includes: true,
        }
    }
}

/// Load a configuration file from disk. Only failing to read the main file
/// is an error; every other problem becomes a diagnostic.
pub fn load_file(path: &Path, opts: &LoadOptions) -> io::Result<Config> {
    let bytes = fs::read(path)?;
    let src = String::from_utf8_lossy(&bytes);
    let prefix = opts.prefix.clone().unwrap_or_else(|| parent_dir(path));
    let mut loader = Loader {
        cfg: Config::default(),
        prefix,
        follow: opts.follow_includes,
        stack: Vec::new(),
    };
    let root = loader.load_source(path, &src, 0);
    loader.cfg.root = root;
    Ok(loader.cfg)
}

/// Load configuration text without touching the file system; `include`
/// directives are kept as they are.
pub fn load_str(name: &str, src: &str) -> Config {
    let mut loader = Loader {
        cfg: Config::default(),
        prefix: PathBuf::from("."),
        follow: false,
        stack: Vec::new(),
    };
    let root = loader.load_source(Path::new(name), src, 0);
    loader.cfg.root = root;
    loader.cfg
}

struct Loader {
    cfg: Config,
    prefix: PathBuf,
    follow: bool,
    stack: Vec<PathBuf>,
}

impl Loader {
    fn diag(
        &mut self,
        rule: &'static str,
        severity: Severity,
        file: usize,
        line: usize,
        message: String,
    ) {
        self.cfg.diagnostics.push(Finding {
            rule,
            severity,
            file,
            line,
            message,
        });
    }

    fn load_source(&mut self, path: &Path, src: &str, depth: usize) -> Vec<Directive> {
        let file = self.cfg.files.len();
        self.cfg.files.push(SourceFile {
            display: display_path(path),
            suppressions: Suppressions::default(),
        });
        let lexed = match lexer::lex(src) {
            Ok(l) => l,
            Err(e) => {
                self.diag("parse-error", Severity::High, file, e.line, e.message);
                return Vec::new();
            }
        };
        self.cfg.files[file].suppressions =
            Suppressions::from_lexed(&lexed.tokens, &lexed.comments);
        let dirs = match parser::parse(&lexed.tokens, file) {
            Ok(d) => d,
            Err(e) => {
                self.diag("parse-error", Severity::High, file, e.line, e.message);
                return Vec::new();
            }
        };
        if !self.follow {
            return dirs;
        }
        self.stack.push(canonical(path));
        let out = self.expand(dirs, depth);
        self.stack.pop();
        out
    }

    fn expand(&mut self, dirs: Vec<Directive>, depth: usize) -> Vec<Directive> {
        let mut out = Vec::with_capacity(dirs.len());
        for mut d in dirs {
            if d.name == "include" && d.block.is_none() && d.args.len() == 1 {
                let pattern = d.args[0].value.clone();
                let included = self.include(&pattern, d.file, d.line, depth);
                out.extend(included);
                continue;
            }
            if let Some(children) = d.block.take() {
                d.block = Some(self.expand(children, depth));
            }
            out.push(d);
        }
        out
    }

    fn include(&mut self, pattern: &str, file: usize, line: usize, depth: usize) -> Vec<Directive> {
        const RULE: &str = "include-error";
        if pattern.contains('$') {
            self.diag(
                RULE,
                Severity::Info,
                file,
                line,
                format!("include path \"{pattern}\" contains a variable and was not followed"),
            );
            return Vec::new();
        }
        if depth >= MAX_INCLUDE_DEPTH {
            self.diag(
                RULE,
                Severity::Info,
                file,
                line,
                format!(
                    "include \"{pattern}\" is nested more than {MAX_INCLUDE_DEPTH} levels deep"
                ),
            );
            return Vec::new();
        }
        let full = resolve(&self.prefix, pattern);
        let paths = if has_glob(pattern) {
            glob(&full)
        } else if full.is_file() {
            vec![full]
        } else {
            self.diag(
                RULE,
                Severity::Info,
                file,
                line,
                format!(
                    "included file \"{pattern}\" was not found (looked for {})",
                    display_path(&full)
                ),
            );
            return Vec::new();
        };
        let mut out = Vec::new();
        for path in paths {
            if self.stack.contains(&canonical(&path)) {
                self.diag(
                    RULE,
                    Severity::Info,
                    file,
                    line,
                    format!("include cycle: {} includes itself", display_path(&path)),
                );
                continue;
            }
            match fs::read(&path) {
                Ok(bytes) => {
                    let src = String::from_utf8_lossy(&bytes).into_owned();
                    out.extend(self.load_source(&path, &src, depth + 1));
                }
                Err(e) => self.diag(
                    RULE,
                    Severity::Info,
                    file,
                    line,
                    format!("cannot read included file {}: {e}", display_path(&path)),
                ),
            }
        }
        out
    }
}

fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn parent_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn resolve(prefix: &Path, pattern: &str) -> PathBuf {
    let p = Path::new(pattern);
    if p.is_absolute() || pattern.starts_with('/') {
        p.to_path_buf()
    } else {
        prefix.join(p)
    }
}

/// Render a path for reports: forward slashes, no leading `./`.
pub fn display_path(path: &Path) -> String {
    let mut s = path.to_string_lossy().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s
}

fn has_glob(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

/// Expand a glob pattern the way nginx does (sorted, hidden files skipped
/// unless the pattern component starts with a dot).
fn glob(pattern: &Path) -> Vec<PathBuf> {
    let mut current: Vec<PathBuf> = vec![PathBuf::new()];
    for comp in pattern.components() {
        let part = comp.as_os_str().to_string_lossy().into_owned();
        if !has_glob(&part) {
            for base in &mut current {
                base.push(comp.as_os_str());
            }
            continue;
        }
        let pat: Vec<char> = part.chars().collect();
        let mut next = Vec::new();
        for base in &current {
            let dir = if base.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                base.clone()
            };
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            let mut names: Vec<String> = entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            for name in names {
                if name.starts_with('.') && !part.starts_with('.') {
                    continue;
                }
                let chars: Vec<char> = name.chars().collect();
                if wildcard_match(&pat, &chars) {
                    next.push(base.join(&name));
                }
            }
        }
        current = next;
    }
    let mut files: Vec<PathBuf> = current.into_iter().filter(|p| p.is_file()).collect();
    files.sort();
    files
}

/// Shell-style wildcard matching supporting `*`, `?` and `[...]` classes.
pub fn wildcard_match(pat: &[char], s: &[char]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        if pi < pat.len() {
            match pat[pi] {
                '*' => {
                    star = Some((pi, si));
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    si += 1;
                    continue;
                }
                '[' => match match_class(pat, pi, s[si]) {
                    Some((true, next)) => {
                        pi = next;
                        si += 1;
                        continue;
                    }
                    Some((false, _)) => {}
                    None => {
                        if s[si] == '[' {
                            pi += 1;
                            si += 1;
                            continue;
                        }
                    }
                },
                c => {
                    if c == s[si] {
                        pi += 1;
                        si += 1;
                        continue;
                    }
                }
            }
        }
        match star {
            Some((sp, ss)) => {
                pi = sp + 1;
                si = ss + 1;
                star = Some((sp, ss + 1));
            }
            None => return false,
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Match `c` against the class starting at `pat[start] == '['`. Returns
/// whether it matched and the index after the closing `]`, or `None` when
/// the class is not terminated.
fn match_class(pat: &[char], start: usize, c: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    let negate = matches!(pat.get(i), Some('!') | Some('^'));
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < pat.len() {
        let ch = pat[i];
        if ch == ']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        if i + 2 < pat.len() && pat[i + 1] == '-' && pat[i + 2] != ']' {
            if (ch..=pat[i + 2]).contains(&c) {
                matched = true;
            }
            i += 3;
        } else {
            if ch == c {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wm(p: &str, s: &str) -> bool {
        let p: Vec<char> = p.chars().collect();
        let s: Vec<char> = s.chars().collect();
        wildcard_match(&p, &s)
    }

    #[test]
    fn wildcards() {
        assert!(wm("*.conf", "default.conf"));
        assert!(!wm("*.conf", "default.conf.bak"));
        assert!(wm("site-?.conf", "site-a.conf"));
        assert!(!wm("site-?.conf", "site-ab.conf"));
        assert!(wm("[ab]*", "beta"));
        assert!(!wm("[!ab]*", "beta"));
        assert!(wm("[a-c]x", "bx"));
        assert!(!wm("[a-c]x", "dx"));
        assert!(wm("*", ""));
        assert!(wm("a*b*c", "aXXbYYc"));
        assert!(!wm("a*b*c", "aXXbYY"));
    }

    #[test]
    fn markers() {
        assert_eq!(
            parse_marker("ngxlint:disable=autoindex,server-tokens"),
            Some((
                false,
                vec!["autoindex".to_string(), "server-tokens".to_string()]
            ))
        );
        assert_eq!(
            parse_marker("ngxlint:disable"),
            Some((false, vec!["all".to_string()]))
        );
        assert_eq!(
            parse_marker("ngxlint:disable-file=missing-hsts because redirect only"),
            Some((true, vec!["missing-hsts".to_string()]))
        );
        assert_eq!(parse_marker("just a comment"), None);
        assert_eq!(parse_marker("ngxlint:enable=x"), None);
    }

    #[test]
    fn trailing_and_leading_suppressions() {
        let src = "autoindex on; # ngxlint:disable=autoindex\n# ngxlint:disable=server-tokens\n\nserver_tokens on;\nlisten 80;\n";
        let lexed = lexer::lex(src).unwrap();
        let s = Suppressions::from_lexed(&lexed.tokens, &lexed.comments);
        assert!(s.is_suppressed("autoindex", 1));
        assert!(!s.is_suppressed("autoindex", 4));
        assert!(s.is_suppressed("server-tokens", 4));
        assert!(!s.is_suppressed("server-tokens", 5));
    }

    #[test]
    fn display_paths() {
        assert_eq!(
            display_path(Path::new("./conf/nginx.conf")),
            "conf/nginx.conf"
        );
        assert_eq!(display_path(Path::new("a\\b.conf")), "a/b.conf");
    }

    #[test]
    fn load_str_reports_parse_errors() {
        let cfg = load_str("bad.conf", "server {\n listen 80\n");
        assert_eq!(cfg.diagnostics.len(), 1);
        assert_eq!(cfg.diagnostics[0].rule, "parse-error");
        assert!(cfg.root.is_empty());
    }
}
