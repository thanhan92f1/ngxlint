//! Tree-walking and value-parsing helpers shared by the rules.

use std::collections::HashSet;

use crate::parser::Directive;

/// Blocks whose bodies are data (key/value pairs), not directives.
fn is_literal_block(name: &str) -> bool {
    matches!(
        name,
        "map" | "geo" | "types" | "split_clients" | "charset_map" | "match"
    )
}

/// Visit every directive in `dirs` depth-first, passing its ancestors
/// (outermost first). The bodies of map/geo/types-like blocks are skipped.
pub fn walk<'a, F>(dirs: &'a [Directive], mut f: F)
where
    F: FnMut(&'a Directive, &[&'a Directive]),
{
    let mut parents = Vec::new();
    walk_inner(dirs, &mut parents, &mut f);
}

fn walk_inner<'a, F>(dirs: &'a [Directive], parents: &mut Vec<&'a Directive>, f: &mut F)
where
    F: FnMut(&'a Directive, &[&'a Directive]),
{
    for d in dirs {
        f(d, parents.as_slice());
        if let Some(children) = &d.block {
            if is_literal_block(&d.name) {
                continue;
            }
            parents.push(d);
            walk_inner(children, parents, f);
            parents.pop();
        }
    }
}

/// The directive lists that are in scope for a directive with the given
/// ancestors: the top level of the configuration, then each ancestor's body.
pub fn levels<'a>(root: &'a [Directive], parents: &[&'a Directive]) -> Vec<&'a [Directive]> {
    let mut out = vec![root];
    for &p in parents {
        out.push(p.children());
    }
    out
}

/// The directives named `name` that apply at the innermost level, following
/// nginx's array-directive inheritance: the nearest level that declares the
/// directive at all wins, outer levels are ignored.
pub fn effective<'a>(levels: &[&'a [Directive]], name: &str) -> Vec<&'a Directive> {
    for &level in levels.iter().rev() {
        let found: Vec<&'a Directive> = level.iter().filter(|d| d.name == name).collect();
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

/// True when any level declares `name`.
pub fn declared(levels: &[&[Directive]], name: &str) -> bool {
    levels.iter().any(|l| l.iter().any(|d| d.name == name))
}

/// A `server { }` block in http context together with its ancestors.
pub struct Server<'a> {
    pub dir: &'a Directive,
    pub parents: Vec<&'a Directive>,
}

impl<'a> Server<'a> {
    /// Levels in scope inside the server block (including its own body).
    pub fn levels(&self, root: &'a [Directive]) -> Vec<&'a [Directive]> {
        let mut lv = levels(root, &self.parents);
        lv.push(self.dir.children());
        lv
    }
}

/// All HTTP `server` blocks (not those of `stream`, `mail` or `upstream`).
/// Top-level server blocks in a snippet file count as HTTP servers.
pub fn http_servers(root: &[Directive]) -> Vec<Server<'_>> {
    let mut out = Vec::new();
    walk(root, |d, parents| {
        if d.name != "server" || d.block.is_none() {
            return;
        }
        let foreign = parents
            .iter()
            .any(|p| matches!(p.name.as_str(), "stream" | "mail" | "upstream" | "server"));
        if !foreign {
            out.push(Server {
                dir: d,
                parents: parents.to_vec(),
            });
        }
    });
    out
}

/// Names of all `upstream NAME { }` blocks, lower-cased.
pub fn upstream_names(root: &[Directive]) -> HashSet<String> {
    let mut out = HashSet::new();
    walk(root, |d, _| {
        if d.name == "upstream" && d.block.is_some() {
            if let Some(name) = d.arg(0) {
                out.insert(name.to_ascii_lowercase());
            }
        }
    });
    out
}

/// Names of the variables referenced in `s` (`$name` and `${name}`).
pub fn variables(s: &str) -> Vec<String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            if b.get(i + 1) == Some(&b'{') {
                if let Some(end) = s[i + 2..].find('}') {
                    out.push(s[i + 2..i + 2 + end].to_string());
                    i += 3 + end;
                    continue;
                }
            } else {
                let start = i + 1;
                let mut j = start;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                if j > start {
                    out.push(s[start..j].to_string());
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// Variables that always expand to the path or query part of a URL.
const PATH_VARS: &[&str] = &[
    "request_uri",
    "uri",
    "document_uri",
    "is_args",
    "args",
    "query_string",
];

/// Position of variable reference `pat` (`$name` or `${name}`) in `s`,
/// requiring that a bare `$name` is not followed by more name characters.
fn find_var(s: &str, pat: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(off) = s[from..].find(pat) {
        let i = from + off;
        let after = s[i + pat.len()..].chars().next();
        let continues = after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if pat.ends_with('}') || !continues {
            return Some(i);
        }
        from = i + pat.len();
    }
    None
}

/// The `host[:port]` part of a proxy_pass-style address: the text after the
/// scheme up to the first `/` or the first path variable such as
/// `$request_uri`.
pub fn host_part(url: &str) -> &str {
    let rest = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => url,
    };
    let mut end = rest.find('/').unwrap_or(rest.len());
    for v in PATH_VARS {
        for pat in [format!("${v}"), format!("${{{v}}}")] {
            if let Some(i) = find_var(rest, &pat) {
                end = end.min(i);
            }
        }
    }
    &rest[..end]
}

/// Strip a trailing `:port` from a host (IPv6 literals are kept as is).
pub fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        return host;
    }
    match host.rsplit_once(':') {
        Some((h, _)) => h,
        None => host,
    }
}

/// Split a location's arguments into (modifier, path). The modifier is one
/// of "", "=", "~", "~*", "^~"; named locations keep their leading `@`.
pub fn location_match(d: &Directive) -> Option<(String, String)> {
    match d.args.len() {
        1 => {
            let a = &d.args[0];
            if !a.quoted {
                for m in ["^~", "~*", "=", "~"] {
                    if let Some(rest) = a.value.strip_prefix(m) {
                        if !rest.is_empty() {
                            return Some((m.to_string(), rest.to_string()));
                        }
                    }
                }
            }
            Some((String::new(), a.value.clone()))
        }
        2 => Some((d.args[0].value.clone(), d.args[1].value.clone())),
        _ => None,
    }
}

/// A parsed `listen` directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen {
    /// Normalised socket key such as `*:443`, `[::]:80` or `unix:/run/x`.
    pub key: String,
    /// TCP port, `None` for UNIX sockets.
    pub port: Option<u16>,
    pub ssl: bool,
    pub http2: bool,
    pub quic: bool,
}

impl Listen {
    /// Parse the arguments of a `listen` directive.
    pub fn parse(d: &Directive) -> Listen {
        let raw = d.arg(0).unwrap_or("");
        let params: Vec<String> = d
            .args
            .iter()
            .skip(1)
            .map(|a| a.value.to_ascii_lowercase())
            .collect();
        let has = |p: &str| params.iter().any(|x| x == p);
        let (ssl, http2, quic) = (has("ssl"), has("http2"), has("quic"));
        if raw.starts_with("unix:") {
            return Listen {
                key: raw.to_string(),
                port: None,
                ssl,
                http2,
                quic,
            };
        }
        let (host, port) = split_host_port(raw);
        let host = if host.is_empty() || host == "0.0.0.0" {
            "*".to_string()
        } else {
            host.to_ascii_lowercase()
        };
        let port = port.unwrap_or(80);
        Listen {
            key: format!("{host}:{port}"),
            port: Some(port),
            ssl,
            http2,
            quic,
        }
    }
}

fn split_host_port(raw: &str) -> (String, Option<u16>) {
    let all_digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    if all_digits(raw) {
        return (String::new(), raw.parse().ok());
    }
    if let Some(rest) = raw.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = format!("[{}]", &rest[..end]);
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse().ok());
            return (host, port);
        }
    }
    match raw.rsplit_once(':') {
        Some((h, p)) if all_digits(p) => (h.to_string(), p.parse().ok()),
        _ => (raw.to_string(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::load_str;

    #[test]
    fn variables_are_extracted() {
        assert_eq!(
            variables("https://$host${request_uri}?a=$arg_x&b=$1"),
            vec!["host", "request_uri", "arg_x", "1"]
        );
        assert!(variables("no vars, just $ and $").is_empty());
    }

    #[test]
    fn host_part_stops_at_path() {
        assert_eq!(host_part("http://backend/api/"), "backend");
        assert_eq!(host_part("http://$host$request_uri"), "$host");
        assert_eq!(host_part("http://backend$request_uri"), "backend");
        assert_eq!(host_part("http://backend${uri}"), "backend");
        assert_eq!(host_part("http://$upstream_x:8080"), "$upstream_x:8080");
        assert_eq!(host_part("127.0.0.1:9000"), "127.0.0.1:9000");
        assert_eq!(host_part("http://$uri_host/x"), "$uri_host");
    }

    #[test]
    fn strip_ports() {
        assert_eq!(strip_port("example.com:8080"), "example.com");
        assert_eq!(strip_port("[2001:db8::1]:443"), "[2001:db8::1]:443");
        assert_eq!(strip_port("backend"), "backend");
    }

    fn listen(src: &str) -> Listen {
        let cfg = load_str("t.conf", src);
        Listen::parse(&cfg.root[0])
    }

    #[test]
    fn listen_forms() {
        let l = listen("listen 443 ssl http2;");
        assert_eq!(l.key, "*:443");
        assert_eq!(l.port, Some(443));
        assert!(l.ssl && l.http2 && !l.quic);
        assert_eq!(listen("listen [::]:443 quic;").key, "[::]:443");
        assert_eq!(listen("listen 192.0.2.10;").key, "192.0.2.10:80");
        assert_eq!(listen("listen 0.0.0.0:8080;").key, "*:8080");
        assert_eq!(listen("listen *:80 default_server;").key, "*:80");
        assert_eq!(listen("listen unix:/run/nginx.sock;").port, None);
        assert_eq!(listen("listen localhost:8000;").key, "localhost:8000");
    }

    #[test]
    fn location_modifiers() {
        let cfg = load_str(
            "t.conf",
            "location /a {}\nlocation ~* \\.php$ {}\nlocation =/exact {}\nlocation @named {}",
        );
        let m: Vec<(String, String)> = cfg
            .root
            .iter()
            .map(|d| location_match(d).unwrap())
            .collect();
        assert_eq!(m[0], (String::new(), "/a".to_string()));
        assert_eq!(m[1], ("~*".to_string(), "\\.php$".to_string()));
        assert_eq!(m[2], ("=".to_string(), "/exact".to_string()));
        assert_eq!(m[3], (String::new(), "@named".to_string()));
    }

    #[test]
    fn effective_uses_nearest_level() {
        let cfg = load_str(
            "t.conf",
            "http { add_header A 1; server { add_header B 2; location / { } } }",
        );
        let http = &cfg.root[0];
        let server = &http.children()[1];
        let location = &server.children()[1];
        let lv = levels(&cfg.root, &[http, server, location]);
        let found = effective(&lv, "add_header");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].arg(0), Some("B"));
        assert!(declared(&lv, "add_header"));
        assert!(!declared(&lv, "resolver"));
    }
}
