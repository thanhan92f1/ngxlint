//! The rule implementations. Each function appends findings for one rule.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use super::util::{
    declared, effective, host_part, http_servers, levels, location_match, strip_port,
    upstream_names, variables, walk, Listen,
};
use super::{Finding, Severity};
use crate::loader::Config;
use crate::parser::Directive;

/// Directives that send a request to an upstream.
const PASS_DIRECTIVES: &[&str] = &[
    "proxy_pass",
    "fastcgi_pass",
    "uwsgi_pass",
    "scgi_pass",
    "grpc_pass",
];

fn at(rule: &'static str, severity: Severity, d: &Directive, message: String) -> Finding {
    Finding {
        rule,
        severity,
        file: d.file,
        line: d.line,
        message,
    }
}

fn is_pass(d: &Directive) -> bool {
    PASS_DIRECTIVES.contains(&d.name.as_str())
}

pub fn server_tokens(cfg: &Config, out: &mut Vec<Finding>) {
    const ID: &str = "server-tokens";
    walk(&cfg.root, |d, _| {
        if d.name == "server_tokens" && d.arg_is(0, "on") {
            out.push(at(
                ID,
                Severity::Low,
                d,
                "server_tokens on advertises the exact nginx version in the Server header and on error pages".to_string(),
            ));
        }
    });
    let mut reported: HashSet<(usize, usize)> = HashSet::new();
    for s in http_servers(&cfg.root) {
        if !effective(&s.levels(&cfg.root), "server_tokens").is_empty() {
            continue;
        }
        let http = s.parents.iter().rev().find(|p| p.name == "http").copied();
        let anchor = http.unwrap_or(s.dir);
        if !reported.insert((anchor.file, anchor.line)) {
            continue;
        }
        let scope = if http.is_some() {
            "in this http block"
        } else {
            "for this server"
        };
        out.push(at(
            ID,
            Severity::Low,
            anchor,
            format!(
                "server_tokens is not set {scope}; nginx defaults to on and advertises its version"
            ),
        ));
    }
}

pub fn ssl_protocols(cfg: &Config, out: &mut Vec<Finding>) {
    walk(&cfg.root, |d, _| {
        if !matches!(
            d.name.as_str(),
            "ssl_protocols" | "proxy_ssl_protocols" | "grpc_ssl_protocols" | "uwsgi_ssl_protocols"
        ) {
            return;
        }
        let mut ssl = Vec::new();
        let mut tls = Vec::new();
        for a in &d.args {
            let v = a.value.as_str();
            if v.eq_ignore_ascii_case("SSLv2") || v.eq_ignore_ascii_case("SSLv3") {
                ssl.push(v);
            } else if v.eq_ignore_ascii_case("TLSv1") || v.eq_ignore_ascii_case("TLSv1.1") {
                tls.push(v);
            }
        }
        if ssl.is_empty() && tls.is_empty() {
            return;
        }
        let severity = if ssl.is_empty() {
            Severity::Medium
        } else {
            Severity::High
        };
        ssl.extend(tls);
        out.push(at(
            "ssl-protocols",
            severity,
            d,
            format!(
                "{} enables obsolete protocol(s): {}",
                d.name,
                ssl.join(", ")
            ),
        ));
    });
}

/// Cipher-string components that mark a suite (or group) as weak.
const WEAK_CIPHER_PARTS: &[&str] = &[
    "RC4", "RC2", "DES", "3DES", "MD5", "NULL", "ENULL", "ANULL", "EXP", "EXPORT", "EXPORT40",
    "EXPORT56", "EXP1024", "ADH", "AECDH", "IDEA", "SEED", "LOW", "MEDIUM",
];

/// Weak elements enabled by an OpenSSL cipher string.
pub fn weak_ciphers(list: &str) -> Vec<String> {
    let elements: Vec<&str> = list
        .split([':', ',', ' '])
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .collect();
    let excluded: HashSet<String> = elements
        .iter()
        .filter_map(|e| e.strip_prefix('!').or_else(|| e.strip_prefix('-')))
        .map(|e| e.to_ascii_uppercase())
        .collect();
    let mut weak = Vec::new();
    for e in &elements {
        if e.starts_with(['!', '-', '+', '@']) {
            continue;
        }
        let upper = e.to_ascii_uppercase();
        let is_weak = match upper.as_str() {
            "ALL" | "COMPLEMENTOFALL" | "COMPLEMENTOFDEFAULT" => {
                !(excluded.contains("ANULL") || excluded.contains("ADH"))
            }
            _ => upper
                .split(['-', '+'])
                .any(|part| WEAK_CIPHER_PARTS.contains(&part)),
        };
        if is_weak && !weak.iter().any(|w: &String| w.as_str() == *e) {
            weak.push((*e).to_string());
        }
    }
    weak
}

pub fn weak_ssl_ciphers(cfg: &Config, out: &mut Vec<Finding>) {
    walk(&cfg.root, |d, _| {
        if !matches!(
            d.name.as_str(),
            "ssl_ciphers" | "proxy_ssl_ciphers" | "grpc_ssl_ciphers" | "uwsgi_ssl_ciphers"
        ) {
            return;
        }
        let list: Vec<&str> = d.args.iter().map(|a| a.value.as_str()).collect();
        let weak = weak_ciphers(&list.join(":"));
        if weak.is_empty() {
            return;
        }
        out.push(at(
            "weak-ssl-ciphers",
            Severity::Medium,
            d,
            format!("{} enables weak cipher suites: {}", d.name, weak.join(", ")),
        ));
    });
}

/// True when the server accepts TLS connections (or clearly intends to).
fn server_is_tls(server: &Directive) -> bool {
    server.children().iter().any(|d| match d.name.as_str() {
        "listen" => {
            let l = Listen::parse(d);
            l.ssl || l.quic || l.port == Some(443)
        }
        "ssl" => d.arg_is(0, "on"),
        _ => false,
    })
}

fn names_header(d: &Directive, header: &str) -> bool {
    d.arg(0).is_some_and(|n| n.eq_ignore_ascii_case(header))
}

pub fn missing_hsts(cfg: &Config, out: &mut Vec<Finding>) {
    for s in http_servers(&cfg.root) {
        if !server_is_tls(s.dir) {
            continue;
        }
        let lv = s.levels(&cfg.root);
        let via_add_header = effective(&lv, "add_header")
            .iter()
            .any(|h| names_header(h, "Strict-Transport-Security"));
        let via_headers_more = effective(&lv, "more_set_headers").iter().any(|h| {
            h.args.iter().any(|a| {
                a.value
                    .to_ascii_lowercase()
                    .starts_with("strict-transport-security")
            })
        });
        if via_add_header || via_headers_more {
            continue;
        }
        out.push(at(
            "missing-hsts",
            Severity::Medium,
            s.dir,
            "TLS server does not send Strict-Transport-Security, so browsers can be downgraded to plain HTTP".to_string(),
        ));
    }
}

pub fn add_header_inheritance(cfg: &Config, out: &mut Vec<Finding>) {
    walk(&cfg.root, |d, parents| {
        let Some(children) = &d.block else {
            return;
        };
        let own: Vec<&Directive> = children.iter().filter(|c| c.name == "add_header").collect();
        let Some(first) = own.first() else {
            return;
        };
        let outer = levels(&cfg.root, parents);
        let mut inner = outer.clone();
        inner.push(children);
        let merges = effective(&inner, "add_header_inherit")
            .iter()
            .any(|x| x.arg_is(0, "merge"));
        if merges {
            return;
        }
        let own_names: HashSet<String> = own
            .iter()
            .filter_map(|h| h.arg(0))
            .map(str::to_ascii_lowercase)
            .collect();
        let mut dropped: Vec<&str> = Vec::new();
        for name in effective(&outer, "add_header")
            .iter()
            .filter_map(|h| h.arg(0))
        {
            let lower = name.to_ascii_lowercase();
            if !own_names.contains(&lower) && !dropped.iter().any(|x| x.eq_ignore_ascii_case(name))
            {
                dropped.push(name);
            }
        }
        if dropped.is_empty() {
            return;
        }
        out.push(at(
            "add-header-inheritance",
            Severity::Medium,
            first,
            format!(
                "add_header in this {} block replaces all inherited add_header directives; {} will not be sent here",
                d.name,
                dropped.join(", ")
            ),
        ));
    });
}

pub fn alias_traversal(cfg: &Config, out: &mut Vec<Finding>) {
    walk(&cfg.root, |d, _| {
        if d.name != "location" || d.block.is_none() {
            return;
        }
        let Some((modifier, path)) = location_match(d) else {
            return;
        };
        let prefix_match = modifier.is_empty() || modifier == "^~";
        if !prefix_match || path.ends_with('/') || path.starts_with('@') {
            return;
        }
        for alias in d.children().iter().filter(|c| c.name == "alias") {
            let Some(target) = alias.arg(0) else {
                continue;
            };
            if !target.ends_with('/') {
                continue;
            }
            out.push(at(
                "alias-traversal",
                Severity::High,
                alias,
                format!("location \"{path}\" has no trailing slash but alias \"{target}\" does; a request for \"{path}../\" escapes the alias directory"),
            ));
        }
    });
}

/// Variables holding the URL-decoded request path.
const DECODED_VARS: &[&str] = &["uri", "document_uri"];

pub fn uri_crlf_injection(cfg: &Config, out: &mut Vec<Finding>) {
    walk(&cfg.root, |d, _| {
        let values: Vec<&str> = match d.name.as_str() {
            "proxy_pass" | "grpc_pass" => d.arg(0).into_iter().collect(),
            "rewrite" | "add_header" | "proxy_set_header" | "grpc_set_header" => {
                d.arg(1).into_iter().collect()
            }
            "more_set_headers" => d.args.iter().map(|a| a.value.as_str()).collect(),
            "return" => match d.arg(0) {
                Some(code) if code.chars().all(|c| c.is_ascii_digit()) => {
                    if matches!(code, "301" | "302" | "303" | "307" | "308") {
                        d.arg(1).into_iter().collect()
                    } else {
                        Vec::new()
                    }
                }
                Some(url) => vec![url],
                None => Vec::new(),
            },
            _ => return,
        };
        let found = values
            .iter()
            .flat_map(|v| variables(v))
            .find(|v| DECODED_VARS.contains(&v.as_str()));
        if let Some(var) = found {
            out.push(at(
                "uri-crlf-injection",
                Severity::High,
                d,
                format!("${var} is URL-decoded; using it in {} lets a client inject CR/LF (%0d%0a) into headers or the upstream request", d.name),
            ));
        }
    });
}

pub fn proxy_pass_resolver(cfg: &Config, out: &mut Vec<Finding>) {
    let upstreams = upstream_names(&cfg.root);
    walk(&cfg.root, |d, parents| {
        if !is_pass(d) {
            return;
        }
        let Some(url) = d.arg(0) else {
            return;
        };
        if !url.contains('$') || url.contains("unix:") {
            return;
        }
        let host = strip_port(host_part(url));
        let variable_host = host.contains('$');
        let needs_resolver = if variable_host {
            true
        } else {
            !(host.is_empty()
                || host.starts_with('[')
                || host.parse::<Ipv4Addr>().is_ok()
                || upstreams.contains(&host.to_ascii_lowercase()))
        };
        if !needs_resolver || declared(&levels(&cfg.root, parents), "resolver") {
            return;
        }
        let message = if variable_host {
            format!("{} takes its host from \"{host}\" but no resolver is configured; unless the value always names an upstream block, requests fail with 502", d.name)
        } else {
            format!("{} contains variables, so \"{host}\" is resolved at request time, but no resolver is configured", d.name)
        };
        out.push(at("proxy-pass-resolver", Severity::Medium, d, message));
    });
}

pub fn autoindex(cfg: &Config, out: &mut Vec<Finding>) {
    walk(&cfg.root, |d, _| {
        if d.name == "autoindex" && d.arg_is(0, "on") {
            out.push(at(
                "autoindex",
                Severity::Low,
                d,
                "autoindex on exposes directory listings".to_string(),
            ));
        }
    });
}

/// Directives that are safe inside `if` in a location.
const SAFE_IN_IF: &[&str] = &["return", "rewrite", "set", "break"];

pub fn if_is_evil(cfg: &Config, out: &mut Vec<Finding>) {
    walk(&cfg.root, |d, parents| {
        if d.name != "if" || d.block.is_none() {
            return;
        }
        if !parents.last().is_some_and(|p| p.name == "location") {
            return;
        }
        let mut unsafe_names: Vec<&str> = Vec::new();
        for c in d.children() {
            let name = c.name.as_str();
            if !SAFE_IN_IF.contains(&name) && !unsafe_names.contains(&name) {
                unsafe_names.push(name);
            }
        }
        if unsafe_names.is_empty() {
            return;
        }
        out.push(at(
            "if-is-evil",
            Severity::Medium,
            d,
            format!(
                "if inside a location contains {}; only return and rewrite are reliably safe there",
                unsafe_names.join(", ")
            ),
        ));
    });
}

pub fn client_max_body_size(cfg: &Config, out: &mut Vec<Finding>) {
    for s in http_servers(&cfg.root) {
        if declared(&s.levels(&cfg.root), "client_max_body_size") {
            continue;
        }
        let mut proxied: Option<&Directive> = None;
        walk(s.dir.children(), |d, parents| {
            if proxied.is_some() || !is_pass(d) {
                return;
            }
            let local = parents.iter().any(|p| {
                p.children()
                    .iter()
                    .any(|x| x.name == "client_max_body_size")
            });
            if !local {
                proxied = Some(d);
            }
        });
        if let Some(p) = proxied {
            out.push(at(
                "client-max-body-size",
                Severity::Info,
                s.dir,
                format!(
                    "server proxies requests ({} on line {}) but client_max_body_size is not set; bodies over the 1m default are rejected with 413",
                    p.name, p.line
                ),
            ));
        }
    }
}

pub fn root_in_location(cfg: &Config, out: &mut Vec<Finding>) {
    for s in http_servers(&cfg.root) {
        if declared(&s.levels(&cfg.root), "root") {
            continue;
        }
        let mut first: Option<&Directive> = None;
        walk(s.dir.children(), |d, parents| {
            if first.is_none() && d.name == "root" && parents.iter().any(|p| p.name == "location") {
                first = Some(d);
            }
        });
        if let Some(d) = first {
            out.push(at(
                "root-in-location",
                Severity::Low,
                d,
                "root is set inside a location but not at server level; other locations fall back to the compiled-in default document root".to_string(),
            ));
        }
    }
}

/// True when a variable's value comes straight from the client.
fn client_controlled(var: &str) -> bool {
    matches!(
        var,
        "host" | "http_host" | "args" | "query_string" | "request_uri" | "uri" | "document_uri"
    ) || var.starts_with("http_")
        || var.starts_with("arg_")
        || var.starts_with("cookie_")
}

pub fn open_proxy(cfg: &Config, out: &mut Vec<Finding>) {
    walk(&cfg.root, |d, _| {
        if !is_pass(d) {
            return;
        }
        let Some(url) = d.arg(0) else {
            return;
        };
        let host = host_part(url);
        let mut tainted = variables(host).into_iter().find(|v| client_controlled(v));
        if tainted.is_none() {
            // A regex capture at the very start of the host, e.g. http://$1/.
            let leading = host.strip_prefix('$').and_then(|h| h.chars().next());
            if leading.is_some_and(|c| c.is_ascii_digit()) {
                tainted = variables(host).into_iter().next();
            }
        }
        if let Some(var) = tainted {
            out.push(at(
                "open-proxy",
                Severity::High,
                d,
                format!("{} takes its upstream host from client-controlled ${var}; anyone can use this server to reach arbitrary hosts", d.name),
            ));
        }
    });
}

/// set_real_ip_from values that trust every address.
fn trusts_everyone(v: &str) -> bool {
    matches!(v, "0.0.0.0/0" | "::/0" | "0::/0" | "::0/0")
}

pub fn real_ip_trust(cfg: &Config, out: &mut Vec<Finding>) {
    const ID: &str = "real-ip-trust";
    let mut has_trusted_source = false;
    walk(&cfg.root, |d, _| {
        if d.name == "set_real_ip_from" {
            has_trusted_source = true;
        }
    });
    walk(&cfg.root, |d, _| match d.name.as_str() {
        "set_real_ip_from" => {
            if let Some(v) = d.arg(0).filter(|v| trusts_everyone(v)) {
                out.push(at(
                    ID,
                    Severity::High,
                    d,
                    format!("set_real_ip_from {v} trusts every client, so anyone can spoof their address via the real IP header"),
                ));
            }
        }
        "real_ip_header" if !has_trusted_source => {
            out.push(at(
                ID,
                Severity::Medium,
                d,
                format!(
                    "real_ip_header {} has no effect without set_real_ip_from listing the trusted proxies",
                    d.arg(0).unwrap_or("")
                ),
            ));
        }
        "proxy_set_header"
            if names_header(d, "X-Forwarded-For")
                && d.arg(1)
                    .is_some_and(|v| v.eq_ignore_ascii_case("$http_x_forwarded_for")) =>
        {
            out.push(at(
                ID,
                Severity::Low,
                d,
                "X-Forwarded-For is forwarded exactly as the client sent it; use $proxy_add_x_forwarded_for".to_string(),
            ));
        }
        _ => {}
    });
}

pub fn listen_ssl(cfg: &Config, out: &mut Vec<Finding>) {
    const ID: &str = "listen-ssl";
    for s in http_servers(&cfg.root) {
        let children = s.dir.children();
        let ssl_on = children
            .iter()
            .find(|d| d.name == "ssl" && d.arg_is(0, "on"));
        if let Some(d) = ssl_on {
            out.push(at(
                ID,
                Severity::Low,
                d,
                "\"ssl on\" was removed in nginx 1.25.1; use the ssl parameter of listen"
                    .to_string(),
            ));
        }
        let listens: Vec<(&Directive, Listen)> = children
            .iter()
            .filter(|d| d.name == "listen")
            .map(|d| (d, Listen::parse(d)))
            .collect();
        for (d, l) in &listens {
            if l.http2 {
                out.push(at(
                    ID,
                    Severity::Info,
                    d,
                    "the http2 parameter of listen is deprecated since nginx 1.25.1; use \"http2 on;\"".to_string(),
                ));
            }
            if l.ssl || l.quic || ssl_on.is_some() {
                continue;
            }
            if l.port == Some(443) {
                out.push(at(
                    ID,
                    Severity::Medium,
                    d,
                    "listen on port 443 without the ssl parameter serves plain HTTP on the HTTPS port".to_string(),
                ));
            } else if listens
                .iter()
                .any(|(_, o)| o.ssl && o.port == l.port && l.port.is_some())
            {
                out.push(at(
                    ID,
                    Severity::Medium,
                    d,
                    format!(
                        "listen {} lacks the ssl parameter while another listen on the same port in this server has it",
                        d.arg(0).unwrap_or("")
                    ),
                ));
            }
        }
    }
}

pub fn duplicate_server_name(cfg: &Config, out: &mut Vec<Finding>) {
    let mut seen: HashMap<(String, String), (usize, usize)> = HashMap::new();
    for s in http_servers(&cfg.root) {
        let children = s.dir.children();
        let mut keys: Vec<String> = children
            .iter()
            .filter(|d| d.name == "listen")
            .map(|d| Listen::parse(d).key)
            .collect();
        if keys.is_empty() {
            keys.push("*:80".to_string());
        }
        keys.sort();
        keys.dedup();
        let mut names: Vec<(String, &Directive)> = Vec::new();
        for sn in children.iter().filter(|d| d.name == "server_name") {
            for a in &sn.args {
                let name = a.value.to_ascii_lowercase();
                if name.is_empty() || name == "_" || names.iter().any(|(n, _)| *n == name) {
                    continue;
                }
                names.push((name, sn));
            }
        }
        for (name, sn) in names {
            let mut reported = false;
            for key in &keys {
                let entry = (key.clone(), name.clone());
                if let Some(&(file, line)) = seen.get(&entry) {
                    if !reported {
                        let first = cfg.files.get(file).map_or("", |f| f.display.as_str());
                        out.push(at(
                            "duplicate-server-name",
                            Severity::Medium,
                            sn,
                            format!("server_name \"{name}\" on {key} is already defined at {first}:{line}; nginx ignores this duplicate"),
                        ));
                        reported = true;
                    }
                } else {
                    seen.insert(entry, (sn.file, sn.line));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::weak_ciphers;

    #[test]
    fn cipher_strings() {
        assert!(weak_ciphers("HIGH:!aNULL:!MD5").is_empty());
        assert!(weak_ciphers("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305").is_empty());
        assert_eq!(weak_ciphers("HIGH:RC4-SHA:!aNULL"), vec!["RC4-SHA"]);
        assert_eq!(weak_ciphers("DES-CBC3-SHA"), vec!["DES-CBC3-SHA"]);
        assert_eq!(weak_ciphers("ALL"), vec!["ALL"]);
        assert!(weak_ciphers("ALL:!aNULL:!eNULL:!LOW:!EXP:!RC4:!3DES:!MD5").is_empty());
        assert_eq!(weak_ciphers("HIGH:MEDIUM"), vec!["MEDIUM"]);
        assert_eq!(weak_ciphers("aNULL"), vec!["aNULL"]);
        assert!(weak_ciphers("HIGH:+3DES").is_empty());
    }
}
