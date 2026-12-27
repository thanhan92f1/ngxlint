//! Rule catalogue and the shared helpers rules are built from.

mod checks;
mod util;

use std::collections::HashSet;

use crate::loader::Config;

pub use util::{host_part, location_match, variables, Listen};

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    /// Lower-case name used in output and on the command line.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    /// Parse a severity name (case-insensitive).
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            _ => None,
        }
    }

    /// SARIF `level` for this severity.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }

    /// Value for the `security-severity` SARIF property (0.0 - 10.0).
    pub fn security_score(self) -> &'static str {
        match self {
            Severity::High => "8.0",
            Severity::Medium => "5.5",
            Severity::Low => "3.0",
            Severity::Info => "1.0",
        }
    }
}

/// One problem reported by a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    /// Index into [`Config::files`].
    pub file: usize,
    pub line: usize,
    pub message: String,
}

type CheckFn = fn(&Config, &mut Vec<Finding>);

/// A lint rule.
pub struct Rule {
    /// Stable identifier used with `--disable` and inline comments.
    pub id: &'static str,
    /// Default severity; individual findings may be lower or higher.
    pub severity: Severity,
    /// `security` or `correctness`.
    pub category: &'static str,
    /// One-line summary.
    pub summary: &'static str,
    /// Why the pattern is a problem.
    pub explanation: &'static str,
    /// How to fix it.
    pub hint: &'static str,
    check: Option<CheckFn>,
}

/// Every rule, in the order they are documented.
pub static RULES: &[Rule] = &[
    Rule {
        id: "parse-error",
        severity: Severity::High,
        category: "correctness",
        summary: "The file could not be parsed",
        explanation: "The configuration has a syntax error (unbalanced braces, a missing semicolon, an unterminated quote). nginx refuses to start with it, and nothing after the error is checked.",
        hint: "Fix the syntax error; `nginx -t` shows the same problem.",
        check: None,
    },
    Rule {
        id: "include-error",
        severity: Severity::Info,
        category: "correctness",
        summary: "An include could not be followed",
        explanation: "An include points to a file that does not exist under the configuration prefix, uses a variable, is nested too deeply or includes itself. The included directives were not checked.",
        hint: "Run ngxlint on a full copy of the configuration tree, or pass --prefix with the directory nginx resolves relative includes against.",
        check: None,
    },
    Rule {
        id: "server-tokens",
        severity: Severity::Low,
        category: "security",
        summary: "nginx version is disclosed",
        explanation: "server_tokens defaults to on, which puts the exact nginx version into the Server response header and into built-in error pages. That makes it trivial to match the server against known vulnerabilities.",
        hint: "Add `server_tokens off;` to the http block.",
        check: Some(checks::server_tokens),
    },
    Rule {
        id: "ssl-protocols",
        severity: Severity::High,
        category: "security",
        summary: "Obsolete SSL/TLS protocol versions are enabled",
        explanation: "SSLv2 and SSLv3 are broken (DROWN, POODLE). TLS 1.0 and 1.1 were deprecated by RFC 8996 and lack modern AEAD cipher suites. Enabling them allows downgrade attacks and fails most compliance baselines.",
        hint: "Use `ssl_protocols TLSv1.2 TLSv1.3;`.",
        check: Some(checks::ssl_protocols),
    },
    Rule {
        id: "weak-ssl-ciphers",
        severity: Severity::Medium,
        category: "security",
        summary: "Weak cipher suites are enabled",
        explanation: "The cipher list enables suites built on RC4, DES/3DES, MD5, export-grade keys, or anonymous/NULL authentication and encryption. These are breakable or provide no authentication at all.",
        hint: "Use a curated list such as `ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;`.",
        check: Some(checks::weak_ssl_ciphers),
    },
    Rule {
        id: "missing-hsts",
        severity: Severity::Medium,
        category: "security",
        summary: "TLS server does not send Strict-Transport-Security",
        explanation: "Without HSTS a browser that is sent to http:// (by a link, a typed URL or an attacker) talks plain HTTP first, which can be intercepted and stripped of the redirect to HTTPS.",
        hint: "Add `add_header Strict-Transport-Security \"max-age=63072000\" always;` to the server block (and to every location that has its own add_header).",
        check: Some(checks::missing_hsts),
    },
    Rule {
        id: "add-header-inheritance",
        severity: Severity::Medium,
        category: "security",
        summary: "add_header in a nested block drops inherited headers",
        explanation: "add_header directives are inherited from the enclosing level only if the current level has none. A single add_header in a location silently removes every header set at server or http level there, often including security headers such as HSTS or CSP.",
        hint: "Repeat the inherited headers in the nested block, move them into a snippet that every level includes, or use `add_header_inherit merge;` (nginx 1.29.3+).",
        check: Some(checks::add_header_inheritance),
    },
    Rule {
        id: "alias-traversal",
        severity: Severity::High,
        category: "security",
        summary: "alias without matching trailing slash allows path traversal",
        explanation: "With `location /files { alias /srv/files/; }` a request for /files../secret is mapped to /srv/files/../secret, giving read access to the parent directory of the alias target.",
        hint: "Make the location and the alias agree: `location /files/ { alias /srv/files/; }`.",
        check: Some(checks::alias_traversal),
    },
    Rule {
        id: "uri-crlf-injection",
        severity: Severity::High,
        category: "security",
        summary: "Decoded $uri used where CR/LF can inject headers",
        explanation: "$uri and $document_uri hold the normalised, URL-decoded path. An encoded %0d%0a in the request becomes a real line break, so using these variables in a redirect, a response header, a rewrite target or an upstream URL allows HTTP header injection or request splitting.",
        hint: "Use $request_uri (not decoded) instead, or capture only safe characters with a regex.",
        check: Some(checks::uri_crlf_injection),
    },
    Rule {
        id: "proxy-pass-resolver",
        severity: Severity::Medium,
        category: "correctness",
        summary: "proxy_pass with variables but no resolver",
        explanation: "When proxy_pass (or fastcgi_pass, grpc_pass, ...) contains variables, nginx resolves the host name at request time. Unless the name matches an upstream{} block, this needs a resolver directive; without one every request fails with 502 and \"no resolver defined\" in the error log.",
        hint: "Add `resolver <dns-server> valid=30s;` to the server or http block, or point proxy_pass at an upstream{} block.",
        check: Some(checks::proxy_pass_resolver),
    },
    Rule {
        id: "autoindex",
        severity: Severity::Low,
        category: "security",
        summary: "Directory listing is enabled",
        explanation: "autoindex on lists every file in a directory that has no index file, which commonly exposes backups, dumps and other files that were never meant to be linked.",
        hint: "Remove `autoindex on;` or restrict it to a location that only serves public files.",
        check: Some(checks::autoindex),
    },
    Rule {
        id: "if-is-evil",
        severity: Severity::Medium,
        category: "correctness",
        summary: "if inside location contains directives other than return/rewrite",
        explanation: "if in a location creates an implicit nested location. Only rewrite-module directives (return, rewrite, set, break) behave predictably inside it; others such as proxy_pass, try_files or add_header may be ignored, applied to the wrong request or crash older versions.",
        hint: "Use map{} to compute values, separate locations, or `return` / `rewrite ... last;` inside the if.",
        check: Some(checks::if_is_evil),
    },
    Rule {
        id: "client-max-body-size",
        severity: Severity::Info,
        category: "correctness",
        summary: "Proxied server without client_max_body_size",
        explanation: "client_max_body_size defaults to 1m. Applications behind a proxy that accept uploads then fail with 413 Request Entity Too Large in ways that are hard to trace back to nginx.",
        hint: "Set client_max_body_size explicitly in the server or location (for example `client_max_body_size 20m;`).",
        check: Some(checks::client_max_body_size),
    },
    Rule {
        id: "root-in-location",
        severity: Severity::Low,
        category: "correctness",
        summary: "root set in a location but not at server level",
        explanation: "When root is only set inside location blocks, every request that matches another location (including error pages and internal redirects) falls back to the compiled-in default document root, which usually exposes the stock html directory or returns surprising 404s.",
        hint: "Set root once at server level and only override it in locations that really need a different tree.",
        check: Some(checks::root_in_location),
    },
    Rule {
        id: "open-proxy",
        severity: Severity::High,
        category: "security",
        summary: "Upstream host taken from client input",
        explanation: "proxy_pass builds its upstream host from a client-controlled value such as $host, $http_host, an argument, a cookie or a regex capture. Anyone can then make the server fetch arbitrary hosts, including internal ones (SSRF / open proxy).",
        hint: "Proxy to a fixed upstream, or validate the value with a map{} that only yields known hosts.",
        check: Some(checks::open_proxy),
    },
    Rule {
        id: "real-ip-trust",
        severity: Severity::Medium,
        category: "security",
        summary: "Client IP headers are trusted incorrectly",
        explanation: "real_ip_header only takes effect for addresses listed in set_real_ip_from; without it the directive does nothing, and with 0.0.0.0/0 every client can spoof its address (bypassing allow/deny and rate limits). Forwarding $http_x_forwarded_for passes a client-supplied value upstream unchanged.",
        hint: "List only your load balancers in set_real_ip_from and forward `$proxy_add_x_forwarded_for`.",
        check: Some(checks::real_ip_trust),
    },
    Rule {
        id: "listen-ssl",
        severity: Severity::Medium,
        category: "correctness",
        summary: "listen and TLS settings are inconsistent",
        explanation: "A listen on port 443 without the ssl parameter serves plain HTTP on the HTTPS port; mixing ssl and non-ssl listens on the same port within a server is almost always a typo. `ssl on;` was removed in nginx 1.25.1 and the http2 listen parameter is deprecated.",
        hint: "Use `listen 443 ssl;` and `listen [::]:443 ssl;` together with `http2 on;`.",
        check: Some(checks::listen_ssl),
    },
    Rule {
        id: "duplicate-server-name",
        severity: Severity::Medium,
        category: "correctness",
        summary: "The same server_name is defined twice on one address",
        explanation: "When two server blocks listen on the same address and port with the same server_name, nginx warns \"conflicting server name\" and silently ignores the second block.",
        hint: "Merge the two server blocks or remove the duplicate name.",
        check: Some(checks::duplicate_server_name),
    },
];

/// Look up a rule by id.
pub fn find_rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}

/// Run every rule not in `disabled` and return the findings that are not
/// suppressed by inline comments, sorted by file and line.
pub fn lint(cfg: &Config, disabled: &HashSet<String>) -> Vec<Finding> {
    let mut all = cfg.diagnostics.clone();
    for rule in RULES {
        let Some(check) = rule.check else {
            continue;
        };
        if disabled.contains(rule.id) {
            continue;
        }
        check(cfg, &mut all);
    }
    all.retain(|f| !disabled.contains(f.rule));
    all.retain(|f| {
        !cfg.files
            .get(f.file)
            .is_some_and(|sf| sf.suppressions.is_suppressed(f.rule, f.line))
    });
    all.sort_by(|a, b| {
        (a.file, a.line, a.rule, &a.message).cmp(&(b.file, b.line, b.rule, &b.message))
    });
    all.dedup();
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids_are_unique_and_documented() {
        let mut seen = HashSet::new();
        for r in RULES {
            assert!(seen.insert(r.id), "duplicate rule id {}", r.id);
            assert!(!r.summary.is_empty() && !r.explanation.is_empty() && !r.hint.is_empty());
            assert!(r.category == "security" || r.category == "correctness");
            assert!(r.id.chars().all(|c| c.is_ascii_lowercase() || c == '-'));
        }
    }

    #[test]
    fn severity_ordering_and_parsing() {
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Low > Severity::Info);
        assert_eq!(Severity::parse("MEDIUM"), Some(Severity::Medium));
        assert_eq!(Severity::parse("critical"), None);
        assert_eq!(Severity::High.sarif_level(), "error");
        assert_eq!(Severity::Info.sarif_level(), "note");
    }
}
