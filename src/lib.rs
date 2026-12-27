//! ngxlint: an offline security and correctness linter for nginx
//! configuration files.
//!
//! ```
//! use std::collections::HashSet;
//!
//! let cfg = ngxlint::loader::load_str("nginx.conf", "http { server { listen 80; autoindex on; } }");
//! let items = ngxlint::check(&cfg, &HashSet::new());
//! assert!(items.iter().any(|i| i.rule == "autoindex"));
//! ```

pub mod lexer;
pub mod loader;
pub mod parser;
pub mod report;
pub mod rules;

use std::collections::HashSet;

/// Run all rules not listed in `disabled` and resolve the findings to
/// printable items.
pub fn check(cfg: &loader::Config, disabled: &HashSet<String>) -> Vec<report::Item> {
    report::items(cfg, &rules::lint(cfg, disabled))
}
