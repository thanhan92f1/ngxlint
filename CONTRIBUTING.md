# Contributing to ngxlint

Thanks for your interest! Bug reports, false-positive reports and new rule
ideas are all welcome.

## Reporting a false positive or a missed issue

Open an issue with a minimal configuration snippet that reproduces it, the
ngxlint version (`ngxlint --version`) and, if relevant, the nginx version
you run. Please replace real host names and addresses with `example.com` and
documentation ranges (192.0.2.0/24, 2001:db8::/32).

## Development

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

The minimum supported Rust version is 1.74; please do not use newer standard
library APIs. ngxlint has no dependencies and should stay that way unless
there is a strong reason.

## Adding a rule

1. Add a `Rule` entry to `RULES` in `src/rules/mod.rs` with a stable,
   lower-case, dash-separated id, a default severity, an explanation and a
   fix hint.
2. Implement the check in `src/rules/checks.rs`. Report findings on the line
   of the directive a user would change.
3. Add `tests/fixtures/rules/<id>/bad.conf` and `good.conf`. Mark every line
   that must be reported in `bad.conf` with a trailing `# expect` comment;
   `good.conf` must not trigger the rule. Register the rule in the
   `rule_tests!` list in `tests/rules.rs`.
4. Update the rule table in `README.md`, `CHANGELOG.md`, and the SARIF
   snapshot (`NGXLINT_UPDATE_SNAPSHOTS=1 cargo test --test snapshot`, then
   review the diff).

## Pull requests

Keep changes focused, include tests, and make sure CI is green. By
contributing you agree that your work is dual-licensed under MIT and
Apache-2.0 like the rest of the project.
