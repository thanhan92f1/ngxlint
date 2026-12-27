# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- Tokenizer and parser for nginx configuration syntax: directives, blocks,
  single/double quoted strings with escapes, comments, `${var}` variables,
  `map`/`geo`/`types` data blocks and skipped `*_by_lua_block` bodies.
- `include` expansion relative to the configuration prefix, with glob
  support, cycle detection and `--prefix` / `--no-includes`.
- 16 rules: `server-tokens`, `ssl-protocols`, `weak-ssl-ciphers`,
  `missing-hsts`, `add-header-inheritance`, `alias-traversal`,
  `uri-crlf-injection`, `proxy-pass-resolver`, `autoindex`, `if-is-evil`,
  `client-max-body-size`, `root-in-location`, `open-proxy`, `real-ip-trust`,
  `listen-ssl`, `duplicate-server-name`; plus `parse-error` and
  `include-error` diagnostics.
- Text, JSON and SARIF 2.1.0 output; `--fail-on` severity threshold with exit
  codes 0/1/2; `--disable`; inline `# ngxlint:disable=RULE` and
  `# ngxlint:disable-file=RULE` comments; `--list-rules` and `--explain`.
- Release binaries for Linux (static musl amd64/arm64), macOS (amd64/arm64)
  and Windows (amd64) with SHA256SUMS.

[Unreleased]: https://github.com/thanhan92f1/ngxlint/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/ngxlint/releases/tag/v0.1.0
