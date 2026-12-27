# ngxlint

[![CI](https://github.com/thanhan92f1/ngxlint/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/ngxlint/actions/workflows/ci.yml)

An offline security and correctness linter for nginx configuration files.

ngxlint reads `nginx.conf` with its own tokenizer and parser, follows `include`
directives (including globs) the way nginx does, and reports risky patterns
such as off-by-slash `alias` traversal, `add_header` inheritance surprises,
CRLF injection through `$uri`, open proxies, obsolete TLS settings and missing
HSTS. It is a single static binary with no runtime dependencies, never talks
to the network and never runs nginx, so it fits into pre-commit hooks, CI
pipelines and code scanning (SARIF 2.1.0).

## Install

Download a binary for Linux (static musl, amd64/arm64), macOS (amd64/arm64)
or Windows (amd64) from the
[releases page](https://github.com/thanhan92f1/ngxlint/releases) and check it
against `SHA256SUMS`:

```sh
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf ngxlint-v0.1.0-x86_64-unknown-linux-musl.tar.gz
sudo install ngxlint-v0.1.0-x86_64-unknown-linux-musl/ngxlint /usr/local/bin/
```

Or build from source (Rust 1.74 or newer):

```sh
cargo install --git https://github.com/thanhan92f1/ngxlint
```

## Usage

```sh
ngxlint /etc/nginx/nginx.conf
```

```text
/etc/nginx/nginx.conf:14: low [server-tokens] server_tokens is not set in this http block; nginx defaults to on and advertises its version
    hint: Add `server_tokens off;` to the http block.
/etc/nginx/conf.d/app.conf:3: medium [missing-hsts] TLS server does not send Strict-Transport-Security, so browsers can be downgraded to plain HTTP
    hint: Add `add_header Strict-Transport-Security "max-age=63072000" always;` to the server block (and to every location that has its own add_header).
/etc/nginx/conf.d/app.conf:21: high [alias-traversal] location "/static" has no trailing slash but alias "/srv/static/" does; a request for "/static../" escapes the alias directory
    hint: Make the location and the alias agree: `location /files/ { alias /srv/files/; }`.

3 findings: 1 high, 1 medium, 1 low, 0 info
```

Common options:

```sh
# Machine-readable output
ngxlint -f json nginx.conf
ngxlint -f sarif -o ngxlint.sarif nginx.conf

# Only fail the build on medium and high findings
ngxlint --fail-on medium nginx.conf

# Skip rules
ngxlint --disable client-max-body-size,root-in-location nginx.conf

# Lint a copy of /etc/nginx checked out elsewhere: resolve relative includes
# against the copied tree
ngxlint --prefix ./etc-nginx ./etc-nginx/nginx.conf

# Lint a single snippet without following includes
ngxlint --no-includes sites-available/example.conf

# Learn about a rule
ngxlint --list-rules
ngxlint --explain add-header-inheritance
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | No finding at or above the `--fail-on` level (default `low`) |
| 1 | At least one finding at or above the `--fail-on` level |
| 2 | Usage error or the main configuration file could not be read |

`--fail-on` accepts `high`, `medium`, `low`, `info` and `never`. A syntax
error is a `high` finding (`parse-error`), so it fails the run.

### Inline suppression

```nginx
location /mirror/ {
    autoindex on;   # ngxlint:disable=autoindex  public mirror, listing intended
}

# ngxlint:disable=if-is-evil,uri-crlf-injection
if ($bad) { add_header X-Debug $uri; }
```

* `# ngxlint:disable=RULE[,RULE]` after a directive applies to findings on
  that line; on a line of its own it applies to the next line with a
  directive. Findings for blocks are reported on the line of the block name
  (`server {`, `location ... {`), so put the comment there.
* `# ngxlint:disable` without a list disables every rule for that line.
* `# ngxlint:disable-file=RULE[,RULE]` anywhere in a file disables the rules
  for that whole file (but not for files it includes).

### GitHub code scanning

```yaml
- run: ngxlint -f sarif -o ngxlint.sarif --fail-on never nginx/nginx.conf
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ngxlint.sarif
```

## Rules

| ID | Severity | What it finds |
|----|----------|---------------|
| `parse-error` | high | Syntax errors: unbalanced braces, missing `;`, unterminated quotes |
| `include-error` | info | `include` targets that do not exist, use variables, nest too deeply or form a cycle |
| `server-tokens` | low | `server_tokens on`, or no `server_tokens` at all (nginx defaults to on) |
| `ssl-protocols` | high | `SSLv2`/`SSLv3` (high) or `TLSv1`/`TLSv1.1` (medium) in `ssl_protocols` and `proxy_ssl_protocols` |
| `weak-ssl-ciphers` | medium | RC4, DES/3DES, MD5, EXPORT, NULL, anonymous suites, `LOW`/`MEDIUM` groups, `ALL` without `!aNULL` |
| `missing-hsts` | medium | TLS servers whose effective `add_header` set has no `Strict-Transport-Security` |
| `add-header-inheritance` | medium | `add_header` in a nested block that silently drops headers set at an outer level |
| `alias-traversal` | high | `location /x { alias /y/; }`: prefix location without trailing slash, alias with one |
| `uri-crlf-injection` | high | Decoded `$uri`/`$document_uri` in redirects, `rewrite`, `add_header`, `proxy_set_header`, `proxy_pass` |
| `proxy-pass-resolver` | medium | `proxy_pass`/`fastcgi_pass`/... with variables but no `resolver` in scope |
| `autoindex` | low | `autoindex on` |
| `if-is-evil` | medium | `if` inside `location` containing anything but `return`, `rewrite`, `set`, `break` |
| `client-max-body-size` | info | Server proxies requests but never sets `client_max_body_size` (1m default) |
| `root-in-location` | low | `root` only inside locations, none at server level |
| `open-proxy` | high | Upstream host built from `$host`, `$http_*`, `$arg_*`, `$cookie_*` or a leading regex capture |
| `real-ip-trust` | medium | `set_real_ip_from 0.0.0.0/0` (high), `real_ip_header` without `set_real_ip_from`, forwarding raw `$http_x_forwarded_for` |
| `listen-ssl` | medium | `listen 443` without `ssl`, mixed ssl/non-ssl listens on one port, `ssl on;` (removed in 1.25.1), the deprecated `http2` listen parameter |
| `duplicate-server-name` | medium | The same `server_name` on the same address:port in two server blocks |

`ngxlint --explain <ID>` prints the full explanation and the suggested fix.
Rules that model inheritance (`missing-hsts`, `add-header-inheritance`,
`proxy-pass-resolver`, `client-max-body-size`, `root-in-location`) follow
nginx's rule that array-like directives are inherited only by levels that do
not declare the directive themselves. `add_header_inherit merge;`
(nginx 1.29.3+) is honoured.

## How includes are resolved

* Relative `include` paths are resolved against the *prefix*, which defaults
  to the directory of the file given on the command line (nginx resolves them
  against the directory of `nginx.conf`, not of the including file). Use
  `--prefix` when that differs.
* Glob patterns (`*`, `?`, `[...]`) are expanded and sorted like nginx does;
  hidden files are skipped unless the pattern starts with a dot. An empty glob
  is not an error.
* Included directives are spliced in place, so the rules see the same tree
  nginx would, while each finding still points to the file and line it came
  from.
* `map`, `geo`, `types` and `split_clients` bodies are parsed but treated as
  data, not as directives. `*_by_lua_block` bodies are skipped.

## Limitations

* **No runtime evaluation.** ngxlint does not evaluate variables, `map`
  results, regular expressions or `if` conditions, and it does not know which
  modules your nginx was built with. A variable host in `proxy_pass` is
  reported even if every value it can take names an `upstream` block.
* **Includes outside the tree.** Absolute include paths (such as
  `/etc/nginx/mime.types`) are read from the local file system as they are.
  When you lint a copy of a configuration, absolute includes that point
  outside the copy are reported as `include-error` (info) and their content is
  not checked.
* Include paths with variables are not followed.
* Rules are pattern-based. They do not prove a configuration is secure, and a
  finding may be intended (use inline suppression).
* Only HTTP `server` blocks are checked by HTTP rules; `stream` and `mail`
  servers are skipped except by protocol/cipher rules.
* Quoting and escaping follow nginx's tokenizer, but obscure constructs that
  nginx itself rejects may be accepted.

## Prior art

[gixy](https://github.com/yandex/gixy) (Python, by Yandex) pioneered static
analysis of nginx configuration, and several of the classic checks here
(alias traversal, `add_header` redefinition, host spoofing, HTTP splitting)
were popularised by it. ngxlint is an independent implementation, not a port;
no gixy code was used. The main differences:

* single static binary with no interpreter or Python dependencies;
* SARIF 2.1.0 output for code scanning, JSON and plain text, with exit codes
  by severity threshold;
* inline per-line and per-file suppression comments and `--disable`;
* TLS hygiene (protocols, ciphers, HSTS, `listen ... ssl` consistency) and
  operational checks (`resolver`, `client_max_body_size`, duplicate
  `server_name`, `root` placement) alongside the security rules;
* awareness of newer nginx releases (`ssl on` removal, `http2 on`,
  `add_header_inherit`).

gixy's regex analysis (for example detecting unanchored `valid_referers` or
`origin` checks by exploring regular expressions) is more advanced than
anything ngxlint does today.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: see
[SECURITY.md](SECURITY.md).

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
