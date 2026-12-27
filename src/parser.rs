//! Builds a directive tree from the token stream produced by [`crate::lexer`].

use std::fmt;

use crate::lexer::{Token, TokenKind};

/// Maximum block nesting accepted before giving up.
const MAX_DEPTH: usize = 64;

/// One directive argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arg {
    pub value: String,
    /// True when the argument was written in quotes.
    pub quoted: bool,
}

/// A directive such as `listen 443 ssl;` or a block such as `server { ... }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<Arg>,
    /// Index of the source file in [`crate::loader::Config::files`].
    pub file: usize,
    /// 1-based line of the directive name.
    pub line: usize,
    /// Children for block directives, `None` for simple directives.
    pub block: Option<Vec<Directive>>,
}

impl Directive {
    /// The value of argument `i`, if present.
    pub fn arg(&self, i: usize) -> Option<&str> {
        self.args.get(i).map(|a| a.value.as_str())
    }

    /// Child directives (empty for simple directives).
    pub fn children(&self) -> &[Directive] {
        self.block.as_deref().unwrap_or(&[])
    }

    /// True when the first argument equals `value`, ignoring ASCII case.
    pub fn arg_is(&self, i: usize, value: &str) -> bool {
        self.arg(i).is_some_and(|v| v.eq_ignore_ascii_case(value))
    }
}

/// A syntax error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
    pub line: usize,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

/// Parse a token stream into a list of top-level directives.
pub fn parse(tokens: &[Token], file: usize) -> Result<Vec<Directive>, ParseError> {
    let mut parser = Parser {
        tokens,
        pos: 0,
        file,
    };
    parser.block(0, None)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    file: usize,
}

fn error(message: impl Into<String>, line: usize) -> ParseError {
    ParseError {
        message: message.into(),
        line,
    }
}

impl Parser<'_> {
    fn block(
        &mut self,
        depth: usize,
        opened_at: Option<usize>,
    ) -> Result<Vec<Directive>, ParseError> {
        let tokens = self.tokens;
        let mut out = Vec::new();
        loop {
            let Some(tok) = tokens.get(self.pos) else {
                return match opened_at {
                    Some(line) => Err(error(
                        format!(
                            "unexpected end of file, block opened on line {line} is not closed"
                        ),
                        tokens.last().map_or(line, |t| t.line),
                    )),
                    None => Ok(out),
                };
            };
            match tok.kind {
                TokenKind::BlockEnd => {
                    if opened_at.is_some() {
                        self.pos += 1;
                        return Ok(out);
                    }
                    return Err(error("unexpected \"}\"", tok.line));
                }
                TokenKind::Semicolon => return Err(error("unexpected \";\"", tok.line)),
                TokenKind::BlockStart => return Err(error("unexpected \"{\"", tok.line)),
                TokenKind::Word | TokenKind::Quoted => out.push(self.directive(depth)?),
            }
        }
    }

    fn directive(&mut self, depth: usize) -> Result<Directive, ParseError> {
        let tokens = self.tokens;
        let head = &tokens[self.pos];
        let name = head.text.clone();
        let line = head.line;
        self.pos += 1;
        let mut args = Vec::new();
        loop {
            let Some(tok) = tokens.get(self.pos) else {
                return Err(error(
                    format!(
                        "unexpected end of file, directive \"{name}\" is not terminated by \";\""
                    ),
                    line,
                ));
            };
            match tok.kind {
                TokenKind::Word | TokenKind::Quoted => {
                    args.push(Arg {
                        value: tok.text.clone(),
                        quoted: tok.kind == TokenKind::Quoted,
                    });
                    self.pos += 1;
                }
                TokenKind::Semicolon => {
                    self.pos += 1;
                    return Ok(Directive {
                        name,
                        args,
                        file: self.file,
                        line,
                        block: None,
                    });
                }
                TokenKind::BlockStart => {
                    if depth + 1 > MAX_DEPTH {
                        return Err(error("blocks are nested too deeply", tok.line));
                    }
                    let open_line = tok.line;
                    self.pos += 1;
                    let children = self.block(depth + 1, Some(open_line))?;
                    return Ok(Directive {
                        name,
                        args,
                        file: self.file,
                        line,
                        block: Some(children),
                    });
                }
                TokenKind::BlockEnd => {
                    return Err(error(
                        format!("directive \"{name}\" is not terminated by \";\""),
                        tok.line,
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::lex;

    fn parse_str(src: &str) -> Result<Vec<Directive>, ParseError> {
        parse(&lex(src).unwrap().tokens, 0)
    }

    #[test]
    fn nested_blocks() {
        let dirs = parse_str(
            "events { worker_connections 1024; }\nhttp {\n  server {\n    listen 80;\n    location / { root /srv; }\n  }\n}\n",
        )
        .unwrap();
        assert_eq!(dirs.len(), 2);
        assert_eq!(dirs[0].name, "events");
        let http = &dirs[1];
        assert_eq!(http.line, 2);
        let server = &http.children()[0];
        assert_eq!(server.name, "server");
        assert_eq!(server.children()[0].name, "listen");
        assert_eq!(server.children()[0].arg(0), Some("80"));
        assert_eq!(server.children()[0].line, 4);
        let location = &server.children()[1];
        assert_eq!(location.arg(0), Some("/"));
        assert_eq!(location.children()[0].name, "root");
    }

    #[test]
    fn quoted_flag_is_recorded() {
        let dirs = parse_str("add_header X-Test \"a b\";").unwrap();
        assert!(!dirs[0].args[0].quoted);
        assert!(dirs[0].args[1].quoted);
        assert_eq!(dirs[0].args[1].value, "a b");
    }

    #[test]
    fn if_and_map_blocks() {
        let dirs = parse_str(
            "map $http_upgrade $conn { default upgrade; '' close; }\nif ($request_method = POST) { return 405; }",
        )
        .unwrap();
        assert_eq!(dirs[0].name, "map");
        assert_eq!(dirs[0].children().len(), 2);
        assert_eq!(dirs[0].children()[1].name, "");
        assert_eq!(dirs[1].name, "if");
        let args: Vec<&str> = dirs[1].args.iter().map(|a| a.value.as_str()).collect();
        assert_eq!(args, vec!["($request_method", "=", "POST)"]);
    }

    #[test]
    fn missing_semicolon() {
        let err = parse_str("server {\n  listen 80\n}\n").unwrap_err();
        assert_eq!(err.line, 3);
        assert!(err.message.contains("listen"));
    }

    #[test]
    fn unclosed_block() {
        let err = parse_str("http {\n  server {\n").unwrap_err();
        assert!(err.message.contains("not closed"));
    }

    #[test]
    fn stray_closing_brace() {
        let err = parse_str("listen 80;\n}\n").unwrap_err();
        assert_eq!(err.line, 2);
    }

    #[test]
    fn stray_semicolon() {
        let err = parse_str(";").unwrap_err();
        assert!(err.message.contains(';'));
    }

    #[test]
    fn deep_nesting_is_rejected() {
        let src = "a {".repeat(100) + &"}".repeat(100);
        let err = parse_str(&src).unwrap_err();
        assert!(err.message.contains("nested"));
    }

    #[test]
    fn empty_input() {
        assert!(parse_str("").unwrap().is_empty());
        assert!(parse_str("# only a comment\n").unwrap().is_empty());
    }
}
