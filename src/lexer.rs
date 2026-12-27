//! Tokenizer for nginx configuration syntax.
//!
//! The rules follow nginx's own `ngx_conf_read_token`: tokens are separated
//! by whitespace, `;`, `{` and `}`; a `#` starts a comment only at the
//! beginning of a token; single and double quotes group a token and support
//! backslash escapes; `${name}` inside a word is a variable, not a block.

use std::fmt;

/// The kind of a lexical token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// A bare word such as a directive name or an unquoted argument.
    Word,
    /// A single- or double-quoted string (quotes removed, escapes resolved).
    Quoted,
    /// `;`
    Semicolon,
    /// `{`
    BlockStart,
    /// `}`
    BlockEnd,
}

/// A token with the (1-based) line it starts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub text: String,
    pub line: usize,
}

/// A `#` comment. `trailing` is true when a token ended on the same line
/// before the comment started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    pub text: String,
    pub line: usize,
    pub trailing: bool,
}

/// A fatal tokenizer error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexError {
    pub message: String,
    pub line: usize,
}

impl fmt::Display for LexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for LexError {}

/// Output of [`lex`].
#[derive(Debug, Default, Clone)]
pub struct Lexed {
    pub tokens: Vec<Token>,
    pub comments: Vec<Comment>,
}

/// Split `src` into tokens and comments.
pub fn lex(src: &str) -> Result<Lexed, LexError> {
    let mut lexer = Lexer {
        chars: src.chars().collect(),
        pos: 0,
        line: 1,
        last_end_line: 0,
        out: Lexed::default(),
    };
    lexer.run()?;
    Ok(lexer.out)
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    last_end_line: usize,
    out: Lexed,
}

impl Lexer {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn emit(&mut self, kind: TokenKind, text: String, line: usize) {
        self.out.tokens.push(Token { kind, text, line });
        self.last_end_line = self.line;
    }

    fn run(&mut self) -> Result<(), LexError> {
        while let Some(c) = self.peek() {
            match c {
                '\n' => {
                    self.line += 1;
                    self.pos += 1;
                }
                c if c.is_whitespace() => self.pos += 1,
                '#' => self.comment(),
                ';' => {
                    self.pos += 1;
                    self.emit(TokenKind::Semicolon, ";".to_string(), self.line);
                }
                '{' => {
                    self.pos += 1;
                    let raw = self.opens_raw_block();
                    self.emit(TokenKind::BlockStart, "{".to_string(), self.line);
                    if raw {
                        self.skip_raw_block()?;
                    }
                }
                '}' => {
                    self.pos += 1;
                    self.emit(TokenKind::BlockEnd, "}".to_string(), self.line);
                }
                '"' | '\'' => self.quoted(c)?,
                _ => self.word(),
            }
        }
        Ok(())
    }

    fn comment(&mut self) {
        let line = self.line;
        self.pos += 1;
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == '\n' {
                break;
            }
            self.pos += 1;
        }
        let text: String = self.chars[start..self.pos].iter().collect();
        self.out.comments.push(Comment {
            text: text.trim().to_string(),
            line,
            trailing: self.last_end_line == line,
        });
    }

    fn quoted(&mut self, quote: char) -> Result<(), LexError> {
        let line = self.line;
        self.pos += 1;
        let mut s = String::new();
        loop {
            let Some(c) = self.peek() else {
                return Err(LexError {
                    message: "unterminated quoted string".to_string(),
                    line,
                });
            };
            self.pos += 1;
            if c == quote {
                break;
            }
            match c {
                '\\' => match self.peek() {
                    Some(next) => {
                        self.pos += 1;
                        match next {
                            '"' | '\'' | '\\' => s.push(next),
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            'r' => s.push('\r'),
                            other => {
                                if other == '\n' {
                                    self.line += 1;
                                }
                                s.push('\\');
                                s.push(other);
                            }
                        }
                    }
                    None => s.push('\\'),
                },
                '\n' => {
                    self.line += 1;
                    s.push('\n');
                }
                other => s.push(other),
            }
        }
        self.emit(TokenKind::Quoted, s, line);
        Ok(())
    }

    fn word(&mut self) {
        let line = self.line;
        let mut s = String::new();
        while let Some(c) = self.peek() {
            if c == '{' && s.ends_with('$') {
                // `${name}`: a variable, not the start of a block.
                s.push(c);
                self.pos += 1;
                while let Some(v) = self.peek() {
                    if v.is_whitespace() || v == ';' || v == '{' {
                        break;
                    }
                    s.push(v);
                    self.pos += 1;
                    if v == '}' {
                        break;
                    }
                }
                continue;
            }
            if c.is_whitespace() || c == ';' || c == '{' || c == '}' {
                break;
            }
            s.push(c);
            self.pos += 1;
            if c == '\\' {
                if let Some(next) = self.peek() {
                    if next == '\n' {
                        self.line += 1;
                    }
                    s.push(next);
                    self.pos += 1;
                }
            }
        }
        self.emit(TokenKind::Word, s, line);
    }

    /// True when the `{` just consumed opens a block whose body is foreign
    /// code (for example `content_by_lua_block { ... }`).
    fn opens_raw_block(&self) -> bool {
        let tokens = &self.out.tokens;
        let Some(last) = tokens.last() else {
            return false;
        };
        if last.kind != TokenKind::Word || !last.text.ends_with("_lua_block") {
            return false;
        }
        match tokens.len().checked_sub(2).map(|i| tokens[i].kind) {
            None => true,
            Some(kind) => matches!(
                kind,
                TokenKind::Semicolon | TokenKind::BlockStart | TokenKind::BlockEnd
            ),
        }
    }

    /// Skip a Lua body up to (not including) its closing brace.
    fn skip_raw_block(&mut self) -> Result<(), LexError> {
        let start_line = self.line;
        let mut depth = 1usize;
        while let Some(c) = self.peek() {
            match c {
                '\n' => self.line += 1,
                '"' | '\'' => {
                    self.pos += 1;
                    while let Some(q) = self.peek() {
                        if q == '\\' {
                            self.pos += 1;
                        } else if q == c {
                            break;
                        } else if q == '\n' {
                            self.line += 1;
                        }
                        self.pos += 1;
                    }
                }
                '-' if self.chars.get(self.pos + 1) == Some(&'-') => {
                    while let Some(n) = self.peek() {
                        if n == '\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                    continue;
                }
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                _ => {}
            }
            self.pos += 1;
        }
        Err(LexError {
            message: "unterminated Lua block".to_string(),
            line: start_line,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<(TokenKind, String)> {
        lex(src)
            .unwrap()
            .tokens
            .into_iter()
            .map(|t| (t.kind, t.text))
            .collect()
    }

    #[test]
    fn simple_directive() {
        let toks = kinds("worker_processes 4;");
        assert_eq!(
            toks,
            vec![
                (TokenKind::Word, "worker_processes".to_string()),
                (TokenKind::Word, "4".to_string()),
                (TokenKind::Semicolon, ";".to_string()),
            ]
        );
    }

    #[test]
    fn blocks_and_lines() {
        let lexed = lex("http {\n  server {\n  }\n}\n").unwrap();
        let lines: Vec<usize> = lexed.tokens.iter().map(|t| t.line).collect();
        assert_eq!(lines, vec![1, 1, 2, 2, 3, 4]);
    }

    #[test]
    fn quoted_strings_and_escapes() {
        let toks = kinds(r#"add_header X "a b\"c" 'it\'s';"#);
        assert_eq!(toks[2], (TokenKind::Quoted, "a b\"c".to_string()));
        assert_eq!(toks[3], (TokenKind::Quoted, "it's".to_string()));
    }

    #[test]
    fn regex_backslashes_are_kept() {
        let toks = kinds(r#"location ~ \.php$ { } location ~ "\.(gif|jpg)$" { }"#);
        assert_eq!(toks[2].1, r"\.php$");
        assert_eq!(toks[7].1, r"\.(gif|jpg)$");
    }

    #[test]
    fn comments_are_separated() {
        let lexed = lex("# leading\nlisten 80; # trailing\n").unwrap();
        assert_eq!(lexed.tokens.len(), 3);
        assert_eq!(lexed.comments.len(), 2);
        assert_eq!(lexed.comments[0].text, "leading");
        assert!(!lexed.comments[0].trailing);
        assert_eq!(lexed.comments[1].text, "trailing");
        assert!(lexed.comments[1].trailing);
        assert_eq!(lexed.comments[1].line, 2);
    }

    #[test]
    fn hash_inside_word_is_literal() {
        let toks = kinds("set $a foo#bar;");
        assert_eq!(toks[2].1, "foo#bar");
    }

    #[test]
    fn braced_variable_is_not_a_block() {
        let toks = kinds("return 301 https://${host}${request_uri};");
        assert_eq!(toks.len(), 4);
        assert_eq!(toks[2].1, "https://${host}${request_uri}");
    }

    #[test]
    fn unterminated_quote_is_an_error() {
        let err = lex("server_name \"example.com;\n").unwrap_err();
        assert_eq!(err.line, 1);
        assert!(err.message.contains("unterminated"));
    }

    #[test]
    fn multiline_quoted_string_keeps_line_count() {
        let lexed = lex("log_format main 'a\nb';\nlisten 80;").unwrap();
        let listen = lexed.tokens.iter().find(|t| t.text == "listen").unwrap();
        assert_eq!(listen.line, 3);
    }

    #[test]
    fn lua_block_body_is_skipped() {
        let src =
            "content_by_lua_block {\n  local t = { a = \"}\" } -- }\n  ngx.say(t.a)\n}\nlisten 80;";
        let lexed = lex(src).unwrap();
        let texts: Vec<&str> = lexed.tokens.iter().map(|t| t.text.as_str()).collect();
        assert_eq!(
            texts,
            vec!["content_by_lua_block", "{", "}", "listen", "80", ";"]
        );
        assert_eq!(lexed.tokens[3].line, 5);
    }

    #[test]
    fn crlf_line_endings() {
        let lexed = lex("a 1;\r\nb 2;\r\n").unwrap();
        assert_eq!(lexed.tokens[3].line, 2);
    }
}
