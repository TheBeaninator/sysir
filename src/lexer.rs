use crate::span::{Diagnostic, Span};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    Value(String),    // %name
    Symbol(String),   // @name
    Int(i64),         // 123
    Quantity(String), // 100Gbps, 2.5Gbps, 6h, 3x
    Str(String),      // "..."
    Bang,             // !
    Dot,              // .
    Comma,            // ,
    Colon,            // :
    Eq,               // =
    Arrow,            // ->
    LParen,           // (
    RParen,           // )
    LBrace,           // {
    RBrace,           // }
    LBracket,         // [
    RBracket,         // ]
    LAngle,           // <
    RAngle,           // >
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

pub fn tokenize(src: &str) -> Result<Vec<Token>, Diagnostic> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment // ...
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let start = i;
        match b {
            b'!' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::Bang, span: Span::new(start, i) });
            }
            b'.' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::Dot, span: Span::new(start, i) });
            }
            b',' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::Comma, span: Span::new(start, i) });
            }
            b':' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::Colon, span: Span::new(start, i) });
            }
            b'=' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::Eq, span: Span::new(start, i) });
            }
            b'(' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::LParen, span: Span::new(start, i) });
            }
            b')' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::RParen, span: Span::new(start, i) });
            }
            b'{' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::LBrace, span: Span::new(start, i) });
            }
            b'}' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::RBrace, span: Span::new(start, i) });
            }
            b'[' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::LBracket, span: Span::new(start, i) });
            }
            b']' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::RBracket, span: Span::new(start, i) });
            }
            b'<' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::LAngle, span: Span::new(start, i) });
            }
            b'>' => {
                i += 1;
                tokens.push(Token { kind: TokenKind::RAngle, span: Span::new(start, i) });
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'>' => {
                i += 2;
                tokens.push(Token { kind: TokenKind::Arrow, span: Span::new(start, i) });
            }
            b'-' if i + 1 < len && bytes[i + 1].is_ascii_digit() => {
                i += 1;
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let raw = &src[start..i];
                let n = raw.parse::<i64>().map_err(|_| {
                    Diagnostic::error("E000", "lexer", format!("invalid integer '{}'", raw), Span::new(start, i))
                })?;
                tokens.push(Token { kind: TokenKind::Int(n), span: Span::new(start, i) });
            }
            b'%' => {
                i += 1;
                let name_start = i;
                while i < len && is_ident_cont(bytes[i]) {
                    i += 1;
                }
                if i == name_start {
                    return Err(Diagnostic::error(
                        "E000",
                        "lexer",
                        "expected identifier after '%'",
                        Span::new(start, i),
                    ));
                }
                tokens.push(Token {
                    kind: TokenKind::Value(src[name_start..i].to_string()),
                    span: Span::new(start, i),
                });
            }
            b'@' => {
                i += 1;
                let name_start = i;
                while i < len && is_ident_cont(bytes[i]) {
                    i += 1;
                }
                if i == name_start {
                    return Err(Diagnostic::error(
                        "E000",
                        "lexer",
                        "expected identifier after '@'",
                        Span::new(start, i),
                    ));
                }
                tokens.push(Token {
                    kind: TokenKind::Symbol(src[name_start..i].to_string()),
                    span: Span::new(start, i),
                });
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < len {
                    let c = bytes[i];
                    if c == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if c == b'\\' && i + 1 < len {
                        i += 1;
                        match bytes[i] {
                            b'n' => s.push('\n'),
                            b't' => s.push('\t'),
                            b'"' => s.push('"'),
                            b'\\' => s.push('\\'),
                            other => s.push(other as char),
                        }
                        i += 1;
                    } else {
                        let ch = src[i..].chars().next().unwrap();
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(Diagnostic::error(
                        "E000",
                        "lexer",
                        "unterminated string literal",
                        Span::new(start, i),
                    ));
                }
                tokens.push(Token { kind: TokenKind::Str(s), span: Span::new(start, i) });
            }
            b'0'..=b'9' => {
                let mut has_dot = false;
                while i < len && (bytes[i].is_ascii_digit() || (bytes[i] == b'.' && !has_dot && i + 1 < len && bytes[i + 1].is_ascii_digit())) {
                    if bytes[i] == b'.' {
                        has_dot = true;
                    }
                    i += 1;
                }
                let num_end = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let raw = &src[start..i];
                if i == num_end && !has_dot {
                    let n = raw.parse::<i64>().map_err(|_| {
                        Diagnostic::error("E000", "lexer", format!("invalid integer '{}'", raw), Span::new(start, i))
                    })?;
                    tokens.push(Token { kind: TokenKind::Int(n), span: Span::new(start, i) });
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Quantity(raw.to_string()),
                        span: Span::new(start, i),
                    });
                }
            }
            b if is_ident_start(b) => {
                while i < len && is_ident_cont(bytes[i]) {
                    i += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Ident(src[start..i].to_string()),
                    span: Span::new(start, i),
                });
            }
            other => {
                return Err(Diagnostic::error(
                    "E000",
                    "lexer",
                    format!("unexpected character '{}'", other as char),
                    Span::new(start, start + 1),
                ));
            }
        }
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span::new(len, len),
    });
    Ok(tokens)
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}
