use crate::ast::*;
use crate::lexer::{tokenize, Token, TokenKind};
use crate::span::{Diagnostic, Span};

pub fn parse_module(src: &str) -> Result<Module, Diagnostic> {
    let tokens = tokenize(src)?;
    let mut p = Parser { tokens, pos: 0 };
    let m = p.parse_module()?;
    if !matches!(p.peek().kind, TokenKind::Eof) {
        return Err(Diagnostic::error(
            "E000",
            "parser",
            format!("unexpected trailing token {:?}", p.peek().kind),
            p.peek().span,
        ));
    }
    Ok(m)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.pos]
    }

    fn peek_n(&self, n: usize) -> &Token {
        let idx = (self.pos + n).min(self.tokens.len() - 1);
        &self.tokens[idx]
    }

    fn bump(&mut self) -> Token {
        let tok = self.tokens[self.pos].clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: TokenKind) -> Result<Token, Diagnostic> {
        let tok = self.peek().clone();
        if tok.kind == expected {
            Ok(self.bump())
        } else {
            Err(Diagnostic::error(
                "E000",
                "parser",
                format!("expected {:?}, found {:?}", expected, tok.kind),
                tok.span,
            ))
        }
    }

    fn expect_ident(&mut self) -> Result<(String, Span), Diagnostic> {
        let tok = self.peek().clone();
        if let TokenKind::Ident(s) = tok.kind {
            self.bump();
            Ok((s, tok.span))
        } else {
            Err(Diagnostic::error(
                "E000",
                "parser",
                format!("expected identifier, found {:?}", tok.kind),
                tok.span,
            ))
        }
    }

    fn expect_symbol(&mut self) -> Result<(String, Span), Diagnostic> {
        let tok = self.peek().clone();
        if let TokenKind::Symbol(s) = tok.kind {
            self.bump();
            Ok((s, tok.span))
        } else {
            Err(Diagnostic::error(
                "E000",
                "parser",
                format!("expected @symbol, found {:?}", tok.kind),
                tok.span,
            ))
        }
    }

    fn parse_module(&mut self) -> Result<Module, Diagnostic> {
        let (kw, start_span) = self.expect_ident()?;
        if kw != "module" {
            return Err(Diagnostic::error(
                "E000",
                "parser",
                format!("expected 'module', found '{}'", kw),
                start_span,
            ));
        }
        let (name, _) = self.expect_symbol()?;
        let attrs = if self.is_attr_block_ahead() {
            self.parse_attr_block()?
        } else {
            Vec::new()
        };
        let (ops, end_span) = self.parse_region_block()?;
        Ok(Module {
            name,
            attrs,
            ops,
            span: start_span.merge(end_span),
        })
    }

    /// Distinguishes `{ key = val, ... }` (or empty `{}` followed by `:` / `{`) from `{ op* }` (region).
    fn is_attr_block_ahead(&self) -> bool {
        if self.peek().kind != TokenKind::LBrace {
            return false;
        }
        if self.peek_n(1).kind == TokenKind::RBrace {
            return matches!(self.peek_n(2).kind, TokenKind::Colon | TokenKind::LBrace);
        }
        matches!(self.peek_n(1).kind, TokenKind::Ident(_))
            && self.peek_n(2).kind == TokenKind::Eq
    }

    fn parse_region_block(&mut self) -> Result<(Vec<Op>, Span), Diagnostic> {
        let open = self.expect(TokenKind::LBrace)?;
        let mut ops = Vec::new();
        while self.peek().kind != TokenKind::RBrace && self.peek().kind != TokenKind::Eof {
            ops.push(self.parse_op()?);
        }
        let close = self.expect(TokenKind::RBrace)?;
        Ok((ops, open.span.merge(close.span)))
    }

    fn parse_op(&mut self) -> Result<Op, Diagnostic> {
        let start_span = self.peek().span;
        let mut results = Vec::new();

        // Optional SSA results: %a, %b =
        if matches!(self.peek().kind, TokenKind::Value(_)) {
            loop {
                let tok = self.bump();
                if let TokenKind::Value(v) = tok.kind {
                    results.push(v);
                }
                if self.peek().kind == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::Eq)?;
        }

        let (dialect, dialect_span) = self.expect_ident()?;
        self.expect(TokenKind::Dot)?;
        let (name, name_span) = self.expect_ident()?;
        let mut end_span = dialect_span.merge(name_span);

        let symbol = if matches!(self.peek().kind, TokenKind::Symbol(_)) {
            let (s, sp) = self.expect_symbol()?;
            end_span = end_span.merge(sp);
            Some(s)
        } else {
            None
        };

        let mut operands = Vec::new();
        if self.peek().kind == TokenKind::LParen {
            self.bump();
            while self.peek().kind != TokenKind::RParen && self.peek().kind != TokenKind::Eof {
                let tok = self.bump();
                match tok.kind {
                    TokenKind::Value(v) => operands.push(Operand::Value(v, tok.span)),
                    TokenKind::Symbol(s) => operands.push(Operand::Symbol(s, tok.span)),
                    other => {
                        return Err(Diagnostic::error(
                            "E000",
                            "parser",
                            format!("expected operand (%val or @sym), found {:?}", other),
                            tok.span,
                        ));
                    }
                }
                if self.peek().kind == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
            let close = self.expect(TokenKind::RParen)?;
            end_span = end_span.merge(close.span);
        }

        let attrs = if self.is_attr_block_ahead() {
            let a = self.parse_attr_block()?;
            if let Some(last) = a.last() {
                end_span = end_span.merge(last.span);
            }
            a
        } else {
            Vec::new()
        };

        let mut type_sig = if self.peek().kind == TokenKind::Colon {
            self.bump();
            let ts = self.parse_type_sig()?;
            end_span = end_span.merge(self.tokens[self.pos.saturating_sub(1)].span);
            Some(ts)
        } else {
            None
        };

        let region = if self.peek().kind == TokenKind::LBrace {
            let (r, rspan) = self.parse_region_block()?;
            end_span = end_span.merge(rspan);
            r
        } else {
            Vec::new()
        };

        if type_sig.is_none() && self.peek().kind == TokenKind::Colon {
            self.bump();
            let ts = self.parse_type_sig()?;
            end_span = end_span.merge(self.tokens[self.pos.saturating_sub(1)].span);
            type_sig = Some(ts);
        }

        Ok(Op {
            results,
            dialect,
            name,
            symbol,
            operands,
            attrs,
            type_sig,
            region,
            span: start_span.merge(end_span),
        })
    }

    fn parse_attr_block(&mut self) -> Result<Vec<Attr>, Diagnostic> {
        self.expect(TokenKind::LBrace)?;
        let mut attrs = Vec::new();
        while self.peek().kind != TokenKind::RBrace && self.peek().kind != TokenKind::Eof {
            let (key, kspan) = self.expect_ident()?;
            self.expect(TokenKind::Eq)?;
            let (value, vspan) = self.parse_attr_value()?;
            attrs.push(Attr {
                key,
                value,
                span: kspan.merge(vspan),
            });
            if self.peek().kind == TokenKind::Comma {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RBrace)?;
        Ok(attrs)
    }

    fn parse_attr_value(&mut self) -> Result<(AttrValue, Span), Diagnostic> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Str(s) => {
                self.bump();
                Ok((AttrValue::Str(s), tok.span))
            }
            TokenKind::Int(n) => {
                self.bump();
                Ok((AttrValue::Int(n), tok.span))
            }
            TokenKind::Quantity(q) => {
                self.bump();
                Ok((AttrValue::Quantity(q), tok.span))
            }
            TokenKind::Symbol(s) => {
                self.bump();
                Ok((AttrValue::Symbol(s), tok.span))
            }
            TokenKind::Value(v) => {
                self.bump();
                Ok((AttrValue::Value(v), tok.span))
            }
            TokenKind::Ident(ref s) if s == "true" => {
                self.bump();
                Ok((AttrValue::Bool(true), tok.span))
            }
            TokenKind::Ident(ref s) if s == "false" => {
                self.bump();
                Ok((AttrValue::Bool(false), tok.span))
            }
            TokenKind::Ident(s) => {
                self.bump();
                Ok((AttrValue::Ident(s), tok.span))
            }
            TokenKind::Bang | TokenKind::LParen => {
                let start = tok.span;
                let ty = self.parse_type_expr()?;
                let end = self.tokens[self.pos.saturating_sub(1)].span;
                Ok((AttrValue::Type(ty), start.merge(end)))
            }
            TokenKind::LBracket => {
                let open = self.bump();
                let mut items = Vec::new();
                while self.peek().kind != TokenKind::RBracket && self.peek().kind != TokenKind::Eof {
                    let (v, _) = self.parse_attr_value()?;
                    items.push(v);
                    if self.peek().kind == TokenKind::Comma {
                        self.bump();
                    } else {
                        break;
                    }
                }
                let close = self.expect(TokenKind::RBracket)?;
                Ok((AttrValue::List(items), open.span.merge(close.span)))
            }
            TokenKind::LBrace => {
                let start = tok.span;
                let map = self.parse_attr_block()?;
                let end = self.tokens[self.pos.saturating_sub(1)].span;
                Ok((AttrValue::Map(map), start.merge(end)))
            }
            other => Err(Diagnostic::error(
                "E000",
                "parser",
                format!("unexpected token {:?} in attribute value", other),
                tok.span,
            )),
        }
    }

    fn parse_type_sig(&mut self) -> Result<TypeSig, Diagnostic> {
        let input = self.parse_type_expr()?;
        let output = if self.peek().kind == TokenKind::Arrow {
            self.bump();
            Some(self.parse_type_expr()?)
        } else {
            None
        };
        Ok(TypeSig { input, output })
    }

    fn parse_type_expr(&mut self) -> Result<TypeExpr, Diagnostic> {
        if self.peek().kind == TokenKind::LParen {
            self.bump();
            let mut items = Vec::new();
            while self.peek().kind != TokenKind::RParen && self.peek().kind != TokenKind::Eof {
                items.push(self.parse_type_expr()?);
                if self.peek().kind == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::RParen)?;
            return Ok(TypeExpr::Tuple(items));
        }

        self.expect(TokenKind::Bang)?;
        let (first, _) = self.expect_ident()?;
        let (dialect, name) = if self.peek().kind == TokenKind::Dot {
            self.bump();
            let (n, _) = self.expect_ident()?;
            (first, n)
        } else {
            ("core".to_string(), first)
        };

        let mut args = Vec::new();
        if self.peek().kind == TokenKind::LAngle {
            self.bump();
            while self.peek().kind != TokenKind::RAngle && self.peek().kind != TokenKind::Eof {
                args.push(self.parse_type_arg()?);
                if self.peek().kind == TokenKind::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::RAngle)?;
        }

        Ok(TypeExpr::Named { dialect, name, args })
    }

    fn parse_type_arg(&mut self) -> Result<TypeArg, Diagnostic> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Bang | TokenKind::LParen => Ok(TypeArg::Type(self.parse_type_expr()?)),
            TokenKind::Ident(s) => {
                self.bump();
                Ok(TypeArg::Ident(s))
            }
            TokenKind::Symbol(s) => {
                self.bump();
                Ok(TypeArg::Symbol(s))
            }
            TokenKind::Value(v) => {
                self.bump();
                Ok(TypeArg::Value(v))
            }
            TokenKind::Int(n) => {
                self.bump();
                Ok(TypeArg::Int(n))
            }
            TokenKind::Str(s) => {
                self.bump();
                Ok(TypeArg::Str(s))
            }
            other => Err(Diagnostic::error(
                "E000",
                "parser",
                format!("unexpected token {:?} in type argument", other),
                tok.span,
            )),
        }
    }
}
