use crate::span::Span;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    pub name: String,
    pub attrs: Vec<Attr>,
    pub ops: Vec<Op>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Op {
    pub results: Vec<String>,
    pub dialect: String,
    pub name: String,
    pub symbol: Option<String>,
    pub operands: Vec<Operand>,
    pub attrs: Vec<Attr>,
    pub type_sig: Option<TypeSig>,
    pub region: Vec<Op>,
    pub span: Span,
}

impl Op {
    pub fn full_name(&self) -> String {
        format!("{}.{}", self.dialect, self.name)
    }

    pub fn attr(&self, key: &str) -> Option<&AttrValue> {
        self.attrs.iter().find(|a| a.key == key).map(|a| &a.value)
    }

    pub fn attr_span(&self, key: &str) -> Option<Span> {
        self.attrs.iter().find(|a| a.key == key).map(|a| a.span)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operand {
    Value(String, Span),
    Symbol(String, Span),
}

impl Operand {
    pub fn name(&self) -> &str {
        match self {
            Operand::Value(s, _) | Operand::Symbol(s, _) => s,
        }
    }

    pub fn span(&self) -> Span {
        match self {
            Operand::Value(_, sp) | Operand::Symbol(_, sp) => *sp,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    pub key: String,
    pub value: AttrValue,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrValue {
    Bool(bool),
    Int(i64),
    Quantity(String),
    Str(String),
    Ident(String),
    Symbol(String),
    Value(String),
    Type(TypeExpr),
    List(Vec<AttrValue>),
    Map(Vec<Attr>),
}

impl AttrValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            AttrValue::Str(s) | AttrValue::Ident(s) | AttrValue::Quantity(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            AttrValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            AttrValue::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[AttrValue]> {
        match self {
            AttrValue::List(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[Attr]> {
        match self {
            AttrValue::Map(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_type(&self) -> Option<&TypeExpr> {
        match self {
            AttrValue::Type(t) => Some(t),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeSig {
    pub input: TypeExpr,
    pub output: Option<TypeExpr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeExpr {
    Named {
        dialect: String,
        name: String,
        args: Vec<TypeArg>,
    },
    Tuple(Vec<TypeExpr>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeArg {
    Type(TypeExpr),
    Ident(String),
    Symbol(String),
    Value(String),
    Int(i64),
    Str(String),
}
