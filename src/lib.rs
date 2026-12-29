pub mod ast;
pub mod audit;
pub mod graph;
pub mod impact;
pub mod json;
pub mod lexer;
pub mod lift;
pub mod parser;
pub mod printer;
pub mod report;
pub mod span;
pub mod sync;
pub mod verify;

use crate::span::Diagnostic;

pub fn check_source(src: &str) -> Result<Vec<Diagnostic>, Diagnostic> {
    let module = parser::parse_module(src)?;
    Ok(verify::verify_module(&module))
}
