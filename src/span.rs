use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub fn merge(self, other: Span) -> Span {
        Span {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Sorry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: String,
    pub pass: String,
    pub severity: Severity,
    pub message: String,
    pub span: Span,
    pub help: Option<String>,
}

impl Diagnostic {
    pub fn error(
        code: impl Into<String>,
        pass: impl Into<String>,
        message: impl Into<String>,
        span: Span,
    ) -> Self {
        Self {
            code: code.into(),
            pass: pass.into(),
            severity: Severity::Error,
            message: message.into(),
            span,
            help: None,
        }
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    pub fn render(&self, filename: &str, src: &str) -> String {
        let (line, col, line_text) = line_col(src, self.span.start);
        let sev = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Sorry => "sorry",
        };
        let mut out = format!(
            "{}[{}] ({}): {}\n  --> {}:{}:{}\n",
            sev, self.code, self.pass, self.message, filename, line, col
        );
        let line_num = line.to_string();
        let pad = " ".repeat(line_num.len());
        out.push_str(&format!("{} |\n", pad));
        out.push_str(&format!("{} | {}\n", line_num, line_text));
        let highlight_len = self
            .span
            .end
            .saturating_sub(self.span.start)
            .max(1)
            .min(line_text.len().saturating_sub(col.saturating_sub(1)).max(1));
        out.push_str(&format!(
            "{} | {}{}\n",
            pad,
            " ".repeat(col.saturating_sub(1)),
            "^".repeat(highlight_len)
        ));
        if let Some(help) = &self.help {
            out.push_str(&format!("{} = help: {}\n", pad, help));
        }
        out
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] ({}): {}", self.code, self.pass, self.message)
    }
}

pub fn line_col(src: &str, byte_offset: usize) -> (usize, usize, &str) {
    let clamped = byte_offset.min(src.len());
    let prefix = &src[..clamped];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = prefix.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_end = src[line_start..]
        .find('\n')
        .map(|i| line_start + i)
        .unwrap_or(src.len());
    let col = src[line_start..clamped].chars().count() + 1;
    (line, col, &src[line_start..line_end])
}
