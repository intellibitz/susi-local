// SPDX-License-Identifier: Apache-2.0
//! Pure-`std`, fuel-bounded declarative arithmetic expression engine and rule
//! comparator for `susi.user-dsl/v1` recipes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_EXPR_BYTES: usize = 512;
pub const MAX_DEPTH: usize = 32;
pub const MAX_NODES: usize = 256;
pub const MAX_STEPS: usize = 1024;
pub const MAX_ARGS: usize = 32;
pub const DIV_ZERO_EPS: f64 = 1e-12;
pub const EQ_TOLERANCE: f64 = 1e-9;

const BLOCKED_KEYS: [&str; 3] = ["__proto__", "constructor", "prototype"];

pub const RULE_OPERATORS: [&str; 13] = [
    "eq", "==", "ne", "!=", "lt", "<", "lte", "<=", "gt", ">", "gte", ">=", "abs_lte",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExprError {
    pub code: &'static str,
    pub message: String,
}

impl ExprError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for ExprError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ExprError {}

#[must_use]
pub fn is_blocked_key(name: &str) -> bool {
    BLOCKED_KEYS.contains(&name)
}

#[derive(Debug, Clone, PartialEq)]
enum Token<'a> {
    Number(f64),
    Ident(&'a str),
    Plus,
    Minus,
    Star,
    Slash,
    OpenParen,
    CloseParen,
    Comma,
}

#[derive(Debug, Clone)]
enum Node {
    Literal(f64),
    Var(String),
    Neg(Box<Node>),
    Add(Box<Node>, Box<Node>),
    Sub(Box<Node>, Box<Node>),
    Mul(Box<Node>, Box<Node>),
    Div(Box<Node>, Box<Node>),
    Call { name: String, args: Vec<Node> },
}

fn lex(src: &str) -> Result<Vec<Token<'_>>, ExprError> {
    if src.len() > MAX_EXPR_BYTES {
        return Err(ExprError::new(
            "expr_too_long",
            format!("expression exceeds {MAX_EXPR_BYTES} bytes"),
        ));
    }
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    while i < bytes.len() {
        let ch = bytes[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            b'+' => {
                tokens.push(Token::Plus);
                i += 1;
            }
            b'-' => {
                tokens.push(Token::Minus);
                i += 1;
            }
            b'*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            b'/' => {
                tokens.push(Token::Slash);
                i += 1;
            }
            b'(' => {
                tokens.push(Token::OpenParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::CloseParen);
                i += 1;
            }
            b',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            b'0'..=b'9' | b'.' => {
                let start = i;
                let mut seen_dot = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b.is_ascii_digit() {
                        i += 1;
                    } else if b == b'.' && !seen_dot {
                        seen_dot = true;
                        i += 1;
                    } else {
                        break;
                    }
                }
                let slice = &src[start..i];
                let val = slice.parse::<f64>().map_err(|_| {
                    ExprError::new("bad_number", format!("invalid number literal `{slice}`"))
                })?;
                if !val.is_finite() {
                    return Err(ExprError::new(
                        "non_finite",
                        format!("number literal `{slice}` is not finite"),
                    ));
                }
                tokens.push(Token::Number(val));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
                {
                    i += 1;
                }
                let ident = &src[start..i];
                if ident.split('.').any(is_blocked_key) {
                    return Err(ExprError::new(
                        "blocked_key",
                        format!("identifier `{ident}` is forbidden"),
                    ));
                }
                tokens.push(Token::Ident(ident));
            }
            other => {
                return Err(ExprError::new(
                    "bad_char",
                    format!("unexpected character `{}` at byte {i}", other as char),
                ));
            }
        }
    }
    if tokens.is_empty() {
        return Err(ExprError::new("empty_expr", "expression cannot be empty"));
    }
    Ok(tokens)
}

fn check_arity(name: &str, argc: usize) -> Result<(), ExprError> {
    let ok = match name {
        "abs" | "round" | "round2" | "round4" | "floor" | "ceil" => argc == 1,
        "pct" => argc == 2,
        "clamp" => argc == 3,
        "min" | "max" | "sum" | "avg" => (1..=MAX_ARGS).contains(&argc),
        _ => {
            return Err(ExprError::new(
                "unknown_function",
                format!("unsupported function `{name}`"),
            ));
        }
    };
    if !ok {
        return Err(ExprError::new(
            "bad_arity",
            format!("function `{name}` does not accept {argc} argument(s)"),
        ));
    }
    Ok(())
}

struct Parser<'a> {
    tokens: &'a [Token<'a>],
    pos: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Token<'a>]) -> Self {
        Self {
            tokens,
            pos: 0,
            nodes: 0,
        }
    }

    fn peek(&self) -> Option<&Token<'a>> {
        self.tokens.get(self.pos)
    }

    fn take_node(&mut self, node: Node) -> Result<Node, ExprError> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(ExprError::new(
                "too_complex",
                format!("expression exceeds {MAX_NODES} AST nodes"),
            ));
        }
        Ok(node)
    }

    fn parse_additive(&mut self, depth: usize) -> Result<Node, ExprError> {
        if depth > MAX_DEPTH {
            return Err(ExprError::new(
                "too_deep",
                format!("expression nesting exceeds {MAX_DEPTH}"),
            ));
        }
        let mut left = self.parse_multiplicative(depth + 1)?;
        while let Some(tok) = self.peek() {
            match tok {
                Token::Plus => {
                    self.pos += 1;
                    let right = self.parse_multiplicative(depth + 1)?;
                    left = self.take_node(Node::Add(Box::new(left), Box::new(right)))?;
                }
                Token::Minus => {
                    self.pos += 1;
                    let right = self.parse_multiplicative(depth + 1)?;
                    left = self.take_node(Node::Sub(Box::new(left), Box::new(right)))?;
                }
                Token::Number(_)
                | Token::Ident(_)
                | Token::Star
                | Token::Slash
                | Token::OpenParen
                | Token::CloseParen
                | Token::Comma => break,
            }
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self, depth: usize) -> Result<Node, ExprError> {
        if depth > MAX_DEPTH {
            return Err(ExprError::new(
                "too_deep",
                format!("expression nesting exceeds {MAX_DEPTH}"),
            ));
        }
        let mut left = self.parse_unary(depth + 1)?;
        while let Some(tok) = self.peek() {
            match tok {
                Token::Star => {
                    self.pos += 1;
                    let right = self.parse_unary(depth + 1)?;
                    left = self.take_node(Node::Mul(Box::new(left), Box::new(right)))?;
                }
                Token::Slash => {
                    self.pos += 1;
                    let right = self.parse_unary(depth + 1)?;
                    left = self.take_node(Node::Div(Box::new(left), Box::new(right)))?;
                }
                Token::Number(_)
                | Token::Ident(_)
                | Token::Plus
                | Token::Minus
                | Token::OpenParen
                | Token::CloseParen
                | Token::Comma => break,
            }
        }
        Ok(left)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<Node, ExprError> {
        if depth > MAX_DEPTH {
            return Err(ExprError::new(
                "too_deep",
                format!("expression nesting exceeds {MAX_DEPTH}"),
            ));
        }
        match self.peek() {
            Some(Token::Plus) => {
                self.pos += 1;
                self.parse_unary(depth + 1)
            }
            Some(Token::Minus) => {
                self.pos += 1;
                let inner = self.parse_unary(depth + 1)?;
                self.take_node(Node::Neg(Box::new(inner)))
            }
            Some(
                Token::Number(_)
                | Token::Ident(_)
                | Token::Star
                | Token::Slash
                | Token::OpenParen
                | Token::CloseParen
                | Token::Comma,
            )
            | None => self.parse_primary(depth + 1),
        }
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Node, ExprError> {
        if depth > MAX_DEPTH {
            return Err(ExprError::new(
                "too_deep",
                format!("expression nesting exceeds {MAX_DEPTH}"),
            ));
        }
        let Some(tok) = self.peek().cloned() else {
            return Err(ExprError::new(
                "unexpected_eof",
                "unexpected end of expression",
            ));
        };
        match tok {
            Token::Number(val) => {
                self.pos += 1;
                self.take_node(Node::Literal(val))
            }
            Token::OpenParen => {
                self.pos += 1;
                let inner = self.parse_additive(depth + 1)?;
                if !matches!(self.peek(), Some(Token::CloseParen)) {
                    return Err(ExprError::new("unclosed_paren", "expected closing `)`"));
                }
                self.pos += 1;
                Ok(inner)
            }
            Token::Ident(name) => {
                self.pos += 1;
                if matches!(self.peek(), Some(Token::OpenParen)) {
                    self.pos += 1;
                    let mut args = Vec::new();
                    if !matches!(self.peek(), Some(Token::CloseParen)) {
                        loop {
                            if args.len() >= MAX_ARGS {
                                return Err(ExprError::new(
                                    "too_many_args",
                                    format!("call `{name}` exceeds {MAX_ARGS} arguments"),
                                ));
                            }
                            args.push(self.parse_additive(depth + 1)?);
                            match self.peek() {
                                Some(Token::Comma) => {
                                    self.pos += 1;
                                }
                                Some(Token::CloseParen) => break,
                                Some(_) | None => {
                                    return Err(ExprError::new(
                                        "bad_call",
                                        format!("expected `,` or `)` in call to `{name}`"),
                                    ));
                                }
                            }
                        }
                    }
                    if !matches!(self.peek(), Some(Token::CloseParen)) {
                        return Err(ExprError::new(
                            "unclosed_paren",
                            format!("expected `)` closing call to `{name}`"),
                        ));
                    }
                    self.pos += 1;
                    let lower = name.to_ascii_lowercase();
                    check_arity(&lower, args.len())?;
                    self.take_node(Node::Call { name: lower, args })
                } else {
                    self.take_node(Node::Var(name.to_owned()))
                }
            }
            Token::Plus | Token::Minus | Token::Star | Token::Slash => Err(ExprError::new(
                "unexpected_op",
                "unexpected operator in expression",
            )),
            Token::CloseParen | Token::Comma => Err(ExprError::new(
                "unexpected_punct",
                "unexpected punctuation in expression",
            )),
        }
    }
}

fn parse(src: &str) -> Result<Node, ExprError> {
    let tokens = lex(src)?;
    let mut parser = Parser::new(&tokens);
    let root = parser.parse_additive(0)?;
    if parser.pos != tokens.len() {
        return Err(ExprError::new(
            "trailing_tokens",
            "unexpected trailing tokens in expression",
        ));
    }
    Ok(root)
}

fn collect_vars(node: &Node, out: &mut BTreeSet<String>) {
    match node {
        Node::Literal(_) => {}
        Node::Var(name) => {
            out.insert(name.clone());
        }
        Node::Neg(inner) => collect_vars(inner, out),
        Node::Add(a, b) | Node::Sub(a, b) | Node::Mul(a, b) | Node::Div(a, b) => {
            collect_vars(a, out);
            collect_vars(b, out);
        }
        Node::Call { name: _, args } => {
            for arg in args {
                collect_vars(arg, out);
            }
        }
    }
}

fn round_places(val: f64, scale: f64) -> Result<f64, ExprError> {
    if !val.is_finite() {
        return Err(ExprError::new("non_finite", "value is not finite"));
    }
    let rounded = (val * scale).round() / scale;
    if !rounded.is_finite() {
        return Err(ExprError::new("non_finite", "rounded value is not finite"));
    }
    Ok(if rounded == 0.0 { 0.0 } else { rounded })
}

fn eval_builtin(name: &str, vals: &[f64]) -> Result<f64, ExprError> {
    let result = match name {
        "abs" => vals[0].abs(),
        "round" => vals[0].round(),
        "round2" => return round_places(vals[0], 100.0),
        "round4" => return round_places(vals[0], 10_000.0),
        "floor" => vals[0].floor(),
        "ceil" => vals[0].ceil(),
        "min" => {
            let mut acc = vals[0];
            for &v in &vals[1..] {
                if v < acc {
                    acc = v;
                }
            }
            acc
        }
        "max" => {
            let mut acc = vals[0];
            for &v in &vals[1..] {
                if v > acc {
                    acc = v;
                }
            }
            acc
        }
        "sum" => vals.iter().copied().sum(),
        "avg" => {
            let count = vals.len() as f64;
            vals.iter().copied().sum::<f64>() / count
        }
        "clamp" => {
            let (v, lo, hi) = (vals[0], vals[1], vals[2]);
            if lo > hi {
                return Err(ExprError::new(
                    "invalid_clamp",
                    "clamp lower bound exceeds upper bound",
                ));
            }
            v.max(lo).min(hi)
        }
        "pct" => {
            let (part, whole) = (vals[0], vals[1]);
            if whole.abs() < DIV_ZERO_EPS {
                return Err(ExprError::new(
                    "division_by_zero",
                    "pct denominator is zero",
                ));
            }
            (part / whole) * 100.0
        }
        other => {
            return Err(ExprError::new(
                "unknown_function",
                format!("unsupported function `{other}`"),
            ));
        }
    };
    if !result.is_finite() {
        return Err(ExprError::new(
            "non_finite",
            format!("function `{name}` produced a non-finite number"),
        ));
    }
    Ok(if result == 0.0 { 0.0 } else { result })
}

fn eval_node(
    node: &Node,
    vars: &BTreeMap<String, f64>,
    steps: &mut usize,
) -> Result<f64, ExprError> {
    *steps += 1;
    if *steps > MAX_STEPS {
        return Err(ExprError::new(
            "step_limit",
            format!("evaluation exceeded {MAX_STEPS} steps"),
        ));
    }
    let val = match node {
        Node::Literal(v) => *v,
        Node::Var(name) => {
            let found = vars.get(name).copied().ok_or_else(|| {
                ExprError::new("missing_var", format!("unknown variable `{name}`"))
            })?;
            if !found.is_finite() {
                return Err(ExprError::new(
                    "non_finite",
                    format!("variable `{name}` is not finite"),
                ));
            }
            found
        }
        Node::Neg(inner) => -eval_node(inner, vars, steps)?,
        Node::Add(a, b) => eval_node(a, vars, steps)? + eval_node(b, vars, steps)?,
        Node::Sub(a, b) => eval_node(a, vars, steps)? - eval_node(b, vars, steps)?,
        Node::Mul(a, b) => eval_node(a, vars, steps)? * eval_node(b, vars, steps)?,
        Node::Div(a, b) => {
            let num = eval_node(a, vars, steps)?;
            let den = eval_node(b, vars, steps)?;
            if den.abs() < DIV_ZERO_EPS {
                return Err(ExprError::new("division_by_zero", "division by zero"));
            }
            num / den
        }
        Node::Call { name, args } => {
            let mut vals = Vec::with_capacity(args.len());
            for arg in args {
                vals.push(eval_node(arg, vars, steps)?);
            }
            eval_builtin(name, &vals)?
        }
    };
    if !val.is_finite() {
        return Err(ExprError::new(
            "non_finite",
            "expression produced a non-finite result",
        ));
    }
    Ok(if val == 0.0 { 0.0 } else { val })
}

/// Validates syntax, bounds, blocked keys, and function arities, returning
/// referenced variable names in sorted order.
pub fn validate_expr(src: &str) -> Result<Vec<String>, ExprError> {
    let root = parse(src)?;
    let mut vars = BTreeSet::new();
    collect_vars(&root, &mut vars);
    Ok(vars.into_iter().collect())
}

/// Evaluates `src` against `vars` within strict depth, node, and step budgets.
pub fn eval_expr(src: &str, vars: &BTreeMap<String, f64>) -> Result<f64, ExprError> {
    let root = parse(src)?;
    let mut steps = 0usize;
    eval_node(&root, vars, &mut steps)
}

/// Evaluates one declarative numeric rule comparison, failing closed on
/// non-finite values or unknown operators.
pub fn compare_rule(observed: f64, op: &str, threshold: f64) -> Result<bool, ExprError> {
    if !observed.is_finite() || !threshold.is_finite() {
        return Err(ExprError::new(
            "non_finite",
            "rule comparison inputs must be finite",
        ));
    }
    let normalized = op.trim().to_ascii_lowercase();
    let passed = match normalized.as_str() {
        "eq" | "==" => (observed - threshold).abs() <= EQ_TOLERANCE,
        "ne" | "!=" => (observed - threshold).abs() > EQ_TOLERANCE,
        "lt" | "<" => observed < threshold,
        "lte" | "<=" => observed <= threshold,
        "gt" | ">" => observed > threshold,
        "gte" | ">=" => observed >= threshold,
        "abs_lte" => observed.abs() <= threshold,
        _ => {
            return Err(ExprError::new(
                "unknown_operator",
                format!("unsupported rule operator `{op}`"),
            ));
        }
    };
    Ok(passed)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests assert expected values directly"
)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_arithmetic_and_builtins() {
        let mut vars = BTreeMap::new();
        vars.insert("done".to_owned(), 3.0);
        vars.insert("planned".to_owned(), 4.0);
        let pct = eval_expr("round2((done / max(planned, 1)) * 100)", &vars).unwrap();
        assert!((pct - 75.0).abs() < 1e-9);
        assert_eq!(eval_expr("clamp(150, 0, 100)", &vars).unwrap(), 100.0);
        assert_eq!(eval_expr("avg(10, 20, 30)", &vars).unwrap(), 20.0);
        assert_eq!(eval_expr("round4(1.23456)", &vars).unwrap(), 1.2346);
    }

    #[test]
    fn rejects_div_zero_blocked_keys_and_limits() {
        let vars = BTreeMap::new();
        assert_eq!(
            eval_expr("10 / 0", &vars).unwrap_err().code,
            "division_by_zero"
        );
        assert_eq!(
            validate_expr("__proto__ + 1").unwrap_err().code,
            "blocked_key"
        );
        let long_expr = "1+".repeat(300) + "1";
        assert_eq!(validate_expr(&long_expr).unwrap_err().code, "expr_too_long");
        let deep = "(".repeat(40) + "1" + &")".repeat(40);
        assert_eq!(validate_expr(&deep).unwrap_err().code, "too_deep");
    }
}
