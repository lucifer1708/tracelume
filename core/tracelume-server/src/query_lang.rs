//! Tiny search language for logs/spans, compiled to a parameterised
//! ClickHouse WHERE fragment. Terms are ANDed.
//!
//!   timeout                 body contains "timeout" (case-insensitive)
//!   "connection reset"      phrase
//!   -healthcheck            body does NOT contain
//!   service:auth            column or attribute equals
//!   level:error             alias for severity_text
//!   user.id:42              attribute (or resource attribute) equals
//!   path:/api/*             prefix/wildcard match
//!   status!=200             not equal
//!   http.status_code>=500   numeric compare
//!   has:user.id             attribute key exists
//!   pattern:123             logs matching a mined log pattern

use anyhow::{Result, bail};

pub struct Compiled {
    pub sql: String,
    pub params: Vec<(String, String)>,
}

#[derive(Clone, Copy)]
pub enum Target {
    Logs,
    Spans,
}

impl Target {
    fn column(self, key: &str) -> Option<&'static str> {
        match (self, key) {
            (_, "service") => Some("service"),
            (_, "trace_id") => Some("trace_id"),
            (_, "span_id") => Some("span_id"),
            (Target::Logs, "level" | "severity" | "severity_text") => Some("severity_text"),
            (Target::Logs, "body" | "message" | "msg") => Some("body"),
            (Target::Logs, "scope") => Some("scope_name"),
            (Target::Logs, "pattern" | "template") => Some("toString(template_id)"),
            (Target::Spans, "name" | "operation") => Some("name"),
            (Target::Spans, "kind") => Some("kind"),
            (Target::Spans, "status") => Some("status_code"),
            (Target::Spans, "parent_span_id") => Some("parent_span_id"),
            _ => None,
        }
    }
    fn text_column(self) -> &'static str {
        match self {
            Target::Logs => "body",
            Target::Spans => "name",
        }
    }
}

fn tokenize(q: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = q.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_q => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '"' => {
                in_q = !in_q;
                cur.push('"');
            }
            c if c.is_whitespace() && !in_q => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if in_q {
        bail!("unterminated quote");
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn unquote(s: &str) -> String {
    s.trim_matches('"').to_string()
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

pub fn compile(q: &str, target: Target, prefix: &str) -> Result<Compiled> {
    let mut parts = Vec::new();
    let mut params = Vec::new();
    let mut n = 0;
    let mut p = |v: String, ty: &str, params: &mut Vec<(String, String)>| {
        let name = format!("{prefix}{n}");
        n += 1;
        params.push((name.clone(), v));
        format!("{{{name}:{ty}}}")
    };

    for tok in tokenize(q)? {
        if tok.eq_ignore_ascii_case("AND") {
            continue;
        }
        let (neg, tok) = match tok.strip_prefix('-') {
            Some(rest) if !rest.is_empty() => (true, rest.to_string()),
            _ => (false, tok),
        };

        // has:key
        if let Some(key) = tok.strip_prefix("has:") {
            let k = p(key.to_string(), "String", &mut params);
            let cond =
                format!("(mapContains(attributes, {k}) OR mapContains(resource_attributes, {k}))");
            parts.push(if neg { format!("NOT {cond}") } else { cond });
            continue;
        }

        // key op value (op checked longest first; key may not start with a quote)
        let ops = [">=", "<=", "!=", ":", "=", ">", "<"];
        let found = if tok.starts_with('"') {
            None
        } else {
            ops.iter()
                .filter_map(|op| tok.find(op).map(|i| (i, *op)))
                .min_by_key(|(i, op)| (*i, std::cmp::Reverse(op.len())))
        };

        if let Some((i, op)) = found.filter(|(i, _)| *i > 0) {
            let key = &tok[..i];
            let val = unquote(&tok[i + op.len()..]);
            let lhs = match target.column(key) {
                Some(col) => col.to_string(),
                None => {
                    let k = p(key.to_string(), "String", &mut params);
                    format!(
                        "if(mapContains(attributes, {k}), attributes[{k}], resource_attributes[{k}])"
                    )
                }
            };
            let cond = match op {
                ">" | "<" | ">=" | "<=" => {
                    let num: f64 = val
                        .parse()
                        .map_err(|_| anyhow::anyhow!("'{val}' is not a number"))?;
                    let v = p(num.to_string(), "Float64", &mut params);
                    format!("toFloat64OrNull({lhs}) {op} {v}")
                }
                "!=" => {
                    let v = p(val, "String", &mut params);
                    format!("{lhs} != {v}")
                }
                _ if val.contains('*') => {
                    let pat = like_escape(&val).replace('*', "%");
                    let v = p(pat, "String", &mut params);
                    format!("{lhs} ILIKE {v}")
                }
                _ if lhs == "severity_text" => {
                    let v = p(val.to_ascii_uppercase(), "String", &mut params);
                    format!("{lhs} = {v}")
                }
                _ => {
                    let v = p(val, "String", &mut params);
                    format!("{lhs} = {v}")
                }
            };
            parts.push(if neg { format!("NOT ({cond})") } else { cond });
            continue;
        }

        // free text
        let text = unquote(&tok).to_lowercase();
        if text.is_empty() {
            continue;
        }
        let v = p(format!("%{}%", like_escape(&text)), "String", &mut params);
        let cond = format!("lower({}) LIKE {v}", target.text_column());
        parts.push(if neg { format!("NOT ({cond})") } else { cond });
    }

    Ok(Compiled {
        sql: if parts.is_empty() {
            "1".into()
        } else {
            parts.join(" AND ")
        },
        params,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_mixed_query() {
        let c = compile(r#"level:error service:auth "login failed" -healthcheck user.id:42 code>=500 path:/api/*"#, Target::Logs, "q").unwrap();
        assert!(c.sql.contains("severity_text = {q0:String}"));
        assert_eq!(c.params[0].1, "ERROR");
        assert!(c.sql.contains("service = {q1:String}"));
        assert_eq!(c.params[2].1, "%login failed%");
        assert!(c.sql.contains("NOT (lower(body) LIKE {q3:String})"));
        assert!(c.sql.contains("toFloat64OrNull"));
        assert!(c.sql.contains("ILIKE"));
        assert_eq!(c.params.last().unwrap().1, "/api/%");
    }

    #[test]
    fn empty_is_true() {
        assert_eq!(compile("  ", Target::Logs, "q").unwrap().sql, "1");
    }

    #[test]
    fn injection_stays_in_params() {
        let c = compile("x' OR 1=1 --", Target::Logs, "q").unwrap();
        assert!(!c.sql.contains("1=1"));
    }

    #[test]
    fn unterminated_quote_errors() {
        assert!(compile("\"abc", Target::Logs, "q").is_err());
    }
}
