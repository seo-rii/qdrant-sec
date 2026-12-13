//! Evaluation of public-field filters on authoritative records (trusted CKKS full scan),
//! with the same semantics as the Qdrant translation: `Match` needs the field to exist with
//! an equal value, `Range` needs a numeric field inside the bounds, `Not` negates (so a
//! missing field satisfies `Not(Match)`).

use sec_protocol::wire::{PublicFields, PublicFilter, PublicValue};

pub fn matches(filter: &PublicFilter, fields: &PublicFields) -> bool {
    match filter {
        PublicFilter::And(items) => items.iter().all(|f| matches(f, fields)),
        PublicFilter::Or(items) => items.iter().any(|f| matches(f, fields)),
        PublicFilter::Not(inner) => !matches(inner, fields),
        PublicFilter::Match { path, value } => match (fields.get(path), value) {
            (Some(PublicValue::Keyword(a)), PublicValue::Keyword(b)) => a == b,
            (Some(PublicValue::Integer(a)), PublicValue::Integer(b)) => a == b,
            (Some(PublicValue::Bool(a)), PublicValue::Bool(b)) => a == b,
            _ => false,
        },
        PublicFilter::Range { path, gte, lte } => {
            let v = match fields.get(path) {
                Some(PublicValue::Integer(i)) => *i as f64,
                Some(PublicValue::Float(f)) => *f,
                _ => return false,
            };
            gte.is_none_or(|g| v >= g) && lte.is_none_or(|l| v <= l)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_protocol::ids::FieldPath;

    fn p(s: &str) -> FieldPath {
        FieldPath::new(s).expect("path")
    }

    #[test]
    fn semantics() {
        let mut f = PublicFields::new();
        f.insert(p("lang"), PublicValue::Keyword("en".into()));
        f.insert(p("year"), PublicValue::Integer(2020));
        let m = |k: &str, v: PublicValue| PublicFilter::Match {
            path: p(k),
            value: v,
        };
        assert!(matches(&m("lang", PublicValue::Keyword("en".into())), &f));
        assert!(!matches(&m("lang", PublicValue::Keyword("de".into())), &f));
        assert!(!matches(&m("missing", PublicValue::Bool(true)), &f));
        assert!(matches(
            &PublicFilter::Not(Box::new(m("missing", PublicValue::Bool(true)))),
            &f
        ));
        let r = |g: Option<f64>, l: Option<f64>| PublicFilter::Range {
            path: p("year"),
            gte: g,
            lte: l,
        };
        assert!(matches(&r(Some(2020.0), None), &f));
        assert!(!matches(&r(None, Some(2019.0)), &f));
        assert!(matches(
            &PublicFilter::And(vec![
                r(Some(2000.0), Some(2030.0)),
                m("lang", PublicValue::Keyword("en".into()))
            ]),
            &f
        ));
        assert!(matches(
            &PublicFilter::Or(vec![
                r(None, Some(1.0)),
                m("lang", PublicValue::Keyword("en".into()))
            ]),
            &f
        ));
    }
}
