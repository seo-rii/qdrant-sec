//! `PublicFilter` <-> Qdrant filter JSON.
//!
//! Forward ([`to_qdrant`]): `And -> must`, `Or -> should`, `Not -> must_not`,
//! `Match{keyword|integer|bool} -> {"key", "match": {"value"}}`, `Range -> {"key", "range":
//! {"gte", "lte"}}`. Float equality is not expressible in Qdrant (`ValueVariants` has no float)
//! and yields `UNSUPPORTED_CAPABILITY`. Every path must be an allowlisted public field of a
//! compatible kind.
//!
//! Backward ([`from_qdrant`]): the same subset of Qdrant's filter language, used by the compat
//! layer. Anything outside it (`min_should`, `gt`/`lt`, `any`, `except`, `text`, geo, `has_id`,
//! `is_empty`, `nested`, ...) yields `UNSUPPORTED_CAPABILITY`.

use serde_json::{Map, Value, json};

use sec_protocol::SecError;
use sec_protocol::ids::FieldPath;
use sec_protocol::manifest::PublicField;
use sec_protocol::profile::PublicFieldKind;
use sec_protocol::wire::{PublicFilter, PublicValue};

use crate::errors;

/// Maximum nesting depth of a filter, in both directions.
pub const MAX_FILTER_DEPTH: usize = 32;
/// Maximum number of nodes (groups + conditions) in a filter.
pub const MAX_FILTER_NODES: usize = 1024;

fn kind_of(fields: &[PublicField], path: &FieldPath) -> Result<PublicFieldKind, SecError> {
    fields
        .iter()
        .find(|f| &f.path == path)
        .map(|f| f.kind)
        .ok_or_else(|| errors::invalid("filter references a field that is not public"))
}

/// Translate a public filter into a Qdrant `Filter` object.
pub fn to_qdrant(filter: &PublicFilter, fields: &[PublicField]) -> Result<Value, SecError> {
    let mut nodes = 0usize;
    let cond = condition(filter, fields, 0, &mut nodes)?;
    // The top level must be a Filter object, not a bare field condition.
    if is_field_condition(&cond) {
        Ok(json!({ "must": [cond] }))
    } else {
        Ok(cond)
    }
}

fn is_field_condition(v: &Value) -> bool {
    v.get("key").is_some()
}

fn condition(
    f: &PublicFilter,
    fields: &[PublicField],
    depth: usize,
    nodes: &mut usize,
) -> Result<Value, SecError> {
    *nodes += 1;
    if depth > MAX_FILTER_DEPTH || *nodes > MAX_FILTER_NODES {
        return Err(errors::invalid("filter is too complex"));
    }
    let group = |items: &[PublicFilter], nodes: &mut usize| -> Result<Vec<Value>, SecError> {
        items
            .iter()
            .map(|c| condition(c, fields, depth + 1, nodes))
            .collect()
    };
    Ok(match f {
        PublicFilter::And(items) => json!({ "must": group(items, nodes)? }),
        PublicFilter::Or(items) => {
            if items.is_empty() {
                return Err(errors::invalid("empty or-filter"));
            }
            json!({ "should": group(items, nodes)? })
        }
        PublicFilter::Not(inner) => {
            json!({ "must_not": [condition(inner, fields, depth + 1, nodes)?] })
        }
        PublicFilter::Match { path, value } => {
            let kind = kind_of(fields, path)?;
            let v = match (kind, value) {
                (_, PublicValue::Float(_)) | (PublicFieldKind::Float, _) => {
                    return Err(errors::unsupported("float equality match is not supported"));
                }
                (PublicFieldKind::Keyword, PublicValue::Keyword(s)) => json!(s),
                (PublicFieldKind::Integer, PublicValue::Integer(i)) => json!(i),
                (PublicFieldKind::Bool, PublicValue::Bool(b)) => json!(b),
                _ => {
                    return Err(errors::invalid(
                        "filter value does not match the field kind",
                    ));
                }
            };
            json!({ "key": path.as_str(), "match": { "value": v } })
        }
        PublicFilter::Range { path, gte, lte } => {
            let kind = kind_of(fields, path)?;
            if !matches!(kind, PublicFieldKind::Integer | PublicFieldKind::Float) {
                return Err(errors::invalid("range filter on a non-numeric field"));
            }
            if gte.is_none() && lte.is_none() {
                return Err(errors::invalid("range filter without bounds"));
            }
            let mut r = Map::new();
            for (k, b) in [("gte", gte), ("lte", lte)] {
                if let Some(x) = b {
                    if !x.is_finite() {
                        return Err(errors::invalid("non-finite range bound"));
                    }
                    r.insert(k.to_string(), json!(x));
                }
            }
            json!({ "key": path.as_str(), "range": r })
        }
    })
}

/// Translate a Qdrant `Filter` JSON object into a public filter. `Ok(None)` means "no
/// condition" (an empty filter object or `null`). Paths are syntactically validated here; the
/// allowlist is enforced again when the filter is executed.
pub fn from_qdrant(v: &Value) -> Result<Option<PublicFilter>, SecError> {
    if v.is_null() {
        return Ok(None);
    }
    let mut nodes = 0usize;
    let obj = v
        .as_object()
        .ok_or_else(|| errors::invalid("filter must be an object"))?;
    filter_object(obj, 0, &mut nodes)
}

fn as_condition_list(v: &Value) -> Vec<&Value> {
    match v {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    }
}

fn filter_object(
    obj: &Map<String, Value>,
    depth: usize,
    nodes: &mut usize,
) -> Result<Option<PublicFilter>, SecError> {
    *nodes += 1;
    if depth > MAX_FILTER_DEPTH || *nodes > MAX_FILTER_NODES {
        return Err(errors::invalid("filter is too complex"));
    }
    for (k, v) in obj {
        match k.as_str() {
            "must" | "should" | "must_not" => {}
            "min_should" if v.is_null() => {}
            "min_should" => {
                return Err(errors::unsupported("min_should filters are not supported"));
            }
            _ => return Err(errors::invalid("unknown filter key")),
        }
    }
    // Fixed processing order, independent of JSON key order.
    let mut parts = Vec::new();
    if let Some(v) = obj.get("must").filter(|v| !v.is_null()) {
        for c in as_condition_list(v) {
            parts.push(cond_from(c, depth + 1, nodes)?);
        }
    }
    if let Some(v) = obj.get("should").filter(|v| !v.is_null()) {
        let items = as_condition_list(v)
            .into_iter()
            .map(|c| cond_from(c, depth + 1, nodes))
            .collect::<Result<Vec<_>, _>>()?;
        if items.is_empty() {
            return Err(errors::invalid("empty should-filter"));
        }
        parts.push(single_or(items));
    }
    if let Some(v) = obj.get("must_not").filter(|v| !v.is_null()) {
        let items = as_condition_list(v)
            .into_iter()
            .map(|c| cond_from(c, depth + 1, nodes))
            .collect::<Result<Vec<_>, _>>()?;
        if !items.is_empty() {
            parts.push(PublicFilter::Not(Box::new(single_or(items))));
        }
    }
    Ok(match parts.len() {
        0 => None,
        1 => parts.pop(),
        _ => Some(PublicFilter::And(parts)),
    })
}

fn single_or(mut items: Vec<PublicFilter>) -> PublicFilter {
    if items.len() == 1 {
        items.pop().unwrap_or(PublicFilter::And(Vec::new()))
    } else {
        PublicFilter::Or(items)
    }
}

fn cond_from(v: &Value, depth: usize, nodes: &mut usize) -> Result<PublicFilter, SecError> {
    let obj = v
        .as_object()
        .ok_or_else(|| errors::invalid("filter condition must be an object"))?;
    if obj.contains_key("key") {
        *nodes += 1;
        if *nodes > MAX_FILTER_NODES {
            return Err(errors::invalid("filter is too complex"));
        }
        return field_condition(obj);
    }
    if obj
        .keys()
        .all(|k| matches!(k.as_str(), "must" | "should" | "must_not" | "min_should"))
    {
        // Nested filter; an empty one is "true".
        return Ok(filter_object(obj, depth, nodes)?.unwrap_or(PublicFilter::And(Vec::new())));
    }
    Err(errors::unsupported(
        "filter condition type is not supported",
    ))
}

fn field_condition(obj: &Map<String, Value>) -> Result<PublicFilter, SecError> {
    let key = obj
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| errors::invalid("filter key must be a string"))?;
    let path = FieldPath::new(key).map_err(|_| errors::invalid("invalid filter key"))?;
    let mut matcher = None;
    let mut range = None;
    for (k, v) in obj {
        if v.is_null() {
            continue;
        }
        match k.as_str() {
            "key" => {}
            "match" => matcher = Some(v),
            "range" => range = Some(v),
            _ => {
                return Err(errors::unsupported(
                    "filter condition type is not supported",
                ));
            }
        }
    }
    match (matcher, range) {
        (Some(m), None) => {
            let m = m
                .as_object()
                .ok_or_else(|| errors::invalid("match must be an object"))?;
            if m.keys().any(|k| k != "value") {
                return Err(errors::unsupported("only exact value match is supported"));
            }
            let value = match m.get("value") {
                Some(Value::String(s)) => PublicValue::Keyword(s.clone()),
                Some(Value::Bool(b)) => PublicValue::Bool(*b),
                Some(Value::Number(n)) => match n.as_i64() {
                    Some(i) => PublicValue::Integer(i),
                    None if n.is_f64() => {
                        return Err(errors::unsupported("float equality match is not supported"));
                    }
                    None => return Err(errors::invalid("integer match value out of range")),
                },
                _ => return Err(errors::invalid("invalid match value")),
            };
            Ok(PublicFilter::Match { path, value })
        }
        (None, Some(r)) => {
            let r = r
                .as_object()
                .ok_or_else(|| errors::invalid("range must be an object"))?;
            let mut gte = None;
            let mut lte = None;
            for (k, v) in r {
                if v.is_null() {
                    continue;
                }
                let x = v
                    .as_f64()
                    .ok_or_else(|| errors::unsupported("only numeric ranges are supported"))?;
                match k.as_str() {
                    "gte" => gte = Some(x),
                    "lte" => lte = Some(x),
                    "gt" | "lt" => {
                        return Err(errors::unsupported(
                            "exclusive range bounds are not supported",
                        ));
                    }
                    _ => return Err(errors::invalid("unknown range key")),
                }
            }
            if gte.is_none() && lte.is_none() {
                return Err(errors::invalid("range filter without bounds"));
            }
            Ok(PublicFilter::Range { path, gte, lte })
        }
        (None, None) => Err(errors::unsupported(
            "filter condition type is not supported",
        )),
        (Some(_), Some(_)) => Err(errors::unsupported(
            "combined match and range in one condition",
        )),
    }
}

#[cfg(test)]
mod tests {
    use sec_protocol::ErrorCode;

    use super::*;

    fn p(s: &str) -> FieldPath {
        FieldPath::new(s).unwrap()
    }

    fn fields() -> Vec<PublicField> {
        vec![
            PublicField {
                path: p("doc.lang"),
                kind: PublicFieldKind::Keyword,
            },
            PublicField {
                path: p("doc.year"),
                kind: PublicFieldKind::Integer,
            },
            PublicField {
                path: p("price"),
                kind: PublicFieldKind::Float,
            },
            PublicField {
                path: p("draft"),
                kind: PublicFieldKind::Bool,
            },
        ]
    }

    fn m(path: &str, value: PublicValue) -> PublicFilter {
        PublicFilter::Match {
            path: p(path),
            value,
        }
    }

    #[test]
    fn forward_shapes() {
        let f = PublicFilter::And(vec![
            m("doc.lang", PublicValue::Keyword("ko".into())),
            PublicFilter::Or(vec![
                m("doc.year", PublicValue::Integer(2024)),
                PublicFilter::Range {
                    path: p("price"),
                    gte: Some(1.5),
                    lte: None,
                },
            ]),
            PublicFilter::Not(Box::new(m("draft", PublicValue::Bool(true)))),
        ]);
        let j = to_qdrant(&f, &fields()).unwrap();
        assert_eq!(
            j,
            json!({"must": [
                {"key": "doc.lang", "match": {"value": "ko"}},
                {"should": [
                    {"key": "doc.year", "match": {"value": 2024}},
                    {"key": "price", "range": {"gte": 1.5}}
                ]},
                {"must_not": [{"key": "draft", "match": {"value": true}}]}
            ]})
        );
        // A bare condition is wrapped into a Filter object.
        let j = to_qdrant(&m("doc.year", PublicValue::Integer(-3)), &fields()).unwrap();
        assert_eq!(
            j,
            json!({"must": [{"key": "doc.year", "match": {"value": -3}}]})
        );
        let j = to_qdrant(
            &PublicFilter::Range {
                path: p("doc.year"),
                gte: Some(1.0),
                lte: Some(2.0),
            },
            &fields(),
        )
        .unwrap();
        assert_eq!(
            j,
            json!({"must": [{"key": "doc.year", "range": {"gte": 1.0, "lte": 2.0}}]})
        );
    }

    #[test]
    fn forward_rejections() {
        let fl = fields();
        let code = |f: PublicFilter| to_qdrant(&f, &fl).unwrap_err().code;
        assert_eq!(
            code(m("price", PublicValue::Float(1.0))),
            ErrorCode::UnsupportedCapability
        );
        assert_eq!(
            code(m("price", PublicValue::Integer(1))),
            ErrorCode::UnsupportedCapability
        );
        assert_eq!(
            code(m("doc.lang", PublicValue::Float(1.0))),
            ErrorCode::UnsupportedCapability
        );
        assert_eq!(
            code(m("doc.lang", PublicValue::Integer(1))),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            code(m("secret", PublicValue::Keyword("x".into()))),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            code(m("doc", PublicValue::Keyword("x".into()))),
            ErrorCode::InvalidArgument
        );
        assert_eq!(code(PublicFilter::Or(vec![])), ErrorCode::InvalidArgument);
        assert_eq!(
            code(PublicFilter::Range {
                path: p("doc.lang"),
                gte: Some(1.0),
                lte: None
            }),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            code(PublicFilter::Range {
                path: p("price"),
                gte: None,
                lte: None
            }),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            code(PublicFilter::Range {
                path: p("price"),
                gte: Some(f64::NAN),
                lte: None
            }),
            ErrorCode::InvalidArgument
        );
        let mut deep = m("draft", PublicValue::Bool(false));
        for _ in 0..40 {
            deep = PublicFilter::Not(Box::new(deep));
        }
        assert_eq!(code(deep), ErrorCode::InvalidArgument);
    }

    #[test]
    fn roundtrip() {
        let cases = vec![
            m("doc.lang", PublicValue::Keyword("en".into())),
            PublicFilter::Range {
                path: p("price"),
                gte: Some(0.5),
                lte: Some(9.25),
            },
            PublicFilter::Not(Box::new(m("draft", PublicValue::Bool(false)))),
            PublicFilter::Or(vec![
                m("doc.year", PublicValue::Integer(1999)),
                m("doc.year", PublicValue::Integer(i64::MIN)),
            ]),
            PublicFilter::And(vec![
                m("doc.lang", PublicValue::Keyword("ko".into())),
                PublicFilter::Not(Box::new(PublicFilter::Or(vec![
                    m("draft", PublicValue::Bool(true)),
                    PublicFilter::Range {
                        path: p("doc.year"),
                        gte: None,
                        lte: Some(2000.0),
                    },
                ]))),
                PublicFilter::And(vec![
                    m("doc.year", PublicValue::Integer(i64::MAX)),
                    m("draft", PublicValue::Bool(false)),
                ]),
            ]),
        ];
        for f in cases {
            let j = to_qdrant(&f, &fields()).unwrap();
            assert_eq!(from_qdrant(&j).unwrap(), Some(f.clone()), "{j}");
        }
    }

    #[test]
    fn backward_subset() {
        // Single conditions (not arrays) and mixed groups.
        let j = json!({
            "must": {"key": "a.b", "match": {"value": "x"}},
            "should": [{"key": "c", "match": {"value": 1}}, {"key": "d", "range": {"gte": 1, "lte": null}}],
            "must_not": [{"key": "e", "match": {"value": false}}, {"key": "f", "match": {"value": "y"}}]
        });
        let f = from_qdrant(&j).unwrap().unwrap();
        assert_eq!(
            f,
            PublicFilter::And(vec![
                m("a.b", PublicValue::Keyword("x".into())),
                PublicFilter::Or(vec![
                    m("c", PublicValue::Integer(1)),
                    PublicFilter::Range {
                        path: p("d"),
                        gte: Some(1.0),
                        lte: None
                    },
                ]),
                PublicFilter::Not(Box::new(PublicFilter::Or(vec![
                    m("e", PublicValue::Bool(false)),
                    m("f", PublicValue::Keyword("y".into())),
                ]))),
            ])
        );
        assert_eq!(from_qdrant(&json!({})).unwrap(), None);
        assert_eq!(from_qdrant(&Value::Null).unwrap(), None);
        assert_eq!(from_qdrant(&json!({"must": null})).unwrap(), None);
    }

    #[test]
    fn backward_rejections() {
        let code = |j: Value| from_qdrant(&j).unwrap_err().code;
        use ErrorCode::*;
        let u = UnsupportedCapability;
        assert_eq!(
            code(json!({"must": [{"key": "a", "match": {"value": 1.5}}]})),
            u
        );
        assert_eq!(
            code(json!({"must": [{"key": "a", "match": {"any": ["x"]}}]})),
            u
        );
        assert_eq!(
            code(json!({"must": [{"key": "a", "match": {"except": ["x"]}}]})),
            u
        );
        assert_eq!(
            code(json!({"must": [{"key": "a", "match": {"text": "x"}}]})),
            u
        );
        assert_eq!(code(json!({"must": [{"key": "a", "range": {"gt": 1}}]})), u);
        assert_eq!(
            code(json!({"must": [{"key": "a", "range": {"gte": "2024-01-01T00:00:00Z"}}]})),
            u
        );
        assert_eq!(code(json!({"must": [{"key": "a", "geo_radius": {}}]})), u);
        assert_eq!(
            code(json!({"must": [{"key": "a", "values_count": {"gt": 1}}]})),
            u
        );
        assert_eq!(code(json!({"must": [{"has_id": [1, 2]}]})), u);
        assert_eq!(code(json!({"must": [{"is_empty": {"key": "a"}}]})), u);
        assert_eq!(
            code(json!({"must": [{"nested": {"key": "a", "filter": {}}}]})),
            u
        );
        assert_eq!(code(json!({"must": [{"has_vector": ""}]})), u);
        assert_eq!(
            code(json!({"min_should": {"conditions": [], "min_count": 1}})),
            u
        );
        assert_eq!(
            code(json!({"must": [{"key": "a", "match": {"value": 1}, "range": {"gte": 1}}]})),
            u
        );
        assert_eq!(
            code(json!({"must": [{"key": "a..b", "match": {"value": 1}}]})),
            InvalidArgument
        );
        assert_eq!(
            code(json!({"must": [{"key": "a[]", "match": {"value": 1}}]})),
            InvalidArgument
        );
        assert_eq!(
            code(json!({"must": [{"key": 3, "match": {"value": 1}}]})),
            InvalidArgument
        );
        assert_eq!(code(json!({"should": []})), InvalidArgument);
        assert_eq!(code(json!({"filter": []})), InvalidArgument);
        assert_eq!(code(json!([1])), InvalidArgument);
        assert_eq!(
            code(json!({"must": [{"key": "a", "match": {"value": 18446744073709551615u64}}]})),
            InvalidArgument
        );
        let mut deep = json!({"key": "a", "match": {"value": 1}});
        for _ in 0..40 {
            deep = json!({ "must": [deep] });
        }
        assert_eq!(code(deep), InvalidArgument);
    }
}
