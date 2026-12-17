//! Nested JSON payloads built from dotted public field paths.
//!
//! A public field `doc.lang = "ko"` is stored as `{"doc": {"lang": "ko"}}`, so Qdrant's dotted
//! key filters (`"key": "doc.lang"`) and payload indexes work. Paths never overlap (the manifest
//! validates that and [`validate_schema`] re-checks it), so the mapping is injective.
//!
//! Top-level keys starting with [`RESERVED_PREFIX`] belong to the adapter: [`KEY_REVISION`]
//! (source data revision) and [`KEY_LOGICAL_ID`] (application logical id).

use serde_json::{Map, Value, json};

use sec_protocol::SecError;
use sec_protocol::manifest::PublicField;
use sec_protocol::profile::PublicFieldKind;
use sec_protocol::wire::{PublicFields, PublicValue};

use crate::errors;

pub const RESERVED_PREFIX: &str = sec_protocol::manifest::RESERVED_FIELD_PREFIX;
pub const KEY_REVISION: &str = "_sec_rev";
pub const KEY_LOGICAL_ID: &str = "_sec_lid";

/// Check an allowlist: no duplicate or overlapping paths, no reserved top-level segment.
pub fn validate_schema(fields: &[PublicField]) -> Result<(), SecError> {
    for (i, f) in fields.iter().enumerate() {
        let first = f.path.as_str().split('.').next().unwrap_or_default();
        if first.starts_with(RESERVED_PREFIX) {
            return Err(errors::invalid("public field uses a reserved name"));
        }
        if fields[..i].iter().any(|g| g.path.overlaps(&f.path)) {
            return Err(errors::invalid("public field paths overlap"));
        }
    }
    Ok(())
}

fn kind_of(fields: &[PublicField], path: &sec_protocol::ids::FieldPath) -> Option<PublicFieldKind> {
    fields.iter().find(|f| &f.path == path).map(|f| f.kind)
}

/// Encode one value for a field of `kind`. Integers are accepted for float fields (JSON `2`
/// deserializes as an integer) and stored as floats.
fn encode_value(kind: PublicFieldKind, v: &PublicValue) -> Result<Value, SecError> {
    match (kind, v) {
        (PublicFieldKind::Keyword, PublicValue::Keyword(s)) => Ok(json!(s)),
        (PublicFieldKind::Integer, PublicValue::Integer(i)) => Ok(json!(i)),
        (PublicFieldKind::Bool, PublicValue::Bool(b)) => Ok(json!(b)),
        (PublicFieldKind::Float, PublicValue::Float(f)) => {
            if f.is_finite() {
                Ok(json!(f))
            } else {
                Err(errors::invalid("non-finite public field value"))
            }
        }
        (PublicFieldKind::Float, PublicValue::Integer(i)) => Ok(json!(*i as f64)),
        _ => Err(errors::invalid(
            "public field value does not match its kind",
        )),
    }
}

fn insert_nested(root: &mut Map<String, Value>, path: &str, value: Value) -> Result<(), SecError> {
    let segments: Vec<&str> = path.split('.').collect();
    let (leaf, parents) = segments
        .split_last()
        .ok_or_else(|| errors::invalid("empty field path"))?;
    let mut cur = root;
    for seg in parents {
        let entry = cur
            .entry((*seg).to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        cur = entry
            .as_object_mut()
            .ok_or_else(|| errors::invalid("public field paths overlap"))?;
    }
    if cur.contains_key(*leaf) {
        return Err(errors::invalid("public field paths overlap"));
    }
    cur.insert((*leaf).to_string(), value);
    Ok(())
}

/// Build the nested payload object of a record's public fields. Every field must be in the
/// allowlist; absent fields are simply not written.
pub fn public_to_nested(
    public: &PublicFields,
    fields: &[PublicField],
) -> Result<Map<String, Value>, SecError> {
    let mut root = Map::new();
    for (path, value) in public {
        let kind = kind_of(fields, path)
            .ok_or_else(|| errors::invalid("record has a field that is not public"))?;
        insert_nested(&mut root, path.as_str(), encode_value(kind, value)?)?;
    }
    Ok(root)
}

/// Render already-validated public fields as nested JSON (compat responses). Values keep
/// their own type; non-finite floats (never produced by [`nested_to_public`]) are rejected.
pub fn render_nested(public: &PublicFields) -> Result<Map<String, Value>, SecError> {
    let mut root = Map::new();
    for (path, value) in public {
        let v = match value {
            PublicValue::Bool(b) => json!(b),
            PublicValue::Integer(i) => json!(i),
            PublicValue::Keyword(s) => json!(s),
            PublicValue::Float(f) if f.is_finite() => json!(f),
            PublicValue::Float(_) => return Err(errors::invalid("non-finite public field value")),
        };
        insert_nested(&mut root, path.as_str(), v)?;
    }
    Ok(root)
}

/// Read the allowlisted public fields back from a nested payload. Keys that are not
/// allowlisted are ignored; a value of the wrong type is an integrity failure.
pub fn nested_to_public(
    payload: &Map<String, Value>,
    fields: &[PublicField],
) -> Result<PublicFields, SecError> {
    let mut out = PublicFields::new();
    'fields: for f in fields {
        let mut cur = payload;
        let segments: Vec<&str> = f.path.as_str().split('.').collect();
        let Some((leaf, parents)) = segments.split_last() else {
            continue;
        };
        for seg in parents {
            match cur.get(*seg) {
                None | Some(Value::Null) => continue 'fields,
                Some(Value::Object(m)) => cur = m,
                Some(_) => {
                    return Err(errors::integrity(
                        "projection payload does not match its schema",
                    ));
                }
            }
        }
        let v = match cur.get(*leaf) {
            None | Some(Value::Null) => continue,
            Some(v) => v,
        };
        let value = match f.kind {
            PublicFieldKind::Keyword => v.as_str().map(|s| PublicValue::Keyword(s.to_string())),
            PublicFieldKind::Integer => v.as_i64().map(PublicValue::Integer),
            PublicFieldKind::Float => v.as_f64().map(PublicValue::Float),
            PublicFieldKind::Bool => v.as_bool().map(PublicValue::Bool),
        }
        .ok_or_else(|| errors::integrity("projection payload does not match its schema"))?;
        out.insert(f.path.clone(), value);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use sec_protocol::ErrorCode;
    use sec_protocol::ids::FieldPath;

    use super::*;

    fn p(s: &str) -> FieldPath {
        FieldPath::new(s).unwrap()
    }

    fn field(path: &str, kind: PublicFieldKind) -> PublicField {
        PublicField {
            path: p(path),
            kind,
        }
    }

    fn schema() -> Vec<PublicField> {
        vec![
            field("doc.meta.lang", PublicFieldKind::Keyword),
            field("doc.year", PublicFieldKind::Integer),
            field("score", PublicFieldKind::Float),
            field("flags.draft", PublicFieldKind::Bool),
        ]
    }

    #[test]
    fn nested_roundtrip() {
        let mut public = PublicFields::new();
        public.insert(p("doc.meta.lang"), PublicValue::Keyword("ko".into()));
        public.insert(p("doc.year"), PublicValue::Integer(-7));
        public.insert(p("score"), PublicValue::Float(0.25));
        public.insert(p("flags.draft"), PublicValue::Bool(true));
        let nested = public_to_nested(&public, &schema()).unwrap();
        assert_eq!(
            Value::Object(nested.clone()),
            json!({"doc": {"meta": {"lang": "ko"}, "year": -7}, "score": 0.25, "flags": {"draft": true}})
        );
        assert_eq!(nested_to_public(&nested, &schema()).unwrap(), public);

        // Partial records and integer-for-float coercion.
        let mut partial = PublicFields::new();
        partial.insert(p("score"), PublicValue::Integer(2));
        let nested = public_to_nested(&partial, &schema()).unwrap();
        let back = nested_to_public(&nested, &schema()).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[&p("score")], PublicValue::Float(2.0));

        // Reading ignores non-allowlisted and reserved keys.
        let mut extra = nested.clone();
        extra.insert(KEY_LOGICAL_ID.into(), json!("lid"));
        extra.insert("secret".into(), json!({"x": 1}));
        assert_eq!(nested_to_public(&extra, &schema()).unwrap(), back);
    }

    #[test]
    fn rejections() {
        let mut bad = PublicFields::new();
        bad.insert(p("secret"), PublicValue::Keyword("x".into()));
        assert_eq!(
            public_to_nested(&bad, &schema()).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        let mut bad = PublicFields::new();
        bad.insert(p("doc.year"), PublicValue::Keyword("x".into()));
        assert!(public_to_nested(&bad, &schema()).is_err());
        let mut bad = PublicFields::new();
        bad.insert(p("score"), PublicValue::Float(f64::INFINITY));
        assert!(public_to_nested(&bad, &schema()).is_err());

        // Overlapping schemas are rejected up front ...
        assert!(
            validate_schema(&[
                field("a", PublicFieldKind::Bool),
                field("a.b", PublicFieldKind::Bool)
            ])
            .is_err()
        );
        assert!(
            validate_schema(&[
                field("a", PublicFieldKind::Bool),
                field("a", PublicFieldKind::Bool)
            ])
            .is_err()
        );
        assert!(validate_schema(&[field("_sec_rev", PublicFieldKind::Integer)]).is_err());
        assert!(validate_schema(&[field("_sec_x.y", PublicFieldKind::Integer)]).is_err());
        assert!(validate_schema(&[field("x._sec_rev", PublicFieldKind::Integer)]).is_ok());
        assert!(validate_schema(&schema()).is_ok());
        // ... and also caught while building if a caller skipped validation.
        let overlapping = vec![
            field("a", PublicFieldKind::Bool),
            field("a.b", PublicFieldKind::Bool),
        ];
        let mut v = PublicFields::new();
        v.insert(p("a"), PublicValue::Bool(true));
        v.insert(p("a.b"), PublicValue::Bool(true));
        assert!(public_to_nested(&v, &overlapping).is_err());

        // Type confusion in a stored payload is an integrity failure.
        let stored = json!({"doc": {"year": "1999"}});
        assert_eq!(
            nested_to_public(stored.as_object().unwrap(), &schema())
                .unwrap_err()
                .code,
            ErrorCode::IntegrityViolation
        );
        let stored = json!({"doc": 5});
        assert!(nested_to_public(stored.as_object().unwrap(), &schema()).is_err());
    }
}
