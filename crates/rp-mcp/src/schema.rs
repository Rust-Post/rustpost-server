//! A checker for the part of JSON Schema that the tool schemas use.
//!
//! Tool arguments come from a language model, so they are checked against
//! the tool's own `inputSchema` before the tool runs: the schema the model
//! was shown is then the one that is enforced, and a handler can rely on
//! the shape of what it gets. The tests check every tool's result against
//! its `outputSchema` with the same code.
//!
//! Supported keywords: `type` (a name or a list of names), `properties`,
//! `required`, `additionalProperties` (a boolean), `items`, `enum`,
//! `minItems`, `maxItems`, `minLength`, `maxLength`, `minimum` and
//! `maximum`. [`unsupported_keyword`] finds anything else, so a schema
//! cannot quietly use a keyword that is not enforced.

use serde_json::Value;

/// Keywords that say something without constraining a value.
const ANNOTATIONS: &[&str] = &["description", "title", "default", "examples"];

const CONSTRAINTS: &[&str] = &[
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "enum",
    "minItems",
    "maxItems",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
];

/// Whether a number is an integer: JSON has one number type, and models
/// write `20.0` now and then.
pub(crate) fn integer(value: &Value) -> Option<i64> {
    if let Some(n) = value.as_i64() {
        return Some(n);
    }
    let float = value.as_f64()?;
    // Exact in an f64, so the cast loses nothing.
    (float.fract() == 0.0 && float.abs() <= 9_007_199_254_740_992.0).then_some(float as i64)
}

fn is_type(value: &Value, name: &str) -> bool {
    match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "number" => value.is_number(),
        "integer" => integer(value).is_some(),
        _ => false,
    }
}

/// A property name for an error message: arguments are untrusted, so a
/// name is shown only if it is short and plain.
fn shown(name: &str) -> &str {
    let plain = name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if plain { name } else { "(unnamed)" }
}

/// Checks `value` against `schema`. The error says where the first problem
/// is, in words a model can act on.
pub fn validate(schema: &Value, value: &Value) -> Result<(), String> {
    check(schema, value, "")
}

fn at(path: &str) -> String {
    if path.is_empty() {
        "the value".to_owned()
    } else {
        path.to_owned()
    }
}

fn check(schema: &Value, value: &Value, path: &str) -> Result<(), String> {
    match schema.get("type") {
        None => {}
        Some(Value::String(name)) => {
            if !is_type(value, name) {
                return Err(format!("{} must be of type {name}", at(path)));
            }
        }
        Some(Value::Array(names)) => {
            let names: Vec<&str> = names.iter().filter_map(Value::as_str).collect();
            if !names.iter().any(|name| is_type(value, name)) {
                return Err(format!(
                    "{} must be of type {}",
                    at(path),
                    names.join(" or ")
                ));
            }
        }
        Some(_) => return Err(format!("{} has a schema without a usable type", at(path))),
    }
    if let Some(Value::Array(allowed)) = schema.get("enum")
        && !allowed.contains(value)
    {
        let allowed: Vec<String> = allowed.iter().map(Value::to_string).collect();
        return Err(format!(
            "{} must be one of {}",
            at(path),
            allowed.join(", ")
        ));
    }
    match value {
        Value::Object(map) => {
            let properties = schema.get("properties").and_then(Value::as_object);
            if let Some(Value::Array(required)) = schema.get("required") {
                for name in required.iter().filter_map(Value::as_str) {
                    if !map.contains_key(name) {
                        return Err(format!("{} is required", join(path, name)));
                    }
                }
            }
            for (name, item) in map {
                match properties.and_then(|p| p.get(name)) {
                    Some(property) => check(property, item, &join(path, name))?,
                    None if schema.get("additionalProperties") == Some(&Value::Bool(false)) => {
                        return Err(format!(
                            "{} is not a known property",
                            join(path, shown(name))
                        ));
                    }
                    None => {}
                }
            }
        }
        Value::Array(items) => {
            let count = items.len() as u64;
            if let Some(min) = schema.get("minItems").and_then(Value::as_u64)
                && count < min
            {
                return Err(format!("{} needs at least {min} items", at(path)));
            }
            if let Some(max) = schema.get("maxItems").and_then(Value::as_u64)
                && count > max
            {
                return Err(format!("{} takes at most {max} items", at(path)));
            }
            if let Some(item_schema) = schema.get("items") {
                for (index, item) in items.iter().enumerate() {
                    check(item_schema, item, &format!("{}[{index}]", at(path)))?;
                }
            }
        }
        Value::String(text) => {
            // JSON Schema counts characters, not bytes.
            let length = text.chars().count() as u64;
            if let Some(min) = schema.get("minLength").and_then(Value::as_u64)
                && length < min
            {
                return Err(format!("{} needs at least {min} characters", at(path)));
            }
            if let Some(max) = schema.get("maxLength").and_then(Value::as_u64)
                && length > max
            {
                return Err(format!("{} takes at most {max} characters", at(path)));
            }
        }
        Value::Number(number) => {
            let number = number.as_f64().unwrap_or(f64::NAN);
            if let Some(min) = schema.get("minimum").and_then(Value::as_f64)
                && number < min
            {
                return Err(format!("{} must be at least {min}", at(path)));
            }
            if let Some(max) = schema.get("maximum").and_then(Value::as_f64)
                && number > max
            {
                return Err(format!("{} must be at most {max}", at(path)));
            }
        }
        Value::Bool(_) | Value::Null => {}
    }
    Ok(())
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_owned()
    } else {
        format!("{path}.{name}")
    }
}

/// The first keyword in `schema`, at any depth, that [`validate`] does not
/// enforce. The tests run it over every tool schema.
pub fn unsupported_keyword(schema: &Value) -> Option<String> {
    let map = schema.as_object()?;
    if let Some(key) = map
        .keys()
        .find(|key| !ANNOTATIONS.contains(&key.as_str()) && !CONSTRAINTS.contains(&key.as_str()))
    {
        return Some(key.clone());
    }
    if let Some(Value::Object(properties)) = map.get("properties")
        && let Some(found) = properties.values().find_map(unsupported_keyword)
    {
        return Some(found);
    }
    match map.get("additionalProperties") {
        None | Some(Value::Bool(_)) => {}
        Some(_) => return Some("additionalProperties (as a schema)".to_owned()),
    }
    map.get("items").and_then(unsupported_keyword)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn schema() -> Value {
        json!({
            "type": "object",
            "properties": {
                "ids": {
                    "type": "array",
                    "items": { "type": "string", "minLength": 1, "maxLength": 4 },
                    "minItems": 1,
                    "maxItems": 2,
                },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50 },
                "name": { "type": ["string", "null"] },
                "kind": { "type": "string", "enum": ["a", "b"] },
                "inner": {
                    "type": "object",
                    "properties": { "on": { "type": "boolean" } },
                    "required": ["on"],
                    "additionalProperties": false,
                },
            },
            "required": ["ids"],
            "additionalProperties": false,
        })
    }

    #[test]
    fn accepts_what_the_schema_describes() {
        for good in [
            json!({ "ids": ["a"] }),
            json!({ "ids": ["a", "b"], "limit": 50, "name": null, "kind": "b" }),
            json!({ "ids": ["a"], "limit": 20.0, "name": "x", "inner": { "on": true } }),
            // Characters, not bytes.
            json!({ "ids": ["ñañú"] }),
        ] {
            assert_eq!(validate(&schema(), &good), Ok(()), "{good}");
        }
    }

    #[test]
    fn refuses_everything_else_and_says_where() {
        let cases = [
            (json!([]), "the value must be of type object"),
            (json!({}), "ids is required"),
            (json!({ "ids": [] }), "ids needs at least 1 items"),
            (
                json!({ "ids": ["a", "b", "c"] }),
                "ids takes at most 2 items",
            ),
            (json!({ "ids": [1] }), "ids[0] must be of type string"),
            (json!({ "ids": [""] }), "ids[0] needs at least 1 characters"),
            (
                json!({ "ids": ["abcde"] }),
                "ids[0] takes at most 4 characters",
            ),
            (
                json!({ "ids": ["a"], "limit": 0 }),
                "limit must be at least 1",
            ),
            (
                json!({ "ids": ["a"], "limit": 51 }),
                "limit must be at most 50",
            ),
            (
                json!({ "ids": ["a"], "limit": 1.5 }),
                "limit must be of type integer",
            ),
            (
                json!({ "ids": ["a"], "limit": "3" }),
                "limit must be of type integer",
            ),
            (
                json!({ "ids": ["a"], "name": 3 }),
                "name must be of type string or null",
            ),
            (
                json!({ "ids": ["a"], "kind": "c" }),
                "kind must be one of \"a\", \"b\"",
            ),
            (
                json!({ "ids": ["a"], "extra": 1 }),
                "extra is not a known property",
            ),
            (json!({ "ids": ["a"], "inner": {} }), "inner.on is required"),
            (
                json!({ "ids": ["a"], "inner": { "on": true, "x y": 1 } }),
                "inner.(unnamed) is not a known property",
            ),
        ];
        for (bad, message) in cases {
            assert_eq!(validate(&schema(), &bad), Err(message.to_owned()), "{bad}");
        }
    }

    #[test]
    fn unsupported_keywords_are_found() {
        assert_eq!(unsupported_keyword(&schema()), None);
        let nested = json!({
            "type": "object",
            "properties": { "a": { "type": "array", "items": { "pattern": "x" } } },
        });
        assert_eq!(unsupported_keyword(&nested).as_deref(), Some("pattern"));
        let one_of = json!({ "oneOf": [] });
        assert_eq!(unsupported_keyword(&one_of).as_deref(), Some("oneOf"));
    }
}
