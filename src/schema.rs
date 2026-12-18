//! A compiled subset of JSON Schema, enough for typical tool definitions.
//!
//! Supported keywords: `type` (string or list), `properties`, `required`,
//! `additionalProperties` (boolean), `items`, `enum`, `const`, `pattern`,
//! `minLength`, `maxLength`, `minimum`, `maximum`, `minItems`, `maxItems`.
//! Unknown keywords are ignored, as JSON Schema requires.

use crate::types::{Category, Finding, GuardError, Severity, compile_regex, pointer_segment};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// One JSON type name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JsonType {
    Null,
    Boolean,
    Integer,
    Number,
    String,
    Array,
    Object,
}

impl JsonType {
    fn matches(self, v: &Value) -> bool {
        match self {
            JsonType::Null => v.is_null(),
            JsonType::Boolean => v.is_boolean(),
            JsonType::Integer => match v {
                Value::Number(n) => {
                    n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.fract() == 0.0)
                }
                _ => false,
            },
            JsonType::Number => v.is_number(),
            JsonType::String => v.is_string(),
            JsonType::Array => v.is_array(),
            JsonType::Object => v.is_object(),
        }
    }

    fn name(self) -> &'static str {
        match self {
            JsonType::Null => "null",
            JsonType::Boolean => "boolean",
            JsonType::Integer => "integer",
            JsonType::Number => "number",
            JsonType::String => "string",
            JsonType::Array => "array",
            JsonType::Object => "object",
        }
    }
}

/// `type` may be a single name or a list of names.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum TypeSpec {
    One(JsonType),
    Many(Vec<JsonType>),
}

impl TypeSpec {
    fn types(&self) -> Vec<JsonType> {
        match self {
            TypeSpec::One(t) => vec![*t],
            TypeSpec::Many(ts) => ts.clone(),
        }
    }
}

/// A schema as written in configuration (serde-deserializable).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Schema {
    #[serde(rename = "type")]
    pub ty: Option<TypeSpec>,
    #[serde(default)]
    pub properties: BTreeMap<String, Schema>,
    #[serde(default)]
    pub required: Vec<String>,
    pub additional_properties: Option<bool>,
    pub items: Option<Box<Schema>>,
    #[serde(rename = "enum")]
    pub enum_values: Option<Vec<Value>>,
    #[serde(rename = "const")]
    pub const_value: Option<Value>,
    pub pattern: Option<String>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub minimum: Option<f64>,
    pub maximum: Option<f64>,
    pub min_items: Option<usize>,
    pub max_items: Option<usize>,
}

/// A schema with its regexes compiled, ready to validate values quickly.
#[derive(Debug, Clone)]
pub struct CompiledSchema {
    types: Option<Vec<JsonType>>,
    properties: BTreeMap<String, CompiledSchema>,
    required: Vec<String>,
    additional_properties: bool,
    items: Option<Box<CompiledSchema>>,
    enum_values: Option<Vec<Value>>,
    const_value: Option<Value>,
    pattern: Option<Regex>,
    min_length: Option<usize>,
    max_length: Option<usize>,
    minimum: Option<f64>,
    maximum: Option<f64>,
    min_items: Option<usize>,
    max_items: Option<usize>,
}

impl CompiledSchema {
    /// Compile a schema. `strict` makes objects reject unknown properties
    /// unless the schema explicitly sets `additionalProperties: true`.
    pub fn compile(schema: &Schema, strict: bool) -> Result<Self, GuardError> {
        Self::compile_at(schema, strict, "")
    }

    fn compile_at(schema: &Schema, strict: bool, at: &str) -> Result<Self, GuardError> {
        let pattern = match &schema.pattern {
            Some(p) => Some(compile_regex(p, &format!("schema pattern at '{at}'"))?),
            None => None,
        };
        let mut properties = BTreeMap::new();
        for (name, sub) in &schema.properties {
            let path = format!("{at}/{}", pointer_segment(name));
            properties.insert(name.clone(), Self::compile_at(sub, strict, &path)?);
        }
        let items = match &schema.items {
            Some(s) => Some(Box::new(Self::compile_at(s, strict, &format!("{at}/*"))?)),
            None => None,
        };
        Ok(Self {
            types: schema.ty.as_ref().map(TypeSpec::types),
            properties,
            required: schema.required.clone(),
            additional_properties: schema.additional_properties.unwrap_or(!strict),
            items,
            enum_values: schema.enum_values.clone(),
            const_value: schema.const_value.clone(),
            pattern,
            min_length: schema.min_length,
            max_length: schema.max_length,
            minimum: schema.minimum,
            maximum: schema.maximum,
            min_items: schema.min_items,
            max_items: schema.max_items,
        })
    }

    /// Validate `value`, returning every violation (not just the first).
    pub fn validate(&self, value: &Value) -> Vec<Finding> {
        let mut out = Vec::new();
        self.validate_at(value, "", &mut out);
        out
    }

    fn validate_at(&self, value: &Value, at: &str, out: &mut Vec<Finding>) {
        let err = |rule: &str, msg: String| {
            Finding::new(
                Category::Schema,
                Severity::High,
                format!("schema.{rule}"),
                msg,
            )
            .at(at)
        };

        if let Some(types) = &self.types
            && !types.iter().any(|t| t.matches(value))
        {
            let want: Vec<_> = types.iter().map(|t| t.name()).collect();
            out.push(err(
                "type",
                format!("expected {}, got {}", want.join(" or "), type_name(value)),
            ));
            return; // further checks would only add noise
        }
        if let Some(c) = &self.const_value
            && value != c
        {
            out.push(err("const", format!("must equal {c}")));
        }
        if let Some(allowed) = &self.enum_values
            && !allowed.contains(value)
        {
            out.push(err(
                "enum",
                format!("value {} is not one of the allowed values", short(value)),
            ));
        }

        match value {
            Value::String(s) => {
                let len = s.chars().count();
                if let Some(min) = self.min_length
                    && len < min
                {
                    out.push(err(
                        "min_length",
                        format!("length {len} is below minimum {min}"),
                    ));
                }
                if let Some(max) = self.max_length
                    && len > max
                {
                    out.push(err(
                        "max_length",
                        format!("length {len} exceeds maximum {max}"),
                    ));
                }
                if let Some(re) = &self.pattern
                    && !re.is_match(s)
                {
                    out.push(err(
                        "pattern",
                        format!("does not match pattern {}", re.as_str()),
                    ));
                }
            }
            Value::Number(n) => {
                if let Some(x) = n.as_f64() {
                    if let Some(min) = self.minimum
                        && x < min
                    {
                        out.push(err("minimum", format!("{x} is below minimum {min}")));
                    }
                    if let Some(max) = self.maximum
                        && x > max
                    {
                        out.push(err("maximum", format!("{x} exceeds maximum {max}")));
                    }
                }
            }
            Value::Array(items) => {
                if let Some(min) = self.min_items
                    && items.len() < min
                {
                    out.push(err(
                        "min_items",
                        format!("{} items, minimum is {min}", items.len()),
                    ));
                }
                if let Some(max) = self.max_items
                    && items.len() > max
                {
                    out.push(err(
                        "max_items",
                        format!("{} items, maximum is {max}", items.len()),
                    ));
                }
                if let Some(item_schema) = &self.items {
                    for (i, item) in items.iter().enumerate() {
                        item_schema.validate_at(item, &format!("{at}/{i}"), out);
                    }
                }
            }
            Value::Object(map) => {
                for name in &self.required {
                    if !map.contains_key(name) {
                        out.push(err(
                            "required",
                            format!("missing required property '{name}'"),
                        ));
                    }
                }
                for (key, v) in map {
                    let path = format!("{at}/{}", pointer_segment(key));
                    match self.properties.get(key) {
                        Some(sub) => sub.validate_at(v, &path, out),
                        None if !self.additional_properties => out.push(
                            Finding::new(
                                Category::Schema,
                                Severity::High,
                                "schema.additional_properties",
                                format!("unexpected property '{key}'"),
                            )
                            .at(path),
                        ),
                        None => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn short(v: &Value) -> String {
    let s = v.to_string();
    if s.chars().count() > 40 {
        format!("{}…", s.chars().take(40).collect::<String>())
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn compile(v: Value, strict: bool) -> CompiledSchema {
        let s: Schema = serde_json::from_value(v).unwrap();
        CompiledSchema::compile(&s, strict).unwrap()
    }

    #[test]
    fn valid_object_passes() {
        let s = compile(
            json!({"type":"object","required":["path"],"properties":{
                "path":{"type":"string","minLength":1},
                "limit":{"type":"integer","minimum":1,"maximum":100}}}),
            true,
        );
        assert!(s.validate(&json!({"path":"a.txt","limit":10})).is_empty());
    }

    #[test]
    fn reports_every_violation() {
        let s = compile(
            json!({"type":"object","required":["path","mode"],"properties":{
                "path":{"type":"string"},
                "mode":{"enum":["r","w"]},
                "limit":{"type":"integer","maximum":100}}}),
            true,
        );
        let f = s.validate(&json!({"path": 5, "limit": 500, "extra": true}));
        let rules: Vec<_> = f.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"schema.required"));
        assert!(rules.contains(&"schema.type"));
        assert!(rules.contains(&"schema.maximum"));
        assert!(rules.contains(&"schema.additional_properties"));
        assert!(f.iter().any(|f| f.location.as_deref() == Some("/path")));
    }

    #[test]
    fn non_strict_allows_extra_properties() {
        let s = compile(json!({"type":"object","properties":{}}), false);
        assert!(s.validate(&json!({"anything": 1})).is_empty());
    }

    #[test]
    fn integer_accepts_whole_floats_only() {
        let s = compile(json!({"type":"integer"}), true);
        assert!(s.validate(&json!(3)).is_empty());
        assert!(s.validate(&json!(3.0)).is_empty());
        assert!(!s.validate(&json!(3.5)).is_empty());
    }

    #[test]
    fn arrays_and_patterns() {
        let s = compile(
            json!({"type":"array","maxItems":2,"items":{"type":"string","pattern":"^[a-z]+$"}}),
            true,
        );
        let f = s.validate(&json!(["ok", "NO", "x"]));
        assert!(f.iter().any(|f| f.rule == "schema.max_items"));
        assert!(
            f.iter()
                .any(|f| f.rule == "schema.pattern" && f.location.as_deref() == Some("/1"))
        );
    }

    #[test]
    fn bad_pattern_is_a_config_error() {
        let s: Schema = serde_json::from_value(json!({"type":"string","pattern":"("})).unwrap();
        assert!(CompiledSchema::compile(&s, true).is_err());
    }
}
