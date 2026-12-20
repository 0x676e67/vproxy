//! Offline OpenAPI export for the administration listener, not node or proxy APIs.
//!
//! Both audiences share the real router and Serde types. Exporting loads no
//! database, key, certificate or running node.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};

use serde_json::{Map, Value, json};

use utoipa::openapi::{
    Ref, RefOr, Schema,
    schema::{AnyOfBuilder, ObjectBuilder, Type},
};

pub(super) use crate::access::schema::{items, reference};

pub(super) fn administrator() -> ObjectBuilder {
    ObjectBuilder::new()
        .schema_type(Type::String)
        .min_length(Some(1))
        .max_length(Some(super::MAX_ADMINISTRATOR_BYTES))
        .pattern(Some("^[A-Za-z0-9._-]+$"))
}

pub(super) fn password_input() -> ObjectBuilder {
    ObjectBuilder::new()
        .schema_type(Type::String)
        .write_only(true)
        .max_length(Some(super::MAX_PASSWORD_BYTES))
        .pattern(Some(r"^[^\u0000-\u001f\u007f-\u009f]*$"))
        .extensions(Some(
            utoipa::openapi::extensions::ExtensionsBuilder::new()
                .add("x-vproxy-sensitive", true)
                .add("x-vproxy-utf8-max-bytes", super::MAX_PASSWORD_BYTES)
                .build(),
        ))
}

pub(super) fn new_password() -> ObjectBuilder {
    password_input().min_length(Some(super::MIN_PASSWORD_CHARACTERS))
}

pub(super) fn target_origin() -> Ref {
    Ref::from_schema_name("TargetOrigin")
}

pub(super) fn target_server_ip() -> Ref {
    Ref::from_schema_name("TargetServerIp")
}

pub(super) fn traffic_cursor() -> Ref {
    Ref::from_schema_name("TrafficCursor")
}

pub(super) fn nullable_cursor() -> AnyOfBuilder {
    nullable(traffic_cursor())
}

pub(super) fn optional<T: utoipa::ToSchema>() -> AnyOfBuilder {
    nullable(reference::<T>())
}

fn null() -> ObjectBuilder {
    ObjectBuilder::new().schema_type(Type::Null)
}

pub(super) fn nullable(schema: Ref) -> AnyOfBuilder {
    AnyOfBuilder::new().item(schema).item(null())
}

pub(super) fn positive<const MAX: usize>() -> ObjectBuilder {
    count::<MAX>().minimum(Some(1))
}

pub(super) fn count<const MAX: usize>() -> ObjectBuilder {
    ObjectBuilder::new()
        .schema_type(Type::Integer)
        .minimum(Some(0))
        .maximum(Some(MAX))
}

pub(super) fn routing_cidr() -> Ref {
    Ref::from_schema_name("RoutingCidr")
}

pub(super) fn routing_ip() -> Ref {
    Ref::from_schema_name("RoutingIpAddress")
}

pub(super) fn public_address() -> Ref {
    Ref::from_schema_name("PublicAddress")
}

pub(super) fn nullable_address() -> AnyOfBuilder {
    nullable(public_address())
}

pub(super) fn listener_bind() -> Ref {
    Ref::from_schema_name("ListenerBind")
}

pub(super) fn endpoint_generation() -> Ref {
    Ref::from_schema_name("EndpointGeneration")
}

pub(super) fn observation_time() -> Ref {
    Ref::from_schema_name("ObservationUnixMillis")
}

pub(super) fn observation_age() -> Ref {
    Ref::from_schema_name("ObservationAgeMillis")
}

pub(super) fn proxy_secret() -> Ref {
    Ref::from_schema_name("ProxySecret")
}

pub(super) fn nullable_secret() -> AnyOfBuilder {
    nullable(proxy_secret())
}

fn cache_control() -> Value {
    json!({ "schema": { "type": "string", "const": super::api::CACHE_POLICY } })
}

pub(super) fn error() -> Ref {
    Ref::new("#/components/responses/Error")
}

/// Write the embedded contract as one JSON document. The automation view has
/// only local user reads and non-secret user operations; it never grants authority.
/// Broken pipes preserve their I/O kind without echoing serialized values.
pub(super) fn write(output: &mut impl Write, automation: bool) -> io::Result<()> {
    let document = document(automation)?;
    serde_json::to_writer_pretty(&mut *output, &document).map_err(|error| {
        io::Error::new(
            error.io_error_kind().unwrap_or(io::ErrorKind::Other),
            "cannot write API contract",
        )
    })?;
    writeln!(output).map_err(|error| io::Error::new(error.kind(), "cannot write API contract"))
}

/// Compose the same resource definitions for both audiences. HEAD is derived
/// from Axum's GET bindings and has no response content, including error bodies.
fn document(automation: bool) -> io::Result<Value> {
    let mut document: Value = serde_json::from_str(include_str!("contract/base.json"))?;
    document["x-vproxy-limits"] = super::api::limits();
    let responses = &mut document["components"]["responses"];
    responses["Error"]["headers"]["Cache-Control"] = cache_control();
    // HEAD keeps the same headers, including authentication challenges.
    let mut head_error = responses["Error"].as_object().ok_or_else(invalid)?.clone();
    head_error.remove("content");
    responses["HeadError"] = Value::Object(head_error);
    let generated = super::api::contract();
    document["paths"] = serde_json::to_value(generated.paths)?;
    let models = generated.components.ok_or_else(invalid)?.schemas;
    let schemas = document["components"]["schemas"]
        .as_object_mut()
        .ok_or_else(invalid)?;
    for (name, model) in models {
        if schemas.insert(name, wire_schema(model)?).is_some() {
            return Err(invalid());
        }
    }
    bind_schemas(&mut document["components"]["schemas"])?;
    bind_operations(
        document["paths"].as_object_mut().ok_or_else(invalid)?,
        automation,
    )?;
    if automation {
        let info = &mut document["info"];
        info["title"] = "vproxy restricted automation API".into();
        info["description"] = Value::from(
            "Local users:read permits user listing/search. users:write also permits caller-bound non-secret user operations and their context; it includes user reads, never credentials, IPAM, ownership, presets or remote control. Send one Authorization: Bearer header, never Cookie, CSRF or Proxy-Authorization. Origin may be absent; when present it must match the configured HTTPS origin. This is not an OAuth token service. Invalid keys return 401 invalid_token before scope checks; a valid read key on a write-scope resource returns 403 insufficient_scope with required scope users:write. Storage failures are not invalid tokens.",
        );
    } else {
        document["x-vproxy-limits"]["max-registered-targets"] =
            Value::from(super::store::targets::MAX_TARGETS);
    }
    retain_referenced_components(&mut document)?;
    Ok(document)
}

fn head(get: &Value) -> io::Result<Value> {
    let mut head = get.clone();
    let id = get["operationId"].as_str().ok_or_else(invalid)?;
    head["operationId"] = format!("{id}_head").into();
    head["description"] = "Same authorization, validation and status as GET. HEAD returns no response body; it can still perform the underlying read.".into();
    let responses = head["responses"].as_object_mut().ok_or_else(invalid)?;
    let error = error();
    for response in responses.values_mut() {
        if response["$ref"] == error.ref_location {
            *response = json!({ "$ref": "#/components/responses/HeadError" });
        } else {
            response
                .as_object_mut()
                .ok_or_else(invalid)?
                .remove("content");
        }
    }
    Ok(head)
}

/// The session and Origin guards apply to all mounted routes. Login opts
/// out of session authentication explicitly. The same Bearer grant selects
/// which operations are visible in the restricted export.
fn bind_operations(paths: &mut Map<String, Value>, automation: bool) -> io::Result<()> {
    use http::Method;
    for (name, path) in paths.iter_mut() {
        let path = path.as_object_mut().ok_or_else(invalid)?;
        for (verb, method) in [
            ("get", Method::GET),
            ("post", Method::POST),
            ("put", Method::PUT),
        ] {
            let Some(operation) = path.get_mut(verb) else {
                continue;
            };
            let grant = super::api::automation::grant(&method, name, |id| id == "{id}");
            let write = method != Method::GET;
            if automation {
                let Some(scope) = grant else {
                    path.remove(verb);
                    continue;
                };
                operation["security"] = json!([{ "Automation": [] }]);
                operation["x-vproxy-required-scope"] = scope.as_str().into();
            } else if operation.get("security").is_none() {
                let mut session = json!({ "Session": [] });
                if write {
                    session["Csrf"] = json!([]);
                }
                let mut security = vec![session];
                if grant.is_some() {
                    security.push(json!({ "Automation": [] }));
                }
                operation["security"] = Value::Array(security);
            }
            for response in operation["responses"]
                .as_object_mut()
                .ok_or_else(invalid)?
                .values_mut()
            {
                if response.get("$ref").is_none() {
                    response["headers"]["Cache-Control"] = cache_control();
                }
            }
            operation["responses"]["default"] = json!(error());
            if write && operation.get("x-vproxy-max-body-bytes").is_none() {
                operation["x-vproxy-max-body-bytes"] = super::api::MAX_JSON_BYTES.into();
            }
            let params = &mut operation["parameters"];
            if params.is_null() {
                *params = json!([]);
            }
            let params = params.as_array_mut().ok_or_else(invalid)?;
            // Mounted targets and nested resources share the ID wire type. An
            // explicit parameter wins, e.g. a numeric alert history sequence.
            for (segment, field) in [("{id}", "id"), ("{resource}", "resource")] {
                if name.contains(segment)
                    && !params
                        .iter()
                        .any(|param| param["in"] == "path" && param["name"] == field)
                {
                    let mut parameter = utoipa::openapi::path::Parameter::new(field);
                    parameter.schema = Some(reference::<crate::access::Id<()>>().into());
                    params.push(serde_json::to_value(parameter)?);
                }
            }
            if write {
                let origin = if grant.is_some() {
                    "UserOperationOrigin"
                } else {
                    "Origin"
                };
                params.push(json!({ "$ref": format!("#/components/parameters/{origin}") }));
            }
        }
        if let Some(get) = path.get("get")
            && path.insert("head".into(), head(get)?).is_some()
        {
            return Err(invalid());
        }
    }
    if automation {
        paths.retain(|_, item| item.get("get").is_some() || item.get("post").is_some());
    }
    Ok(())
}

/// Utoipa closes ordinary structs. Tagged enums need the same treatment for
/// their variants and inline payloads. Flattened objects can be closed only
/// after all their fields have been evaluated together.
fn wire_schema(model: RefOr<Schema>) -> io::Result<Value> {
    let mut schema = serde_json::to_value(&model)?;
    let flattened = match model {
        RefOr::T(Schema::AllOf(_)) => true,
        RefOr::T(Schema::OneOf(variants)) => variants
            .items
            .iter()
            .any(|variant| matches!(variant, RefOr::T(Schema::AllOf(_)))),
        _ => return Ok(schema),
    };
    if flattened {
        schema["unevaluatedProperties"] = false.into();
    } else {
        for variant in schema["oneOf"].as_array_mut().ok_or_else(invalid)? {
            variant["additionalProperties"] = false.into();
            if let Some(data) = variant.pointer_mut("/properties/data")
                && data["type"] == "object"
            {
                data["additionalProperties"] = false.into();
            }
        }
    }
    Ok(schema)
}

/// Utoipa generates field shapes. JSON Schema conditions which relate several
/// fields are applied to those shapes, never to a second copy of the fields.
fn bind_schemas(schemas: &mut Value) -> io::Result<()> {
    let rules: BTreeMap<String, Map<String, Value>> =
        serde_json::from_str(include_str!("contract/constraints.json"))?;
    for (name, rule) in rules {
        let model = schemas[&name].as_object_mut().ok_or_else(invalid)?;
        for (keyword, value) in rule {
            if model.insert(keyword, value).is_some() {
                return Err(invalid());
            }
        }
    }
    super::api::alerts::bind_contract(schemas)?;

    schemas["TrafficHistoryScope"] = json!({
        "allOf": [
            { "$ref": "#/components/schemas/TrafficScope" },
            { "type": "object", "properties": { "kind": {
                "enum": super::store::traffic::BucketRequest::KINDS
            } }, "required": ["kind"] }
        ]
    });
    schemas["TrafficCursor"]["x-vproxy-maximum-decimal"] =
        super::store::traffic::MAX_TIME.to_string().into();
    schemas["Page_Id_Id"]["properties"]["items"]["uniqueItems"] = true.into();
    schemas["AlertCursor"]["maxLength"] = super::alerts::MAX_CURSOR_BYTES.into();
    schemas["TargetOrigin"]["maxLength"] = super::api::PublicOrigin::MAX_BYTES.into();
    schemas["PublicAddress"]["maxLength"] =
        super::proxy::endpoints::MAX_PUBLIC_ADDRESS_BYTES.into();
    schemas["Name"]["maxLength"] = crate::access::Name::MAX_BYTES.into();
    schemas["Name"]["x-vproxy-utf8-max-bytes"] = crate::access::Name::MAX_BYTES.into();
    // ECMAScript also trims the byte order mark. Rust treats it as name data.
    schemas["Name"]["not"] = json!({ "pattern": r"^[^\S\uFEFF]|[^\S\uFEFF]$" });
    schemas["ObservationUnixMillis"]["maximum"] = super::store::traffic::MAX_TIME.into();
    schemas["ObservationAgeMillis"]["maximum"] = u64::MAX.into();
    for name in ["Counter", "PositiveCounter"] {
        schemas[name]["x-vproxy-maximum-decimal"] = u64::MAX.to_string().into();
    }
    for name in ["Revision", "Sequence", "TlsUnixSeconds"] {
        schemas[name]["x-vproxy-maximum-decimal"] = i64::MAX.to_string().into();
    }
    schemas["TlsUnixSeconds"]["x-vproxy-minimum-decimal"] = i64::MIN.to_string().into();

    let totals = schemas["TrafficTotals"]["allOf"]
        .as_array_mut()
        .ok_or_else(invalid)?;
    // The API returns a selected protocol or all protocols in their wire order.
    let protocols = crate::access::traffic::PROTOCOLS
        .map(|protocol| json!({ "properties": { "protocol": { "const": protocol } } }));
    totals.push(json!({
        "if": { "properties": { "checkpoint_failure_stage": { "type": "string" } } },
        "then": { "properties": { "checkpoint_error": { "const": true } } },
        "properties": { "items": { "oneOf": [
            { "minItems": 1, "maxItems": 1 },
            { "minItems": protocols.len(), "prefixItems": protocols }
        ] } }
    }));
    Ok(())
}

/// Keep the automation view free of unrelated administrator and secret DTOs.
/// Every reference is local and must resolve; no file or network resolver runs.
fn retain_referenced_components(document: &mut Value) -> io::Result<()> {
    let mut pending = BTreeSet::new();
    collect_references(&document["paths"], &mut pending)?;
    let mut referenced = Value::Object(Map::new());
    while let Some(reference) = pending.pop_first() {
        let (kind, name) = reference.split_once('/').ok_or_else(invalid)?;
        if referenced[kind].get(name).is_some() {
            continue;
        }
        let value = document["components"][kind]
            .as_object_mut()
            .and_then(|group| group.remove(name))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("missing API component {reference}"),
                )
            })?;
        collect_references(&value, &mut pending)?;
        referenced[kind][name] = value;
    }
    document["components"] = referenced;
    Ok(())
}

fn collect_references(value: &Value, references: &mut BTreeSet<String>) -> io::Result<()> {
    match value {
        Value::Object(object) => {
            if let Some(reference) = object.get("$ref") {
                let reference = reference
                    .as_str()
                    .and_then(|value| value.strip_prefix("#/components/"))
                    .filter(|value| value.split('/').count() == 2)
                    .ok_or_else(invalid)?;
                references.insert(reference.to_owned());
            }
            // Security scheme names are references without a `$ref` spelling.
            if let Some(security) = object.get("security") {
                for alternative in security.as_array().ok_or_else(invalid)? {
                    for name in alternative.as_object().ok_or_else(invalid)?.keys() {
                        references.insert(format!("securitySchemes/{name}"));
                    }
                }
            }
            for value in object.values() {
                collect_references(value, references)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                collect_references(value, references)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid embedded API contract")
}
