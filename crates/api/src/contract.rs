pub const OPENAPI_V1: &str = include_str!("../../../schemas/openapi-v1.json");

pub fn openapi_v1() -> serde_json::Value {
    serde_json::from_str(OPENAPI_V1).expect("checked-in OpenAPI contract must be valid JSON")
}
