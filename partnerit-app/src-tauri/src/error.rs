//! The error of the window's own commands, as the page receives it: `{code, data}`, the shape of the core's errors, so
//! the page translates both the same way.

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize)]
pub struct ApiError {
    pub code: &'static str,
    pub data: Value,
}

impl ApiError {
    pub fn new(code: &'static str) -> Self {
        ApiError { code, data: Value::Null }
    }

    pub fn with(code: &'static str, data: Value) -> Self {
        ApiError { code, data }
    }
}
