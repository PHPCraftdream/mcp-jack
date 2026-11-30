//! Rotation carrier verification and the rotation HTTP client.

pub mod rotation_auth;
#[cfg(all(any(target_os = "linux", windows), feature = "client-http"))]
pub mod rotation_http;
