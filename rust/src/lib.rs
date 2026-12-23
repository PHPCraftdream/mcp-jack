#![forbid(unsafe_code)]

//! Client and server Rust SDK for mcp-jack, the secure transport protocol wrapping
//! MCP: authentication, the admin flag and audit. The JSON fixtures under
//! ../spec/fixtures are the conformance source of truth; this crate mirrors
//! the Go jack + server packages.

pub mod auth_header;
pub mod client;
#[cfg(feature = "commands")]
pub mod commands;
#[cfg(feature = "conformance")]
pub mod conformance;
pub mod ed25519;
pub mod encoding;
pub mod encryption;
pub mod error;
pub mod modern;
mod private_file_layer;
pub mod rotation;
pub mod server;
pub mod signing;
pub mod stream;
pub mod syntax;
pub mod user_key;
pub mod webhook;
