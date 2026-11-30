//! Server-side state, identity, verification, native tools and HTTP adapter.

pub mod audit;
#[cfg(any(target_os = "linux", windows))]
mod durable;
#[cfg(feature = "http")]
pub mod http;
pub mod identity;
pub mod modern;
pub mod native;
mod registry;
pub mod response_keys;
#[cfg(any(target_os = "linux", windows))]
pub mod server_key;
pub mod stream;
pub mod verify;
pub mod webhook_key;

#[cfg(any(target_os = "linux", windows))]
pub use durable::{durable_admission, durable_format, durable_recovery, durable_store};
pub use registry::{nonce, state, state_file};
