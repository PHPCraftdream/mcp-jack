//! Encrypted sessions (`enc1`) between the SDK client and the SDK server over
//! real sockets: the mode matrix, downgrade, resend, session life and capture.

#![cfg(all(feature = "http", feature = "client-http"))]

mod harness;
mod modes;
mod sessions;
mod streams;
