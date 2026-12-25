//! Encrypted sessions (`enc1`) between the SDK client and the SDK server over
//! real sockets: the mode matrix, downgrade, resend, session life and capture.

#![cfg(all(feature = "http", feature = "client-http"))]

mod caps;
mod harness;
mod modes;
mod port;
mod review;
mod rotating;
mod rotation;
mod sessions;
mod streams;
