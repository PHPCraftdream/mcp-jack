//! `Debug` of the verifier types that may hold an invite code or a credential.

use std::fmt;

use super::{NativeResult, PendingAction, Request, VerifyResult};

/// Marker that `Debug` prints instead of a value that may carry an invite code.
const REDACTED: &str = "<redacted>";

// Manual impl: the structured content of an invite creation holds its code.
impl fmt::Debug for NativeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeResult")
            .field("structured", &REDACTED)
            .finish()
    }
}

// Manual impl: the headers are credentials and an enrollment body holds the
// invite code, so only their sizes are printed.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("target", &self.target)
            .field("auth_values", &self.auth_values.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

// Manual impl: `structured` of an invite creation holds its code.
impl fmt::Debug for VerifyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyResult")
            .field("accepted", &self.accepted)
            .field("kid", &self.kid)
            .field("http_status", &self.http_status)
            .field("code", &self.code)
            .field("message", &self.message)
            .field("nonce_recorded", &self.nonce_recorded)
            .field("request_sig", &self.request_sig)
            .field("rpc_id", &self.rpc_id)
            .field("tool", &self.tool)
            .field("native", &self.native)
            .field("structured", &self.structured.as_ref().map(|_| REDACTED))
            .field("audit", &self.audit)
            .field("identity", &self.identity)
            .field("admission", &self.admission)
            .finish()
    }
}

// Manual impl: the arguments of an enrollment hold the invite proof.
impl fmt::Debug for PendingAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forward => f.write_str("Forward"),
            Self::Native { tool, .. } => f
                .debug_struct("Native")
                .field("tool", tool)
                .finish_non_exhaustive(),
        }
    }
}
