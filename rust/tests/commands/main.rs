//! `mcp_jack::commands` through its public call.

#![cfg(feature = "commands")]

#[cfg(feature = "http")]
mod answers;
#[cfg(feature = "http")]
mod encrypted;
mod local;
#[cfg(feature = "http")]
mod remote;
#[cfg(feature = "http")]
mod server;
mod stores;

use std::fs;
use std::path::PathBuf;

use mcp_jack::encoding::encode_b64url;

/// A private directory that passes the parent rules of spec 07 section 4.
pub struct Sandbox(PathBuf);

impl Default for Sandbox {
    fn default() -> Self {
        Self::new()
    }
}

impl Sandbox {
    pub fn new() -> Self {
        let mut token = [0; 16];
        getrandom::fill(&mut token).expect("entropy");
        // macOS reaches its temporary directory through a symbolic link.
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).expect("temporary directory");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!("jack-commands-{}", encode_b64url(&token)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("sandbox");
        }
        #[cfg(not(unix))]
        fs::create_dir(&path).expect("sandbox");
        Self(path)
    }

    pub fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("UTF-8 path").to_owned()
    }

    /// Writes a private file and returns its path.
    pub fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> String {
        let path = self.path(name);
        fs::write(&path, bytes).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode");
        }
        path
    }

    pub fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).expect("read")
    }

    pub fn exists(&self, name: &str) -> bool {
        self.0.join(name).exists()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub status: u8,
    pub out: String,
    pub err: String,
}

impl Outcome {
    /// The output of a command that succeeded without diagnostics.
    pub fn ok(self) -> String {
        assert_eq!((self.status, self.err.as_str()), (0, ""), "{}", self.out);
        self.out
    }

    /// A failure writes its one diagnostic line and no output.
    pub fn fails(self, text: &str) {
        assert_eq!(
            (self.status, self.out.as_str(), self.err.as_str()),
            (1, "", format!("jack: {text}\n").as_str())
        );
    }
}

pub const USAGE: &str = "invalid command or options; see help";
pub const CONFIG: &str = "invalid configuration or private storage";
pub const PROTOCOL: &str = "unsupported or invalid protocol message";
pub const REMOTE: &str = "remote call failed; no retry performed";
pub const ENROLL_401: &str = "enroll rejected with HTTP 401; the invite may be invalid, expired or already used, or the key unknown";

pub fn run(args: &[&str]) -> Outcome {
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = mcp_jack::commands::run(&args, "jack", &mut out, &mut err);
    Outcome {
        status,
        out: String::from_utf8(out).expect("UTF-8 output"),
        err: String::from_utf8(err).expect("UTF-8 diagnostics"),
    }
}
