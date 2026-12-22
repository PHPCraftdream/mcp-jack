//! The contract of `spec/fixtures/commands.json` and the file rules.

mod contract;
mod file_rules;

use std::fs;
use std::path::PathBuf;

/// A private directory that passes the parent rules of section 4.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let mut token = [0; 16];
        getrandom::fill(&mut token).expect("entropy");
        // macOS reaches its temporary directory through a symbolic link.
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).expect("temporary directory");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!(
            "jack-commands-unit-{}",
            crate::encoding::encode_b64url(&token)
        ));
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

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("UTF-8 path").to_owned()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
