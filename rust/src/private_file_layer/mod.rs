//! Private file primitives shared by durable stores. The Windows backend uses create-new and
//! File::sync_all before std::fs::rename, skips parent sync, and only best-effort validates the
//! parent and target symlink state; this is not ACL/privacy enforcement.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::path::Path;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
#[cfg(not(any(target_os = "linux", windows)))]
#[path = "portable.rs"]
mod platform;

pub(crate) use platform::Parent;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileKind {
    Durable,
    Rotation,
}

#[derive(Debug)]
pub(crate) enum ReadError {
    Io,
    Invalid,
}

#[derive(Debug)]
pub(crate) enum FileCheckError {
    Io,
    Invalid,
}

pub(crate) fn directory(path: &Path, kind: FileKind) -> io::Result<Parent> {
    platform::directory(path, kind)
}

pub(crate) fn same_parent(parent: &Parent, path: &Path, kind: FileKind) -> io::Result<bool> {
    platform::same_parent(parent, path, kind)
}

pub(crate) fn normalized_path(path: &Path) -> bool {
    platform::normalized_path(path)
}

/// Whether the final name of `path` is the file's own name. The owner marker is
/// named after it, so an alias would take a second marker for the same file.
pub(crate) fn own_file_name(path: &Path) -> bool {
    #[cfg(windows)]
    return platform::own_file_name(path);
    #[cfg(not(windows))]
    {
        let _ = path;
        true
    }
}

pub(crate) fn create_new(parent: &Parent, name: &OsStr) -> io::Result<File> {
    platform::create_new(parent, name)
}

pub(crate) fn read_file(
    parent: &Parent,
    name: &OsStr,
    maximum: usize,
    minimum: usize,
    kind: FileKind,
    nonblocking: bool,
) -> Result<Vec<u8>, ReadError> {
    platform::read_file(parent, name, maximum, minimum, kind, nonblocking)
}

pub(crate) fn file_size(
    file: &File,
    maximum: usize,
    minimum: usize,
    kind: FileKind,
) -> Result<usize, FileCheckError> {
    platform::file_size(file, maximum, minimum, kind)
}

pub(crate) fn remove(parent: &Parent, name: &OsStr) -> io::Result<()> {
    platform::remove(parent, name)
}

pub(crate) fn replace(parent: &Parent, from: &OsStr, to: &OsStr) -> io::Result<()> {
    platform::replace(parent, from, to)
}

pub(crate) fn sync_parent(parent: &Parent) -> io::Result<()> {
    platform::sync_parent(parent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct Sandbox(PathBuf);

    impl Sandbox {
        fn new() -> Self {
            let mut token = [0; 16];
            getrandom::fill(&mut token).unwrap();
            let path = std::env::temp_dir().join(format!(
                "jack-rust-file-layer-{}",
                crate::encoding::encode_b64url(&token)
            ));
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            }
            #[cfg(not(unix))]
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn exclusive_create_and_existing_destination_replace() {
        let sandbox = Sandbox::new();
        let parent_a = directory(&sandbox.0, FileKind::Durable).unwrap();
        let parent_b = directory(&sandbox.0, FileKind::Durable).unwrap();
        let data = std::ffi::OsStr::new("store");
        let mut original = create_new(&parent_a, data).unwrap();
        use std::io::Write;
        original.write_all(b"original").unwrap();
        original.sync_all().unwrap();
        drop(original);
        assert!(
            create_new(&parent_b, data).is_err(),
            "create_new must not overwrite"
        );
        assert_eq!(fs::read(sandbox.0.join(data)).unwrap(), b"original");

        let temporary = std::ffi::OsStr::new(".store.tmp");
        let mut replacement = create_new(&parent_b, temporary).unwrap();
        replacement.write_all(b"replacement").unwrap();
        replacement.sync_all().unwrap();
        replace(&parent_b, temporary, data).unwrap();
        assert_eq!(fs::read(sandbox.0.join(data)).unwrap(), b"replacement");
    }

    #[test]
    fn owner_marker_fences_a_second_owner() {
        let sandbox = Sandbox::new();
        let parent_a = directory(&sandbox.0, FileKind::Durable).unwrap();
        let parent_b = directory(&sandbox.0, FileKind::Durable).unwrap();
        let marker = std::ffi::OsStr::new("store.owner");
        let mut owner = create_new(&parent_a, marker).unwrap();
        use std::io::Write;
        owner.write_all(b"owner-marker").unwrap();
        owner.sync_all().unwrap();
        assert_eq!(fs::read(sandbox.0.join(marker)).unwrap(), b"owner-marker");
        assert!(create_new(&parent_b, marker).is_err());
        assert_eq!(fs::read(sandbox.0.join(marker)).unwrap(), b"owner-marker");
        drop(owner);
    }

    #[test]
    fn rejects_relative_and_non_normalized_paths() {
        assert!(!normalized_path(Path::new("relative/store")));
        assert!(!normalized_path(&std::env::temp_dir().join("..")));
        assert!(normalized_path(
            &std::env::temp_dir().join("jack-file-layer-normalized")
        ));
        #[cfg(windows)]
        {
            assert!(!normalized_path(Path::new(r"C:\parent\.\child")));
            assert!(!normalized_path(Path::new(r"C:\\parent\child")));
        }
    }

    #[cfg(windows)]
    #[test]
    fn two_parent_handles_share_existing_store_and_preserve_original_bytes() {
        let sandbox = Sandbox::new();
        let parent_a = directory(&sandbox.0, FileKind::Durable).unwrap();
        let parent_b = directory(&sandbox.0, FileKind::Durable).unwrap();
        let data = std::ffi::OsStr::new("store");
        let original = b"pre-existing durable state";
        fs::write(sandbox.0.join(data), original).unwrap();
        assert!(create_new(&parent_a, data).is_err());
        assert!(create_new(&parent_b, data).is_err());
        assert_eq!(fs::read(sandbox.0.join(data)).unwrap(), original);

        let temp = std::ffi::OsStr::new("store.tmp");
        let mut replacement = create_new(&parent_b, temp).unwrap();
        use std::io::Write;
        replacement.write_all(b"new state").unwrap();
        replacement.sync_all().unwrap();
        replace(&parent_b, temp, data).unwrap();
        assert_eq!(fs::read(sandbox.0.join(data)).unwrap(), b"new state");
        assert!(same_parent(&parent_a, &sandbox.0, FileKind::Durable).unwrap());
    }

    // false: the host lacks the symlink privilege (os error 1314), so the test returns early.
    // JACK_REQUIRE_SYMLINKS=1 (set on the CI Windows runner) turns that skip into a failure,
    // so a green CI run proves the link was created and the checks ran.
    #[cfg(windows)]
    fn symlink_created(result: std::io::Result<()>) -> bool {
        match result {
            Ok(()) => true,
            Err(error) if error.raw_os_error() == Some(1314) => {
                assert!(
                    std::env::var("JACK_REQUIRE_SYMLINKS").as_deref() != Ok("1"),
                    "the symlink privilege is required here (JACK_REQUIRE_SYMLINKS=1): {error}"
                );
                eprintln!("SKIP: creating a symlink needs Developer Mode or the symlink privilege: {error}");
                false
            }
            Err(error) => panic!("symlink creation failed: {error}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn rotation_directory_allows_symlink_ancestors_but_rejects_final_symlink() {
        use std::os::windows::fs::symlink_dir;

        let sandbox = Sandbox::new();
        let real = sandbox.0.join("real");
        let child = real.join("child");
        fs::create_dir(&real).unwrap();
        fs::create_dir(&child).unwrap();
        let link = sandbox.0.join("link");
        if !symlink_created(symlink_dir(&real, &link)) {
            return;
        }

        assert!(directory(&link.join("child"), FileKind::Rotation).is_ok());
        assert!(directory(&link, FileKind::Rotation).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn replace_refuses_a_final_component_symlink() {
        use std::io::Write;
        use std::os::windows::fs::symlink_file;

        let sandbox = Sandbox::new();
        let parent = directory(&sandbox.0, FileKind::Durable).unwrap();
        let destination = sandbox.0.join("destination");
        let target = sandbox.0.join("target");
        fs::write(&target, b"target-bytes").unwrap();
        if !symlink_created(symlink_file(&target, &destination)) {
            return;
        }
        let temporary = std::ffi::OsStr::new("temporary");
        let mut file = create_new(&parent, temporary).unwrap();
        file.write_all(b"replacement").unwrap();
        file.sync_all().unwrap();

        assert!(replace(&parent, temporary, std::ffi::OsStr::new("destination")).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"target-bytes");
        assert!(fs::symlink_metadata(&destination)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn created_files_are_private_to_their_user() {
        use std::os::unix::fs::PermissionsExt;

        let sandbox = Sandbox::new();
        let parent = directory(&sandbox.0, FileKind::Durable).unwrap();
        let name = std::ffi::OsStr::new("store");
        drop(create_new(&parent, name).unwrap());
        let mode = fs::metadata(sandbox.0.join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o600);
    }

    // The portable profile is not a permission policy: stores made before with
    // another mode still open.
    #[cfg(all(unix, not(target_os = "linux")))]
    #[test]
    fn portable_reads_an_existing_file_of_another_mode() {
        use std::os::unix::fs::PermissionsExt;

        let sandbox = Sandbox::new();
        let parent = directory(&sandbox.0, FileKind::Durable).unwrap();
        let path = sandbox.0.join("store");
        fs::write(&path, b"state").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let name = std::ffi::OsStr::new("store");
        let bytes = read_file(&parent, name, 16, 1, FileKind::Durable, false).unwrap();
        assert_eq!(bytes, b"state");
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn portable_replace_and_owner_marker_contract() {
        let sandbox = Sandbox::new();
        let parent = directory(&sandbox.0, FileKind::Durable).unwrap();
        let data = std::ffi::OsStr::new("store");
        let mut original = create_new(&parent, data).unwrap();
        use std::io::Write;
        original.write_all(b"original").unwrap();
        original.sync_all().unwrap();
        drop(original);
        assert!(create_new(&parent, data).is_err());

        let temporary = std::ffi::OsStr::new(".store.tmp");
        let mut replacement = create_new(&parent, temporary).unwrap();
        replacement.write_all(b"replacement").unwrap();
        replacement.sync_all().unwrap();
        replace(&parent, temporary, data).unwrap();
        assert_eq!(fs::read(sandbox.0.join(data)).unwrap(), b"replacement");

        let marker = std::ffi::OsStr::new("store.owner");
        let owner_a = create_new(&parent, marker).unwrap();
        assert!(create_new(&parent, marker).is_err());
        drop(owner_a);
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn portable_paths_are_absolute_and_clean() {
        assert!(!normalized_path(Path::new("relative/store")));
        assert!(!normalized_path(&std::env::temp_dir().join("..")));
        assert!(normalized_path(
            &std::env::temp_dir().join("jack-file-layer-normalized")
        ));
        let sandbox = Sandbox::new();
        assert!(directory(&sandbox.0, FileKind::Durable).is_ok());
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn portable_refuses_reported_final_symlinks() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let sandbox = Sandbox::new();
            let parent = directory(&sandbox.0, FileKind::Durable).unwrap();
            let destination = sandbox.0.join("destination");
            let target = sandbox.0.join("target");
            fs::write(&target, b"target-bytes").unwrap();
            if let Err(error) = symlink(&target, &destination) {
                #[cfg(target_os = "macos")]
                panic!("macOS CI requires symlink creation for this test: {error}");
                #[cfg(not(target_os = "macos"))]
                {
                    eprintln!(
                        "SKIP: this host cannot create a symlink for final-component checks: {error}"
                    );
                    return;
                }
            }

            let temporary = std::ffi::OsStr::new("temporary");
            let mut file = create_new(&parent, temporary).unwrap();
            use std::io::Write;
            file.write_all(b"replacement").unwrap();
            file.sync_all().unwrap();
            assert!(replace(&parent, temporary, std::ffi::OsStr::new("destination")).is_err());
            assert_eq!(fs::read(&target).unwrap(), b"target-bytes");
            assert!(matches!(
                read_file(
                    &parent,
                    std::ffi::OsStr::new("destination"),
                    100,
                    1,
                    FileKind::Durable,
                    false
                ),
                Err(ReadError::Invalid)
            ));
            assert!(remove(&parent, std::ffi::OsStr::new("destination")).is_err());
            assert!(fs::symlink_metadata(&destination)
                .unwrap()
                .file_type()
                .is_symlink());
        }

        #[cfg(not(unix))]
        eprintln!("SKIP: portable final-component symlink checks require a Unix target");
    }
}
