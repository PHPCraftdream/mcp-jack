use super::{FileCheckError, FileKind, ReadError};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

pub(crate) struct Parent {
    // Stable directory-object identity is UNVERIFIED on this toolchain: the
    // volume/file identity getters are gated by `windows_by_handle`. Keep the
    // normalized-path and directory-type checks, but do not claim identity.
    path: PathBuf,
}

fn invalid_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid absolute normalized private path",
    )
}

pub(crate) fn normalized_path(path: &Path) -> bool {
    if !path.is_absolute() || path.as_os_str().encode_wide().count() > 32_767 {
        return false;
    }
    let mut normalized = PathBuf::new();
    let mut has_prefix = false;
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                normalized.push(prefix.as_os_str());
                has_prefix = true;
            }
            Component::RootDir if has_prefix => normalized.push(component.as_os_str()),
            Component::RootDir => return false,
            Component::Normal(name) => normalized.push(name),
            Component::CurDir | Component::ParentDir => return false,
        }
    }
    normalized
        .as_os_str()
        .encode_wide()
        .eq(path.as_os_str().encode_wide())
}

/// Refuses the names Windows maps to another one: a trailing dot or space, a
/// stream suffix, and the 8.3 short name of an existing file.
pub(crate) fn own_file_name(path: &Path) -> bool {
    let Some(name) = path.file_name().map(OsStr::to_string_lossy) else {
        return false;
    };
    if name.ends_with(['.', ' ']) || name.contains(':') {
        return false;
    }
    // A file that does not exist yet, or a volume that cannot resolve names, has no alias to find.
    let Ok(resolved) = fs::canonicalize(path) else {
        return true;
    };
    resolved
        .file_name()
        .is_some_and(|own| own.to_string_lossy().to_lowercase() == name.to_lowercase())
}

pub(crate) fn directory(path: &Path, _kind: FileKind) -> io::Result<Parent> {
    if !normalized_path(path) {
        return Err(invalid_path());
    }
    // std cannot pin a directory handle or open relative to it on Windows.
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid private directory",
        ));
    }
    Ok(Parent {
        path: path.to_path_buf(),
    })
}

pub(crate) fn same_parent(parent: &Parent, path: &Path, kind: FileKind) -> io::Result<bool> {
    // MetadataExt::volume_serial_number/file_index are unstable on the stable
    // toolchain (`windows_by_handle`), so exact directory-object identity is
    // UNVERIFIED. This only checks the normalized path and directory type;
    // owner-marker validation is a separate fence, not identity proof.
    let current = directory(path, kind)?;
    let before = fs::metadata(&parent.path)?;
    let after = fs::metadata(&current.path)?;
    Ok(parent.path == current.path && before.is_dir() && after.is_dir())
}

fn child(parent: &Parent, name: &OsStr) -> PathBuf {
    parent.path.join(name)
}

pub(crate) fn create_new(parent: &Parent, name: &OsStr) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(child(parent, name))
}

fn check_file(
    file: &File,
    maximum: usize,
    minimum: usize,
    _kind: FileKind,
) -> Result<usize, FileCheckError> {
    let metadata = file.metadata().map_err(|_| FileCheckError::Io)?;
    if !metadata.is_file() || metadata.len() < minimum as u64 || metadata.len() > maximum as u64 {
        return Err(FileCheckError::Invalid);
    }
    usize::try_from(metadata.len()).map_err(|_| FileCheckError::Io)
}

pub(crate) fn file_size(
    file: &File,
    maximum: usize,
    minimum: usize,
    kind: FileKind,
) -> Result<usize, FileCheckError> {
    check_file(file, maximum, minimum, kind)
}

pub(crate) fn read_file(
    parent: &Parent,
    name: &OsStr,
    maximum: usize,
    minimum: usize,
    kind: FileKind,
    _nonblocking: bool,
) -> Result<Vec<u8>, ReadError> {
    let path = child(parent, name);
    let before = fs::symlink_metadata(&path).map_err(|_| ReadError::Io)?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(ReadError::Invalid);
    }
    let mut file = File::open(&path).map_err(|_| ReadError::Io)?;
    let opened = file.metadata().map_err(|_| ReadError::Io)?;
    if !opened.is_file()
        || opened.len() != before.len()
        || fs::symlink_metadata(&path)
            .map_err(|_| ReadError::Io)?
            .file_type()
            .is_symlink()
    {
        return Err(ReadError::Invalid);
    }
    let length = check_file(&file, maximum, minimum, kind).map_err(|error| match error {
        FileCheckError::Io => ReadError::Io,
        FileCheckError::Invalid => ReadError::Invalid,
    })?;
    let mut bytes = vec![0; length];
    file.read_exact(&mut bytes).map_err(|_| ReadError::Io)?;
    let mut extra = [0];
    if file.read(&mut extra).map_err(|_| ReadError::Io)? != 0 {
        return Err(ReadError::Io);
    }
    if kind == FileKind::Rotation
        && check_file(&file, maximum, minimum, kind).map_err(|_| ReadError::Invalid)? != length
    {
        return Err(ReadError::Io);
    }
    Ok(bytes)
}

pub(crate) fn remove(parent: &Parent, name: &OsStr) -> io::Result<()> {
    fs::remove_file(child(parent, name))
}

pub(crate) fn replace(parent: &Parent, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let target = child(parent, to);
    match fs::symlink_metadata(&target) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing non-file destination",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    fs::rename(child(parent, from), target)
}

pub(crate) fn sync_parent(_parent: &Parent) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::durable_store::{DurableNonceStore, DurableStoreOptions};

    fn sandbox() -> PathBuf {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).expect("entropy");
        let directory = std::env::temp_dir().join(format!(
            "jack-own-name-{}",
            crate::encoding::encode_b64url(&random)
        ));
        fs::create_dir(&directory).expect("create test directory");
        directory
    }

    /// The 8.3 name of `path`, or `None` when the volume does not create them.
    fn short_name(path: &Path) -> Option<String> {
        let output = std::process::Command::new("cmd")
            .args(["/d", "/c", "for %I in (*.long-store) do @echo %~snxI"])
            .current_dir(path.parent()?)
            .output()
            .ok()?;
        let name = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        name.contains('~').then_some(name)
    }

    #[test]
    fn a_store_cannot_be_owned_twice_through_an_alias() {
        let directory = sandbox();
        let path = directory.join("nonces.long-store");
        let options = DurableStoreOptions::new("own-name-test", 30);
        DurableNonceStore::initialize_unused(&path, &options, || 100).expect("initialize");
        let owner = DurableNonceStore::open(&path, &options, || 100).expect("first owner");

        let mut aliases = vec![
            "nonces.long-store.".to_owned(),
            "nonces.long-store::$DATA".to_owned(),
        ];
        aliases.extend(short_name(&path));
        for alias in aliases {
            let alias = directory.join(alias);
            assert!(!own_file_name(&alias), "{}", alias.display());
            assert!(
                DurableNonceStore::open(&alias, &options, || 100).is_err(),
                "{} took a second owner",
                alias.display()
            );
        }
        // Another case is the same marker file, so it is not an alias.
        assert!(own_file_name(&directory.join("NONCES.long-store")));
        assert!(own_file_name(&directory.join("not-created-yet")));
        owner.close().expect("close");
        fs::remove_dir_all(directory).expect("remove test directory");
    }
}
