use super::{FileCheckError, FileKind, ReadError};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// A normalized path to the directory used by this best-effort std backend.
pub(crate) struct Parent {
    path: PathBuf,
}

fn invalid_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid absolute normalized private path",
    )
}

pub(crate) fn normalized_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => normalized.push(component.as_os_str()),
            Component::Normal(name) => normalized.push(name),
            Component::CurDir | Component::ParentDir => return false,
        }
    }
    normalized.as_os_str() == path.as_os_str()
}

pub(crate) fn directory(path: &Path, _kind: FileKind) -> io::Result<Parent> {
    if !normalized_path(path) {
        return Err(invalid_path());
    }

    // Validate only the requested directory. This cannot pin it or provide
    // race-free symlink protection; the portable profile is not privacy policy.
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
    let current = directory(path, kind)?;
    Ok(parent.path == current.path)
}

fn child(parent: &Parent, name: &OsStr) -> PathBuf {
    parent.path.join(name)
}

pub(crate) fn create_new(parent: &Parent, name: &OsStr) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // Store files, owner markers and temporaries stay with their user.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(child(parent, name))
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
    // Best-effort checks only: metadata checks cannot close races with replacement.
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
    let path = child(parent, name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing final-component symlink",
        )),
        Ok(_) => fs::remove_file(path),
        Err(error) => Err(error),
    }
}

pub(crate) fn replace(parent: &Parent, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let target = child(parent, to);
    match fs::symlink_metadata(&target) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing final-component symlink",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    fs::rename(child(parent, from), target)
}

#[cfg(unix)]
pub(crate) fn sync_parent(parent: &Parent) -> io::Result<()> {
    File::open(&parent.path)?.sync_all()
}

#[cfg(not(unix))]
pub(crate) fn sync_parent(_parent: &Parent) -> io::Result<()> {
    Ok(())
}
