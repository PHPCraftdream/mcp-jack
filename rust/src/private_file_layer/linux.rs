use super::{FileCheckError, FileKind, ReadError};
use rustix::fs::{self, AtFlags, Mode, OFlags};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

pub(crate) type Parent = File;

fn error(error: rustix::io::Errno) -> io::Error {
    io::Error::from_raw_os_error(error.raw_os_error())
}

pub(crate) fn normalized_path(path: &Path) -> bool {
    if !path.is_absolute() || path.as_os_str().as_bytes().len() > 4096 {
        return false;
    }
    let mut normalized = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => normalized.push(name),
            _ => return false,
        }
    }
    normalized.as_os_str().as_bytes() == path.as_os_str().as_bytes()
}

pub(crate) fn directory(path: &Path, kind: FileKind) -> io::Result<Parent> {
    let uid = rustix::process::geteuid().as_raw();
    if uid != rustix::process::getuid().as_raw() || !normalized_path(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid private directory",
        ));
    }
    let mut normalized = PathBuf::from("/");
    let mut current = File::from(
        fs::open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(error)?,
    );
    let validate = |file: &File, leaf: bool| -> io::Result<()> {
        let metadata = file.metadata()?;
        let mode = metadata.mode();
        if !metadata.is_dir()
            || (metadata.uid() != uid && metadata.uid() != 0)
            || (mode & 0o022 != 0 && !(metadata.uid() == 0 && mode & 0o1000 != 0))
            || (leaf && (metadata.uid() != uid || mode & 0o7777 != 0o700))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid private directory",
            ));
        }
        Ok(())
    };
    validate(&current, false)?;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                current = File::from(
                    fs::openat(
                        &current,
                        name,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(error)?,
                );
                if kind == FileKind::Rotation {
                    validate(&current, false)?;
                }
                normalized.push(name);
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid path")),
        }
    }
    if normalized.as_os_str().as_bytes() != path.as_os_str().as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unnormalized path",
        ));
    }
    validate(&current, true)?;
    let filesystem = fs::fstatfs(&current).map_err(error)?.f_type;
    if ![0xef53, 0x58465342, 0x9123683e].contains(&(i128::from(filesystem) & 0xffff_ffff)) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported filesystem",
        ));
    }
    Ok(current)
}

pub(crate) fn same_parent(parent: &Parent, path: &Path, kind: FileKind) -> io::Result<bool> {
    let current = directory(path, kind)?;
    let left = current.metadata()?;
    let right = parent.metadata()?;
    Ok(left.dev() == right.dev() && left.ino() == right.ino())
}

pub(crate) fn create_new(parent: &Parent, name: &OsStr) -> io::Result<File> {
    fs::openat(
        parent,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map(File::from)
    .map_err(error)
}

fn check_file(
    file: &File,
    maximum: usize,
    minimum: usize,
    kind: FileKind,
) -> Result<usize, FileCheckError> {
    let metadata = file.metadata().map_err(|_| FileCheckError::Io)?;
    let valid = metadata.is_file()
        && metadata.uid() == rustix::process::geteuid().as_raw()
        && metadata.mode() & 0o7777 == 0o600
        && metadata.nlink() == 1
        && metadata.len() >= minimum as u64
        && (kind == FileKind::Durable || metadata.len() != 0);
    if !valid || metadata.len() > maximum as u64 {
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
    nonblocking: bool,
) -> Result<Vec<u8>, ReadError> {
    let flags = OFlags::RDONLY
        | OFlags::NOFOLLOW
        | OFlags::CLOEXEC
        | if nonblocking {
            OFlags::NONBLOCK
        } else {
            OFlags::empty()
        };
    let mut file =
        File::from(fs::openat(parent, name, flags, Mode::empty()).map_err(|_| ReadError::Io)?);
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
    fs::unlinkat(parent, name, AtFlags::empty()).map_err(error)
}

pub(crate) fn replace(parent: &Parent, from: &OsStr, to: &OsStr) -> io::Result<()> {
    fs::renameat(parent, from, parent, to).map_err(error)
}

pub(crate) fn sync_parent(parent: &Parent) -> io::Result<()> {
    parent.sync_all()
}
