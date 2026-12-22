//! The file rules of spec 07 section 4: normalized paths, private files read
//! and created, and wiped buffers for what they hold.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use super::output::Fail;

const MAX_PATH_BYTES: usize = 4096;

/// Bytes that may hold a secret: overwritten on drop (best effort, the crate
/// has no stronger primitive without `unsafe`) and never printed.
pub(super) struct Secret(Vec<u8>);

impl Secret {
    pub(super) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl std::ops::Deref for Secret {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Whether `path` is absolute and already normalized.
#[cfg(not(windows))]
pub(super) fn path_ok(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES
        && !path.contains('\0')
        && path.strip_prefix('/').is_some_and(|rest| {
            rest.split('/')
                .all(|segment| !matches!(segment, "" | "." | ".."))
        })
}

/// Whether `path` is a normalized drive path; UNC and device paths are not.
#[cfg(windows)]
pub(super) fn path_ok(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.len() <= MAX_PATH_BYTES
        && bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && &bytes[1..3] == b":\\"
        && path[3..].split('\\').all(segment_ok)
}

#[cfg(windows)]
fn segment_ok(segment: &str) -> bool {
    if matches!(segment, "" | "." | "..")
        || segment.ends_with(['.', ' '])
        || segment.chars().any(|c| c < ' ' || "/:*?\"<>|".contains(c))
    {
        return false;
    }
    let stem = segment.split('.').next().unwrap_or_default();
    let upper = stem.to_ascii_uppercase();
    !matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !upper
            .strip_prefix("COM")
            .or_else(|| upper.strip_prefix("LPT"))
            .is_some_and(|number| matches!(number.as_bytes(), [b'1'..=b'9']))
}

/// The directory rules that hold before a private file is read or created.
#[cfg(unix)]
pub(super) fn private_parent(path: &str) -> Result<&Path, Fail> {
    use std::os::unix::fs::MetadataExt;

    if !path_ok(path) {
        return Err(Fail::Config);
    }
    let parent = Path::new(path).parent().ok_or(Fail::Config)?;
    let user = rustix::process::geteuid().as_raw();
    for (depth, directory) in parent.ancestors().enumerate() {
        let metadata = fs::symlink_metadata(directory).map_err(|_| Fail::Config)?;
        let (mode, owner) = (metadata.mode(), metadata.uid());
        if !metadata.is_dir()
            || (owner != 0 && owner != user)
            || (mode & 0o022 != 0 && !(owner == 0 && mode & 0o1000 != 0))
            || (depth == 0 && (owner != user || mode & 0o777 != 0o700))
        {
            return Err(Fail::Config);
        }
    }
    Ok(parent)
}

/// Permissions are not checked on Windows: the operator restricts the directory.
#[cfg(windows)]
pub(super) fn private_parent(path: &str) -> Result<&Path, Fail> {
    if !path_ok(path) {
        return Err(Fail::Config);
    }
    Path::new(path).parent().ok_or(Fail::Config)
}

#[cfg(not(any(unix, windows)))]
pub(super) fn private_parent(_path: &str) -> Result<&Path, Fail> {
    Err(Fail::Config)
}

#[cfg(unix)]
fn open_private(path: &str, limit: usize) -> Result<File, Fail> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let user = rustix::process::geteuid().as_raw();
    let private = |metadata: &fs::Metadata| {
        metadata.is_file()
            && metadata.uid() == user
            && metadata.mode() & 0o777 == 0o600
            && metadata.len() <= limit as u64
    };
    let before = fs::symlink_metadata(path).map_err(|_| Fail::Config)?;
    if !private(&before) {
        return Err(Fail::Config);
    }
    // NONBLOCK: a FIFO swapped in after the check must not hang the open.
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
        .map_err(|_| Fail::Config)?;
    let after = file.metadata().map_err(|_| Fail::Config)?;
    if !private(&after) || (after.dev(), after.ino()) != (before.dev(), before.ino()) {
        return Err(Fail::Config);
    }
    Ok(file)
}

#[cfg(windows)]
fn open_private(path: &str, limit: usize) -> Result<File, Fail> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    // `is_symlink` covers symbolic links and junctions, the name surrogates.
    let regular = |metadata: &fs::Metadata| {
        !metadata.file_type().is_symlink() && metadata.is_file() && metadata.len() <= limit as u64
    };
    if !regular(&fs::symlink_metadata(path).map_err(|_| Fail::Config)?) {
        return Err(Fail::Config);
    }
    let open = |flags: u32| -> Result<(File, fs::Metadata), Fail> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
            .map_err(|_| Fail::Config)?;
        let metadata = file.metadata().map_err(|_| Fail::Config)?;
        if !regular(&metadata) {
            return Err(Fail::Config);
        }
        Ok((file, metadata))
    };
    let (file, metadata) = open(FILE_FLAG_OPEN_REPARSE_POINT)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(file);
    }
    // Another reparse point (cloud or deduplicated storage) is read through.
    open(0).map(|(file, _)| file)
}

#[cfg(not(any(unix, windows)))]
fn open_private(_path: &str, _limit: usize) -> Result<File, Fail> {
    Err(Fail::Config)
}

/// The file rules for a store a command reads; its content is the store's.
pub(super) fn check_private(path: &str) -> Result<(), Fail> {
    private_parent(path)?;
    open_private(path, usize::MAX).map(drop)
}

/// Reads a private file of at most `limit` bytes.
pub(super) fn read_private(path: &str, limit: usize) -> Result<Secret, Fail> {
    private_parent(path)?;
    let mut file = open_private(path, limit)?;
    // One allocation, so no copy of the content is left behind by growth.
    let mut buffer = Secret(vec![0; limit + 1]);
    let mut length = 0;
    while length < buffer.0.len() {
        match file.read(&mut buffer.0[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Fail::Config),
        }
    }
    if length > limit {
        return Err(Fail::Config);
    }
    buffer.0.truncate(length);
    Ok(buffer)
}

/// A file this command created and still holds open.
pub(super) struct NewFile<'a> {
    file: File,
    parent: &'a Path,
    path: &'a str,
}

fn create_one(path: &str) -> Result<NewFile<'_>, Fail> {
    let parent = private_parent(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path).map_err(|_| Fail::Config)?;
    let new = NewFile { file, parent, path };
    // The umask may have removed bits; the handle sets the exact mode.
    #[cfg(unix)]
    if new
        .file
        .set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .is_err()
    {
        new.discard();
        return Err(Fail::Config);
    }
    Ok(new)
}

impl NewFile<'_> {
    fn discard(self) {
        let path = self.path;
        drop(self.file);
        // Only the empty reservation this command has just made.
        let _ = fs::remove_file(path);
    }

    /// Flushes the file and its directory.
    pub(super) fn flush(&self) -> Result<(), Fail> {
        self.file.sync_all().map_err(|_| Fail::Config)?;
        #[cfg(unix)]
        File::open(self.parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| Fail::Config)?;
        // Windows gives no way to flush a directory through std.
        #[cfg(not(unix))]
        let _ = self.parent;
        Ok(())
    }

    pub(super) fn write(&mut self, content: &[u8]) -> Result<(), Fail> {
        self.file.write_all(content).map_err(|_| Fail::Config)?;
        self.flush()
    }
}

/// Creates every file, or none: a failed reservation removes the earlier ones.
pub(super) fn reserve<'a, const N: usize>(paths: [&'a str; N]) -> Result<[NewFile<'a>; N], Fail> {
    let mut made = Vec::with_capacity(N);
    for path in paths {
        match create_one(path) {
            Ok(file) => made.push(file),
            Err(error) => {
                made.into_iter().for_each(NewFile::discard);
                return Err(error);
            }
        }
    }
    made.try_into().map_err(|_| Fail::Config)
}

/// Reserves all files, then writes them; nothing is removed once writing began.
pub(super) fn create<const N: usize>(files: [(&str, &[u8]); N]) -> Result<(), Fail> {
    let mut made = reserve(files.map(|(path, _)| path))?;
    let mut result = Ok(());
    for (file, (_, content)) in made.iter_mut().zip(files) {
        result = result.and(file.write(content));
    }
    result
}
