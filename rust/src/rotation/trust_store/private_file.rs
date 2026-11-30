use super::{invalid, RotationError, MAX_TRUST_SNAPSHOT_BYTES};
use crate::encoding::encode_b64url;
use crate::private_file_layer::{self, FileCheckError, FileKind, Parent, ReadError};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

fn unavailable() -> RotationError {
    invalid("rotation_state_unavailable")
}
fn unknown() -> RotationError {
    invalid("rotation_state_unknown")
}

fn random<const N: usize>() -> Result<String, RotationError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| unavailable())?;
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(unavailable());
    }
    Ok(encode_b64url(&bytes))
}

fn directory(path: &Path) -> Result<Parent, RotationError> {
    private_file_layer::directory(path, FileKind::Rotation).map_err(|_| unavailable())
}

fn size(file: &File, maximum: usize) -> Result<usize, RotationError> {
    private_file_layer::file_size(file, maximum, 1, FileKind::Rotation)
        .map_err(|error| match error {
            FileCheckError::Io | FileCheckError::Invalid => unavailable(),
        })
}

fn read_at(parent: &Parent, name: &OsStr, maximum: usize) -> Result<Vec<u8>, RotationError> {
    private_file_layer::read_file(parent, name, maximum, 1, FileKind::Rotation, true).map_err(
        |error| match error {
            ReadError::Io | ReadError::Invalid => unavailable(),
        },
    )
}

fn write_file(mut file: File, bytes: &[u8]) -> Result<(), RotationError> {
    file.write_all(bytes).map_err(|_| unknown())?;
    if size(&file, MAX_TRUST_SNAPSHOT_BYTES)? != bytes.len() {
        return Err(unknown());
    }
    file.sync_all().map_err(|_| unknown())
}

/// Internal lifetime owner; Drop does not remove the marker and does not confirm clean state.
pub(in crate::rotation) struct FileOwner {
    parent: Parent,
    parent_path: PathBuf,
    name: OsString,
    marker_name: OsString,
    marker: Vec<u8>,
    fenced: bool,
    closed: bool,
}

impl FileOwner {
    fn acquire(path: &Path) -> Result<Self, RotationError> {
        let parent_path = path.parent().ok_or_else(unavailable)?.to_path_buf();
        let name = path.file_name().ok_or_else(unavailable)?.to_os_string();
        let mut canonical = parent_path.clone();
        canonical.push(&name);
        if !private_file_layer::normalized_path(path) || canonical.as_os_str() != path.as_os_str() {
            return Err(unavailable());
        }
        let parent = directory(&parent_path)?;
        let mut marker_name = name.clone();
        marker_name.push(".owner");
        let marker = format!("mcp-jack/rotation-owner/v1\n{}\n", random::<32>()?).into_bytes();
        let file = private_file_layer::create_new(&parent, marker_name.as_os_str())
            .map_err(|_| unavailable())?;
        write_file(file, &marker)?;
        private_file_layer::sync_parent(&parent).map_err(|_| unknown())?;
        Ok(Self {
            parent,
            parent_path,
            name,
            marker_name,
            marker,
            fenced: false,
            closed: false,
        })
    }

    pub(in crate::rotation) fn create_unused(
        path: &Path,
        bytes: &[u8],
    ) -> Result<Self, RotationError> {
        Self::bounded(bytes)?;
        let mut owner = Self::acquire(path)?;
        let file = match private_file_layer::create_new(&owner.parent, owner.name.as_os_str()) {
            Ok(file) => file,
            Err(_) => {
                let _ = owner.close();
                return Err(unavailable());
            }
        };
        if write_file(file, bytes)
            .and_then(|()| private_file_layer::sync_parent(&owner.parent).map_err(|_| unknown()))
            .is_err()
        {
            owner.fence();
            return Err(unknown());
        }
        Ok(owner)
    }

    pub(in crate::rotation) fn open(path: &Path) -> Result<Self, RotationError> {
        let mut owner = Self::acquire(path)?;
        if owner.read().is_err() {
            let _ = owner.close();
            return Err(unavailable());
        }
        Ok(owner)
    }

    fn bounded(bytes: &[u8]) -> Result<(), RotationError> {
        if bytes.is_empty() || bytes.len() > MAX_TRUST_SNAPSHOT_BYTES {
            return Err(unavailable());
        }
        Ok(())
    }

    fn ensure(&mut self) -> Result<(), RotationError> {
        if self.closed || self.fenced {
            return Err(unavailable());
        }
        let result = (|| {
            if !private_file_layer::same_parent(&self.parent, &self.parent_path, FileKind::Rotation)
                .map_err(|_| unavailable())?
                || read_at(&self.parent, &self.marker_name, 128)? != self.marker
            {
                return Err(unavailable());
            }
            Ok(())
        })();
        if result.is_err() {
            self.fenced = true;
            return Err(unknown());
        }
        Ok(())
    }

    pub(in crate::rotation) fn read(&mut self) -> Result<Vec<u8>, RotationError> {
        self.ensure()?;
        read_at(&self.parent, &self.name, MAX_TRUST_SNAPSHOT_BYTES)
    }

    pub(in crate::rotation) fn replace(
        &mut self,
        expected: &[u8],
        desired: &[u8],
    ) -> Result<(), RotationError> {
        self.ensure()?;
        Self::bounded(expected)?;
        Self::bounded(desired)?;
        if self.read()? != expected {
            return Err(invalid("rotation_state_changed"));
        }
        let temporary = OsString::from(format!(".mcp-jack-{}.tmp", random::<16>()?));
        let result: Result<(), RotationError> = (|| {
            let file = private_file_layer::create_new(&self.parent, temporary.as_os_str())
                .map_err(|_| unknown())?;
            write_file(file, desired)?;
            self.ensure()?;
            #[cfg(all(test, any(target_os = "linux", windows)))]
            super::store_tests::crash_boundary("before-rename");
            private_file_layer::replace(&self.parent, temporary.as_os_str(), self.name.as_os_str())
                .map_err(|_| unknown())?;
            #[cfg(all(test, any(target_os = "linux", windows)))]
            super::store_tests::crash_boundary("after-rename");
            #[cfg(windows)]
            {
                // On Windows the file is written and sync_all'd before same-directory rename.
                // The test verifies new bytes after successful return; directory sync is skipped,
                // and crash/power-loss persistence of the directory-entry replacement is not
                // established here.
                Ok(())
            }
            #[cfg(not(windows))]
            private_file_layer::sync_parent(&self.parent).map_err(|_| unknown())
        })();
        if result.is_err() {
            self.fenced = true;
            return Err(unknown());
        }
        Ok(())
    }

    pub(in crate::rotation) fn fence(&mut self) {
        self.fenced = true;
    }

    pub(in crate::rotation) fn close(&mut self) -> Result<(), RotationError> {
        if self.closed {
            return Ok(());
        }
        self.ensure()?;
        if private_file_layer::remove(&self.parent, &self.marker_name).is_err()
            || private_file_layer::sync_parent(&self.parent).is_err()
        {
            self.fenced = true;
            return Err(unknown());
        }
        self.closed = true;
        Ok(())
    }
}
