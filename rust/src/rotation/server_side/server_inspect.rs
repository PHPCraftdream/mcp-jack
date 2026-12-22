use super::private_file::FileOwner;
use super::server_store_format::{encode, unpack_server, RotationServerStoreOptions};
use super::RotationError;
use crate::encoding::body_hash;
use std::path::Path;

/// Public diagnostics of a server ring store, not serving permission or
/// rollback evidence. References and the private snapshot are not exposed.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInspection {
    pub store_id: String,
    pub owner_generation: u64,
    pub window: u64,
    pub high_water: u64,
    pub clock_revision: u64,
    pub unsafe_clock: bool,
    pub dirty: bool,
    pub fenced: bool,
    pub state_revision: u64,
    pub head_ordinal: u64,
    pub head_hash: String,
    pub retained_keys: usize,
    /// Whether a publication was committed.
    pub publication_present: bool,
}

/// Reads a server ring store under its exclusive owner. It creates no store,
/// calls no clock and changes nothing; a dirty or fenced store is reported,
/// not refused.
pub fn inspect_server(
    path: &Path,
    options: &RotationServerStoreOptions,
) -> Result<ServerInspection, RotationError> {
    let base = options.base();
    let profile = body_hash(encode(&base, &options.anchor()?)?.as_bytes());
    let mut file = FileOwner::open(path)?;
    let report = file
        .read()
        .and_then(|bytes| unpack_server(bytes, &base, &profile))
        .map(|state| {
            let public = &state.snapshot.public;
            ServerInspection {
                store_id: state.bundle.store_id.clone(),
                owner_generation: state.bundle.owner.0,
                window: state.clock.window,
                high_water: state.clock.high_water,
                clock_revision: state.clock.revision,
                unsafe_clock: state.clock.unsafe_clock || public.clock.unsafe_clock,
                dirty: state.bundle.dirty,
                fenced: state.bundle.fenced || public.fenced,
                state_revision: public.revision,
                head_ordinal: public.head.ordinal,
                head_hash: public.head.hash.clone(),
                retained_keys: public.keys.len(),
                publication_present: !public.records.is_empty(),
            }
        });
    let closed = file.close();
    let report = report?;
    closed?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::super::server_store::RotationServerStore;
    use super::*;
    use crate::rotation::store_tests::{options, Sandbox};
    use std::fs;

    fn server_options() -> RotationServerStoreOptions {
        let base = options();
        RotationServerStoreOptions {
            binding: base.binding,
            window: base.window,
            checkpoint: base.checkpoint,
            anchor_reference: "anchor".into(),
        }
    }

    fn initialized(sandbox: &Sandbox) -> std::path::PathBuf {
        let path = sandbox.file();
        RotationServerStore::initialize_unused(&path, server_options(), || Ok(100)).unwrap();
        path
    }

    fn marker(path: &Path) -> std::path::PathBuf {
        let mut name = path.as_os_str().to_owned();
        name.push(".owner");
        name.into()
    }

    #[test]
    fn reports_a_clean_store_and_changes_nothing() {
        let sandbox = Sandbox::new();
        let path = initialized(&sandbox);
        let before = fs::read(&path).unwrap();
        let report = inspect_server(&path, &server_options()).unwrap();
        assert_eq!(report.owner_generation, 1);
        assert_eq!((report.high_water, report.clock_revision), (100, 1));
        assert_eq!((report.state_revision, report.head_ordinal), (1, 0));
        assert_eq!(report.retained_keys, 1);
        assert!(!report.dirty && !report.fenced && !report.unsafe_clock);
        assert!(!report.publication_present);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(!marker(&path).exists());
    }

    #[test]
    fn reads_dirty_and_fenced_stores_but_not_an_owned_one() {
        let sandbox = Sandbox::new();
        let path = initialized(&sandbox);
        let store = RotationServerStore::open(&path, server_options(), || Ok(101)).unwrap();
        assert!(inspect_server(&path, &server_options()).is_err());
        drop(store);
        // The operator removes the marker a stopped process left.
        fs::remove_file(marker(&path)).unwrap();
        let before = fs::read(&path).unwrap();
        let report = inspect_server(&path, &server_options()).unwrap();
        assert!(report.dirty && !report.fenced);
        assert_eq!(report.owner_generation, 2);
        assert_eq!(fs::read(&path).unwrap(), before);

        let options = server_options();
        let base = options.base();
        let profile = body_hash(
            encode(&base, &options.anchor().unwrap())
                .unwrap()
                .as_bytes(),
        );
        let mut state = unpack_server(before, &base, &profile).unwrap();
        state.bundle.fenced = true;
        fs::write(&path, state.bundle.pack().unwrap()).unwrap();
        assert!(inspect_server(&path, &options).unwrap().fenced);
    }

    #[test]
    fn refuses_another_binding_and_a_missing_store() {
        let sandbox = Sandbox::new();
        let path = sandbox.file();
        assert!(inspect_server(&path, &server_options()).is_err());
        assert!(!path.exists() && !marker(&path).exists());
        let path = initialized(&sandbox);
        let mut other = server_options();
        other.window += 1;
        assert!(inspect_server(&path, &other).is_err());
        assert!(!marker(&path).exists());
    }
}
