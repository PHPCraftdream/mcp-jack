//! The server key rotation store commands.

use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::client::signer::{InMemorySigner, Signer};
use crate::commands::documents::{self, ServerKeyDocument, SignerDocument, MAX_DOCUMENT_BYTES};
use crate::commands::files::{check_private, private_parent, read_private};
use crate::commands::grammar::Invocation;
use crate::commands::output::{self, Fail};
use crate::rotation::{
    inspect_server, Checkpoint, OwnedBinding, RotationError, RotationServerKey,
    RotationServerProvider, RotationServerStore, RotationServerStoreOptions,
};

const SEED_BYTES: usize = 32;

fn profile(call: &Invocation<'_>) -> Result<(ServerKeyDocument, RotationServerStoreOptions), Fail> {
    let document =
        documents::server_key(&read_private(call.value("config")?, MAX_DOCUMENT_BYTES)?)?;
    private_parent(&document.store_file)?;
    let options = RotationServerStoreOptions {
        binding: OwnedBinding {
            endpoint: document.endpoint.clone(),
            aud: document.aud.clone(),
        },
        window: document.window,
        checkpoint: Checkpoint {
            ordinal: 0,
            hash: "-".to_owned(),
            kid: document.anchor_kid.clone(),
            public_key: document.anchor_key,
            published_at: 0,
        },
        anchor_reference: document.anchor_reference.clone(),
    };
    Ok((document, options))
}

fn clock() -> Result<u64, RotationError> {
    super::unix_seconds().ok_or(RotationError {
        code: "rotation_clock_unavailable",
    })
}

pub(in crate::commands) fn init_unused(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let (document, options) = profile(call)?;
    // The operator's statement that the binding has never been used.
    if call.value("confirm-unused-endpoint")? != document.endpoint
        || call.value("confirm-unused-aud")? != document.aud
    {
        return Err(Fail::Config);
    }
    RotationServerStore::initialize_unused(Path::new(&document.store_file), options, clock)
        .map_err(|_| Fail::Config)?;
    Ok(None)
}

pub(in crate::commands) fn status(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let (document, options) = profile(call)?;
    check_private(&document.store_file)?;
    let report =
        inspect_server(Path::new(&document.store_file), &options).map_err(|_| Fail::Config)?;
    Ok(Some(output::object(&[
        ("store_id", output::value(report.store_id.as_str())),
        ("owner_generation", output::value(report.owner_generation)),
        ("window", output::value(report.window)),
        ("high_water", output::value(report.high_water)),
        ("clock_revision", output::value(report.clock_revision)),
        ("unsafe", output::value(report.unsafe_clock)),
        ("dirty", output::value(report.dirty)),
        ("fenced", output::value(report.fenced)),
        ("state_revision", output::value(report.state_revision)),
        ("head_ordinal", output::value(report.head_ordinal)),
        ("head_hash", output::value(report.head_hash.as_str())),
        ("retained_keys", output::value(report.retained_keys)),
        (
            "publication_present",
            output::value(report.publication_present),
        ),
    ])))
}

/// Loads every configured signer; each seed must yield its configured kid.
fn signers(entries: &[SignerDocument]) -> Result<Vec<RotationServerKey>, Fail> {
    entries
        .iter()
        .map(|entry| {
            let seed = read_private(&entry.seed_file, SEED_BYTES)?;
            let signer = InMemorySigner::from_seed(&seed).map_err(|_| Fail::Config)?;
            if signer.kid() != entry.kid {
                return Err(Fail::Config);
            }
            Ok(RotationServerKey {
                reference: entry.reference.clone(),
                signer: Arc::new(signer),
            })
        })
        .collect()
}

pub(in crate::commands) fn announce(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let (document, options) = profile(call)?;
    check_private(&document.store_file)?;
    let (reference, kid) = (call.value("reference")?, call.value("kid")?);
    if !document
        .signers
        .iter()
        .any(|entry| entry.reference == reference && entry.kid == kid)
    {
        return Err(Fail::Config);
    }
    let keys = signers(&document.signers)?;
    let store = RotationServerStore::open(Path::new(&document.store_file), options, clock)
        .map_err(|_| Fail::Config)?;
    let store = Arc::new(Mutex::new(store));
    let publication = RotationServerProvider::new(Arc::clone(&store), keys)
        .and_then(|provider| provider.announce(reference, kid));
    // A clean close comes before the output; after a failed publication it
    // refuses by itself where the store must stay dirty.
    let closed = store
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .close();
    let publication = publication.map_err(|_| Fail::Config)?;
    closed.map_err(|_| Fail::Config)?;
    let record = &publication.record;
    Ok(Some(output::object(&[
        ("ordinal", output::value(record.ordinal)),
        ("hash", output::value(record.hash.as_str())),
        ("published_at", output::value(record.published_at)),
        ("activates_at", output::value(record.activates_at)),
        ("state_revision", output::value(publication.revision)),
        ("record", output::value(record.wire.as_str())),
    ])))
}
