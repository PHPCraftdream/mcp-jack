//! The offline nonce store commands. They never clear a dirty or unsafe state.

use std::path::Path;

use crate::commands::documents::{self, NonceDocument, MAX_DOCUMENT_BYTES};
use crate::commands::files::{check_private, private_parent, read_private};
use crate::commands::grammar::Invocation;
use crate::commands::output::{self, Fail};
use crate::encoding::encode_b64url;
use crate::server::durable_format::DurableReceipt;
use crate::server::durable_recovery::{inspect_recovery, reconcile_unknown};
use crate::server::durable_store::{DurableNonceStore, DurableStoreOptions};

fn profile(call: &Invocation<'_>) -> Result<(NonceDocument, DurableStoreOptions), Fail> {
    let document = documents::nonce(&read_private(call.value("config")?, MAX_DOCUMENT_BYTES)?)?;
    private_parent(&document.path)?;
    let options = DurableStoreOptions::new(document.deployment_id.clone(), document.window);
    Ok((document, options))
}

pub(in crate::commands) fn init_unused(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let (document, options) = profile(call)?;
    // The operator's statement that the deployment has never been used.
    if call.value("confirm-unused-deployment")? != document.deployment_id {
        return Err(Fail::Config);
    }
    let clock = || {
        super::unix_seconds()
            .and_then(|seconds| i64::try_from(seconds).ok())
            .unwrap_or(-1)
    };
    DurableNonceStore::initialize_unused(Path::new(&document.path), &options, clock)
        .map_err(|_| Fail::Config)?;
    Ok(None)
}

fn receipt(receipt: &DurableReceipt) -> String {
    output::object(&[
        ("version", output::value(receipt.version)),
        ("deployment_id", output::value(receipt.deployment.as_str())),
        ("store_generation", output::value(receipt.store_generation)),
        ("owner_generation", output::value(receipt.owner_generation)),
        ("intent_id", output::value(receipt.intent_id.as_str())),
        (
            "operation_id",
            output::value(encode_b64url(&receipt.operation_id)),
        ),
        ("kid", output::value(receipt.kid.as_str())),
        ("nonce", output::value(receipt.nonce.as_str())),
        ("signature", output::value(receipt.signature.as_str())),
        ("request_hash", output::value(receipt.request_hash.as_str())),
        ("timestamp", output::value(receipt.timestamp)),
        ("retain_until", output::value(receipt.retain_until)),
        ("high_water", output::value(receipt.high_water)),
    ])
}

fn receipts(list: &[DurableReceipt]) -> String {
    output::array(&list.iter().map(receipt).collect::<Vec<_>>())
}

pub(in crate::commands) fn inspect(call: &Invocation<'_>) -> Result<Option<String>, Fail> {
    let (document, options) = profile(call)?;
    check_private(&document.path)?;
    let report = inspect_recovery(Path::new(&document.path), &options).map_err(|_| Fail::Config)?;
    Ok(Some(output::object(&[
        ("version", output::value(1)),
        (
            "deployment_id",
            output::value(report.deployment_id.as_str()),
        ),
        ("store_id", output::value(report.store_id.as_str())),
        ("store_generation", output::value(report.store_generation)),
        ("owner_generation", output::value(report.owner_generation)),
        ("window", output::value(report.window)),
        ("high_water", output::value(report.high_water)),
        ("dirty", output::value(report.dirty)),
        ("unsafe", output::value(report.unsafe_latched)),
        ("hash", output::value(report.hash.as_str())),
        ("live", receipts(&report.live)),
        ("intents", receipts(&report.intents)),
        ("tombstones", receipts(&report.tombstones)),
    ])))
}

pub(in crate::commands) fn reconcile_terminal(
    call: &Invocation<'_>,
) -> Result<Option<String>, Fail> {
    let (document, options) = profile(call)?;
    check_private(&document.path)?;
    let receipt = documents::receipt(&read_private(
        call.value("receipt-file")?,
        MAX_DOCUMENT_BYTES,
    )?)?;
    if call.value("confirm-no-redelivery")? != receipt.intent_id {
        return Err(Fail::Config);
    }
    reconcile_unknown(
        Path::new(&document.path),
        &options,
        call.value("expected-hash")?,
        &receipt,
    )
    .map_err(|_| Fail::Config)?;
    Ok(None)
}
