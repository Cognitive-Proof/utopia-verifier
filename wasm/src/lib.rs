//! c2pa-rs for the browser: assets with an embedded manifest, and assets whose manifest is held elsewhere.

use std::{collections::BTreeMap, io::Cursor};

/// Settings and the report format are the CAWG viewer's. Its source is included rather than depended
/// on, because the crate is tied to another c2pa-rs checkout.
#[path = "../../../cawg-viewer-diff/crates/viewer-core/src/lib.rs"]
#[allow(dead_code)]
mod viewer_core;
mod consent;
mod evidence;
mod status;

use c2pa::{Context, Reader};
use serde::Serialize;
use viewer_core::{Report, VerifyOptions};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();
}

fn js_err(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

fn options(value: JsValue) -> Result<VerifyOptions, JsError> {
    if value.is_undefined() || value.is_null() {
        return Ok(VerifyOptions::default());
    }
    serde_wasm_bindgen::from_value(value).map_err(js_err)
}

/// The key usages a signer's certificate may have: c2pa-rs's own list. c2pa-rs forgets it when it is given trust anchors, and
/// then accepts only certificates for email, not those made for C2PA.
const KEY_USAGES: &str = include_str!("../../../c2pa-rs-utopia-verifier/sdk/src/crypto/cose/valid_eku_oids.cfg");

fn context(opts: JsValue) -> Result<Context, JsError> {
    let settings = viewer_core::settings(&options(opts)?)
        .map_err(js_err)?
        .with_json(&serde_json::json!({ "trust": { "trust_config": KEY_USAGES } }).to_string())
        .map_err(js_err)?;
    Context::new().with_settings(settings).map_err(js_err)
}

fn to_js(report: &Report) -> Result<JsValue, JsError> {
    report
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(js_err)
}

/// Validates an asset that carries its manifest. Without one, `store.validation_state` is `"None"`.
#[wasm_bindgen]
pub async fn verify(bytes: Vec<u8>, format: String, opts: JsValue) -> Result<JsValue, JsError> {
    let ctx = context(opts)?;
    to_js(&viewer_core::verify(ctx, &format, &bytes).await.map_err(js_err)?)
}

/// Validates an asset against a manifest store that is not embedded in it, hashes included.
#[wasm_bindgen]
pub async fn verify_detached(
    manifest: Vec<u8>,
    bytes: Vec<u8>,
    format: String,
    opts: JsValue,
) -> Result<JsValue, JsError> {
    let ctx = context(opts)?;
    let reader = Reader::from_context(ctx)
        .with_manifest_data_and_stream_async(&manifest, &format, Cursor::new(&bytes))
        .await
        .map_err(js_err)?;
    let store = serde_json::from_str(&reader.json_checked().map_err(js_err)?).map_err(js_err)?;
    // Text has no thumbnails to resolve, so `resources` stays empty.
    to_js(&Report {
        store,
        resources: BTreeMap::new(),
        crjson: serde_json::Value::Null,
    })
}

/// c2pa-rs's two reports on a file, for [`check_consents`]: `[summary, detailed]`, as JSON text.
#[wasm_bindgen]
pub async fn read_consents(bytes: Vec<u8>, format: String, opts: JsValue) -> Result<Vec<String>, JsError> {
    let ctx = context(opts)?;
    let reader = Reader::from_context(ctx).with_stream_async(&format, Cursor::new(&bytes)).await.map_err(js_err)?;
    Ok(vec![reader.json(), reader.detailed_json()])
}

/// Checks the consents in the active manifest. Not async, so that if something in a file makes it panic, the
/// caller gets an error rather than a promise that never settles.
#[wasm_bindgen]
pub fn check_consents(reports: Vec<String>, trust: JsValue) -> Result<JsValue, JsError> {
    let [summary, detailed] = reports.as_slice() else { return Err(JsError::new("expected two reports")) };
    let trust: consent::Trust = serde_wasm_bindgen::from_value(trust).map_err(js_err)?;
    if !consent::root_is_readable(&trust.cawg_trust_pem) {
        return Err(JsError::new("no CAWG root"));
    }
    let checks = consent::check(&serde_json::from_str(summary).map_err(js_err)?, &serde_json::from_str(detailed).map_err(js_err)?, &trust);
    checks.serialize(&serde_wasm_bindgen::Serializer::json_compatible()).map_err(js_err)
}

/// Answers one question about the evidence for a person's name: an `evidence::Question` and its answer, as JSON text.
#[wasm_bindgen]
pub fn check_evidence(question: String) -> Result<String, JsError> {
    let answer = evidence::answer(serde_json::from_str(&question).map_err(js_err)?).map_err(|e| JsError::new(&e))?;
    Ok(answer.to_string())
}
