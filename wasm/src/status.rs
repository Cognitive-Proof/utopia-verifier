//! Bitstring status lists: is the signed list the issuer's, is it current, and is this entry's bit set?

use std::collections::HashMap;

use cawg_consent_test::{did_of_vm, status_bit, verify_proofs};
use chrono::{DateTime, Duration, Utc};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use ssi_claims_core::VerificationParameters;
use ssi_data_integrity::AnyDataIntegrity;
use ssi_json_ld::ContextLoader;
use ssi_verification_methods::AnyMethod;

pub fn time(text: &str) -> Option<DateTime<Utc>> {
    Some(DateTime::parse_from_rfc3339(text).ok()?.with_timezone(&Utc))
}

/// A list signed by whom `authentic` accepts: whether any of the credential's entries is set, or why that can't be told.
pub fn revoked(
    credential: &Value,
    lists: &HashMap<String, Value>,
    authentic: impl Fn(&Value) -> Result<(), String>,
) -> Result<bool, String> {
    let Some(status) = credential.get("credentialStatus") else { return Err("it names no status list".into()) };
    let entries = status.as_array().map_or(std::slice::from_ref(status), Vec::as_slice);
    if entries.is_empty() {
        return Err("it names no status list".into());
    }
    let mut revoked = false;
    for entry in entries {
        revoked |= entry_set(entry, lists, &authentic)?;
    }
    Ok(revoked)
}

fn entry_set(entry: &Value, lists: &HashMap<String, Value>, authentic: &impl Fn(&Value) -> Result<(), String>) -> Result<bool, String> {
    let known = entry["type"] == "BitstringStatusListEntry"
        && entry["statusPurpose"] == "revocation"
        && entry.get("statusSize").is_none_or(|s| s == 1);
    if !known {
        return Err("it uses a kind of status this page doesn't know".into());
    }
    let index = entry["statusListIndex"].as_str().filter(|i| i.bytes().all(|b| b.is_ascii_digit())).and_then(|i| i.parse().ok());
    let index: usize = index.ok_or("its place in the status list can't be read")?;
    let url = entry["statusListCredential"].as_str().unwrap_or_default();
    let list = lists.get(url).ok_or("its status list isn't from a source this page trusts, or didn't answer")?;

    authentic(list)?;
    let subject = &list["credentialSubject"];
    let is_list = list["type"].as_array().is_some_and(|t| t.iter().any(|t| t == "BitstringStatusListCredential"));
    if !is_list || list["id"] != url || subject["type"] != "BitstringStatusList" || subject["statusPurpose"] != entry["statusPurpose"] {
        return Err("what its address gave isn't the status list it names".into());
    }
    let now = Utc::now();
    let begun = list.get("validFrom").is_none_or(|t| t.as_str().and_then(time).is_some_and(|t| t <= now + Duration::minutes(5)));
    let current = list.get("validUntil").is_none_or(|t| t.as_str().and_then(time).is_some_and(|t| t >= now));
    if !begun || !current {
        return Err("the status list is out of date".into());
    }
    status_bit(subject["encodedList"].as_str().unwrap_or_default(), index).map_err(|e| format!("the status list can't be read: {e}"))
}

/// Signed by the `did:key` the list names as its issuer (`eddsa-jcs-2022`).
pub fn signed_by_did_key(list: &Value) -> Result<(), String> {
    let issuer = list["issuer"].as_str().filter(|i| i.starts_with("did:key:"));
    let proofs = verify_proofs(list).unwrap_or_default();
    match issuer {
        Some(issuer) if proofs.iter().any(|p| p.valid && did_of_vm(&p.verification_method) == issuer) => Ok(()),
        _ => Err("the status list isn't signed by its publisher".into()),
    }
}

/// What the fields of a revocation date mean. It is part of this program, so nobody can give them another meaning.
const DATE: (&str, &str) = ("https://cawg.io/delegation/revocation-date/v3", include_str!("revocation-date-v3.jsonld"));

/// Signed by a key in the DID document of `issuer` (`ecdsa-rdfc-2019`, as Utopia's offices sign theirs).
pub fn signed_by_document(list: &Value, issuer: &str, document: &Value) -> Result<(), String> {
    signed_in_context(list, issuer, document, &[])
}

/// The same for the date on which a card's issuer revoked it.
pub fn date_signed_by_document(date: &Value, issuer: &str, document: &Value) -> Result<(), String> {
    signed_in_context(date, issuer, document, &[DATE])
}

fn signed_in_context(list: &Value, issuer: &str, document: &Value, contexts: &[(&str, &str)]) -> Result<(), String> {
    let refused = || "the status list isn't signed by the card's issuer".to_string();
    let proof = &list["proof"];
    let method = proof["verificationMethod"].as_str().unwrap_or_default();
    let listed = |relation: &str, found: &dyn Fn(&Value) -> bool| document[relation].as_array().is_some_and(|m| m.iter().any(found));
    // Only the contexts that say what this document is: another could give its fields another meaning.
    let expected: Vec<&str> = std::iter::once("https://www.w3.org/ns/credentials/v2").chain(contexts.iter().map(|(url, _)| *url)).collect();
    let plain = list["@context"] == json!(expected);
    let right = plain
        && list["issuer"] == issuer
        && document["id"] == issuer
        && did_of_vm(method) == issuer
        && proof["cryptosuite"] == "ecdsa-rdfc-2019"
        && proof["proofPurpose"] == "assertionMethod"
        && listed("assertionMethod", &|m| m == method);
    let key = document["verificationMethod"].as_array().into_iter().flatten().find(|m| m["id"] == method);
    let key = key.and_then(|k| k["publicKeyMultibase"].as_str()).filter(|_| right).ok_or_else(refused)?;

    let check = || -> Option<bool> {
        let key: AnyMethod = convert(&json!({ "id": method, "type": "Multikey", "controller": issuer, "publicKeyMultibase": key }))?;
        let keys = HashMap::from([(iref::IriBuf::new(method.to_string()).ok()?, key)]);
        let credential: AnyDataIntegrity = convert(list)?;
        let more = contexts.iter().map(|(url, context)| (url.to_string(), context.to_string())).collect();
        let loader = ContextLoader::empty().with_static_loader().with_context_map_from(more).ok()?;
        let parameters = VerificationParameters::from_resolver(&keys)
            .with_json_ld_loader(loader)
            .with_date_time(Utc::now());
        Some(matches!(futures_executor::block_on(credential.verify(parameters)), Ok(Ok(()))))
    };
    check().filter(|valid| *valid).map(|_| ()).ok_or_else(refused)
}

fn convert<T: DeserializeOwned>(value: &Value) -> Option<T> {
    use json_syntax::Parse;
    json_syntax::from_value(json_syntax::Value::parse_str(&value.to_string()).ok()?.0).ok()
}
