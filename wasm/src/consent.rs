//! Checks the consents in a file's active manifest. The cryptography, certificates and identity cards are
//! consent-a-tron's; its `verify_asset` reads schemas and keys from disk, which a browser doesn't have, so the
//! order of the checks is repeated here, with a third result for what can't be confirmed.

use std::collections::HashMap;

use cawg_consent_test::{
    did_of_vm,
    identity::{check_signer, CardIssuer, Signer},
    pem_chain_to_der, resolve_did_key, signer_cert,
    verify::industry_type,
    verify_proofs, ProofResult, SignerCert, CONSENT_LABEL,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::status::{revoked, signed_by_did_key, signed_by_document, time};

/// What a consent is checked against. All of it comes from the page, none from the file.
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Trust {
    pub cawg_trust_pem: String,
    pub card_issuers: Vec<TrustedCards>,
    /// Records from registries the page trusts, by the URL the consents name.
    pub records: HashMap<String, Record>,
    /// Status lists from places the page trusts, by the URL the credentials name.
    pub status_lists: HashMap<String, Value>,
    /// What the trust registries of governance frameworks the page trusts answered.
    pub answers: Vec<Answer>,
}

/// A TRQP answer: may `entity` do `action` for credentials of type `resource`, under `authority`?
#[derive(Deserialize)]
pub struct Answer {
    entity: String,
    authority: String,
    action: String,
    resource: String,
    /// The moment asked about, if not now.
    time: Option<String>,
    authorized: bool,
}

impl Trust {
    /// `None` if the registry wasn't asked, or didn't answer.
    fn authorized(&self, entity: &str, action: &str, credential: &Value, time: Option<&str>) -> Option<bool> {
        let authority = credential["governanceFramework"]["id"].as_str()?;
        let resource = industry_type(credential);
        self.answers
            .iter()
            .find(|a| {
                a.entity == entity && a.authority == authority && a.action == action && a.resource == resource && a.time.as_deref() == time
            })
            .map(|a| a.authorized)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedCards {
    did_document: Value,
    contexts: HashMap<String, Value>,
}

#[derive(Deserialize)]
pub struct Record {
    record: Value,
    /// The registry's keys, as `did:key`.
    keys: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Ok,
    /// Could not be confirmed.
    Warning,
    Bad,
    Withdrawn,
}

#[derive(Serialize)]
pub struct Check {
    pub outcome: Outcome,
    pub text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentCheck {
    /// Where the credential is: the assertion, and its place in it.
    pub label: String,
    pub index: usize,
    pub status: &'static str,
    /// Confirmed by someone the page trusts.
    pub signer: Option<String>,
    /// What an unconfirmed certificate says.
    pub claimed_signer: Option<String>,
    pub vouched_by: Option<String>,
    pub checks: Vec<Check>,
}

/// A `cawg.identity` assertion that covers the consents.
struct Identity {
    cert: SignerCert,
    chain: Vec<Vec<u8>>,
    trusted: bool,
}

struct Findings {
    checks: Vec<Check>,
    signer: Option<Signer>,
    claimed: Option<String>,
}

impl Findings {
    fn add(&mut self, outcome: Outcome, text: impl Into<String>) {
        self.checks.push(Check { outcome, text: text.into() });
    }
    fn ok(&mut self, text: impl Into<String>) {
        self.add(Outcome::Ok, text)
    }
    fn unsure(&mut self, text: impl Into<String>) {
        self.add(Outcome::Warning, text)
    }
    fn bad(&mut self, text: impl Into<String>) {
        self.add(Outcome::Bad, text)
    }
}

/// `summary` and `detailed` are the reader's two reports on the file.
pub fn check(summary: &Value, detailed: &Value, trust: &Trust) -> Vec<ConsentCheck> {
    let active = detailed["active_manifest"].as_str().unwrap_or_default();
    let store = &detailed["manifests"][active]["assertion_store"];
    let results = &summary["validation_results"]["activeManifest"];
    let mut out = Vec::new();
    for (label, assertion) in store.as_object().into_iter().flatten().filter(|(label, _)| is_label(label, CONSENT_LABEL)) {
        let identities = identities(store, label, results);
        for (index, credential) in assertion["credentials"].as_array().into_iter().flatten().enumerate() {
            let mut found = Findings { checks: vec![], signer: None, claimed: None };
            check_file(store, results, credential, &mut found);
            check_people(credential, &identities, trust, &mut found);
            check_standing(credential, trust, &mut found);
            let any = |outcome| found.checks.iter().any(|c| c.outcome == outcome);
            out.push(ConsentCheck {
                label: label.clone(),
                index,
                status: if any(Outcome::Bad) {
                    "invalid"
                } else if any(Outcome::Withdrawn) {
                    "withdrawn"
                } else if any(Outcome::Warning) {
                    "unconfirmed"
                } else {
                    "valid"
                },
                vouched_by: found.signer.as_ref().map(|s| s.vouched_by.clone()),
                claimed_signer: found.claimed,
                signer: found.signer.map(|s| s.name),
                checks: found.checks,
            });
        }
    }
    out
}

fn is_label(label: &str, base: &str) -> bool {
    label == base || label.strip_prefix(base).and_then(|r| r.strip_prefix("__")).is_some_and(|n| n.parse::<u32>().is_ok())
}

/// Is the consent for this content, and is the content as signed?
fn check_file(store: &Value, results: &Value, credential: &Value, found: &mut Findings) {
    let binding = &credential["credentialSubject"]["assetBinding"];
    let kind = binding["bindingType"].as_str().unwrap_or_default();
    let hard = &store[kind];
    let same = kind.starts_with("c2pa.hash.")
        && hard["alg"] == binding["alg"]
        && !b64(&hard["hash"]).is_empty()
        && b64(&hard["hash"]) == b64(&binding["hash"]);
    if !same {
        return found.bad("It was given for other content than this file");
    }
    let has = |kind: &str, test: &dyn Fn(&str) -> bool| {
        results[kind].as_array().into_iter().flatten().any(|s| s["code"].as_str().is_some_and(test))
    };
    let intact = has("success", &|c| c == "claimSignature.validated")
        && has("success", &|c| c.starts_with("assertion.") && c.ends_with("Hash.match"))
        && !has("failure", &|c| c.ends_with(".mismatch") || c.ends_with(".missing"));
    if intact {
        found.ok("It was given for this file");
    } else {
        found.bad("The file is not as it was when it was signed");
    }
}

/// Who signed: the one who asked, and the one who consents.
fn check_people(credential: &Value, identities: &[Identity], trust: &Trust, found: &mut Findings) {
    let issuer = credential["issuer"].as_str().unwrap_or_default();
    let subject = credential["credentialSubject"]["id"].as_str().unwrap_or_default();
    let proofs = verify_proofs(credential).unwrap_or_default();
    if proofs.is_empty() || proofs.iter().any(|p| !p.valid) {
        return found.bad("A signature on it doesn't verify: it was changed, or never signed");
    }
    if !proofs.iter().any(|p| did_of_vm(&p.verification_method) == issuer) {
        return found.bad("Whoever asked for it didn't sign it");
    }
    let issuer_key = resolve_did_key(issuer).ok().map(|k| k.to_bytes());
    let sender = identities.iter().find(|i| Some(i.cert.ed25519_key) == issuer_key);
    let others: Vec<&ProofResult> = proofs.iter().filter(|p| did_of_vm(&p.verification_method) != issuer).collect();

    // Someone licensing their own work: they signed the file as well.
    if subject == issuer && others.is_empty() {
        found.ok("Its signature is valid");
        return match sender {
            Some(identity) => by_file_signer(identity, &proofs[0], trust, found),
            None => found.bad("Whoever signed it didn't sign the file"),
        };
    }
    let [proof] = others.as_slice() else {
        return found.bad(if others.is_empty() {
            "The person it is about didn't sign it"
        } else {
            "More than one other person signed it, so whose consent it is isn't clear"
        });
    };
    found.ok("Its signatures are valid");

    let Some(identity) = &proof.signer_identity else {
        // The older form: the person who consents signs the file.
        let key = resolve_did_key(&proof.verification_method).ok().map(|k| k.to_bytes());
        let signed_file = identities.iter().find(|i| Some(i.cert.ed25519_key) == key);
        return match signed_file {
            Some(i) if is_subject(subject, proof, &i.cert.emails) => by_file_signer(i, proof, trust, found),
            _ => found.bad("Nothing in the file says who signed it"),
        };
    };
    match sender {
        Some(i) if i.trusted => found.ok("The person who asked for it signed the file"),
        Some(_) => found.unsure("The person who asked for it signed the file, with a certificate this page doesn't trust"),
        None => return found.bad("The person who asked for it didn't sign the file"),
    }
    // The date is the signer's word, but it can't be before they were asked, or in the future.
    let asked = credential["validFrom"].as_str().unwrap_or_default();
    let plausible = matches!((time(asked), time(&proof.created)), (Some(asked), Some(signed)) if asked <= signed && signed <= Utc::now() + Duration::minutes(5));
    if !plausible {
        return found.bad(format!("The date of its signature, {}, can't be right", proof.created));
    }
    let issuers: Vec<CardIssuer> =
        trust.card_issuers.iter().map(|i| CardIssuer { did_document: i.did_document.clone(), contexts: i.contexts.clone() }).collect();
    match check_any(identity, proof, &trust.cawg_trust_pem, &issuers) {
        Ok(signer) if is_subject(subject, proof, &signer.emails) => {
            named(signer, found);
            check_card_status(&identity["credential"], trust, found);
        }
        Ok(signer) => found.bad(format!("{} signed it, who isn't the person it is about", signer.name)),
        Err(e) => {
            unconfirmed(identity, proof, &e.to_string(), found);
        }
    }
}

fn named(signer: Signer, found: &mut Findings) {
    // A card has a status list, which is looked at next. A certificate's revocation isn't checked.
    let unchecked = if signer.kind == "x509" { ". Whether their certificate was revoked wasn't checked" } else { "" };
    found.ok(format!("{} signed it, according to {}{unchecked}", signer.name, signer.vouched_by));
    found.signer = Some(signer);
}

/// A list says what is so now, not since when. So a card revoked today may have been good when its holder signed.
fn check_card_status(card: &Value, trust: &Trust, found: &mut Findings) {
    if card.is_null() {
        return;
    }
    let issuer = card["issuer"].as_str().unwrap_or_default();
    let document = trust.card_issuers.iter().map(|i| &i.did_document).find(|d| d["id"] == issuer).unwrap_or(&Value::Null);
    match revoked(card, &trust.status_lists, |list| signed_by_document(list, issuer, document)) {
        Ok(false) => found.ok("Their identity card isn't revoked"),
        Ok(true) => found.unsure("Their identity card has been revoked. Its status list doesn't say if that was before they signed"),
        Err(e) => found.unsure(format!("Whether their identity card was revoked can't be confirmed: {e}")),
    }
}

fn x509(chain: &[Vec<u8>]) -> Value {
    use base64::{engine::general_purpose::STANDARD, Engine};
    serde_json::json!({ "type": "x509", "x5c": chain.iter().map(|der| STANDARD.encode(der)).collect::<Vec<_>>() })
}

/// The one who consents signed the file's `cawg.identity` assertion.
fn by_file_signer(identity: &Identity, proof: &ProofResult, trust: &Trust, found: &mut Findings) {
    let chain = x509(&identity.chain);
    match check_any(&chain, proof, &trust.cawg_trust_pem, &[]) {
        Ok(signer) if identity.trusted => named(signer, found),
        Ok(_) => found.unsure("Who signed it can't be confirmed: their signature on the file isn't trusted"),
        Err(e) => {
            unconfirmed(&chain, proof, &e.to_string(), found);
        }
    }
}

/// `check_signer` takes one root. The page trusts several.
fn check_any(identity: &Value, proof: &ProofResult, roots: &str, issuers: &[CardIssuer]) -> Result<Signer, String> {
    const END: &str = "-----END CERTIFICATE-----";
    let mut reason = "this page trusts no authority".to_string();
    for root in roots.split_inclusive(END).filter(|pem| pem.contains(END)) {
        match check_signer(identity, &proof.verification_method, &proof.created, root, issuers) {
            Ok(signer) => return Ok(signer),
            Err(e) => reason = e.to_string(),
        }
    }
    // With several roots, the last one's complaint may be that it isn't the right one. The certificate's own root is.
    match claimed_signer(identity, proof) {
        Some(Err(e)) => Err(e),
        _ => Err(reason),
    }
}

fn unconfirmed(identity: &Value, proof: &ProofResult, reason: &str, found: &mut Findings) {
    found.claimed = claimed_name(identity, proof);
    // Then only the root is at fault, whatever was noticed about it first.
    let reason = if found.claimed.is_some() { "their certificate isn't from an authority this page trusts" } else { reason };
    found.unsure(format!("Who signed it can't be confirmed: {reason}"));
}

/// The name on a certificate that is in order but for its root.
fn claimed_name(identity: &Value, proof: &ProofResult) -> Option<String> {
    claimed_signer(identity, proof)?.ok().map(|s| s.name)
}

/// Checks a certificate against the root it came with, if it did.
fn claimed_signer(identity: &Value, proof: &ProofResult) -> Option<Result<Signer, String>> {
    let chain = identity["x5c"].as_array().filter(|chain| chain.len() > 1)?;
    let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", chain.last()?.as_str()?);
    Some(check_signer(identity, &proof.verification_method, &proof.created, &pem, &[]).map_err(|e| e.to_string()))
}

/// An opaque registry address says nothing about who the person is.
fn is_subject(subject: &str, proof: &ProofResult, emails: &[String]) -> bool {
    match subject.strip_prefix("mailto:") {
        Some(email) => emails.iter().any(|e| e.eq_ignore_ascii_case(email)),
        None if subject.starts_with("did:") => did_of_vm(&proof.verification_method) == subject,
        None => subject.starts_with("https://"),
    }
}

/// Does the consent still hold?
fn check_standing(credential: &Value, trust: &Trust, found: &mut Findings) {
    if let Some(until) = credential["validUntil"].as_str() {
        match time(until) {
            Some(end) if end >= Utc::now() => {}
            Some(_) => found.bad(format!("It ended on {until}")),
            None => found.bad(format!("Its end date, {until}, can't be read")),
        }
    }
    if credential.get("governanceFramework").is_some() {
        let issuer = credential["issuer"].as_str().unwrap_or_default();
        match trust.authorized(issuer, "issue", credential, credential["validFrom"].as_str()) {
            Some(true) => found.ok("Whoever asked for it was allowed to, according to the trust registry"),
            Some(false) => found.bad("Whoever asked for it wasn't allowed to, according to the trust registry"),
            None => found
                .unsure("Whether whoever asked for it was allowed to can't be confirmed: no answer from a trust registry this page trusts"),
        }
    }
    let subject = &credential["credentialSubject"];
    if credential.get("credentialStatus").is_some() {
        // Anyone can sign a list. The framework's trust registry says who may publish this one.
        let authentic = |list: &Value| {
            signed_by_did_key(list)?;
            match trust.authorized(list["issuer"].as_str().unwrap_or_default(), "publish-status", credential, None) {
                Some(true) => Ok(()),
                Some(false) => Err("the trust registry doesn't let its publisher publish it".to_string()),
                None => Err("no trust registry this page trusts says who may publish it".to_string()),
            }
        };
        match revoked(credential, &trust.status_lists, authentic) {
            Ok(false) => found.ok("It hasn't been withdrawn, according to its status list"),
            Ok(true) => found.add(Outcome::Withdrawn, "It was withdrawn, according to its status list"),
            Err(e) => found.unsure(format!("Whether it was withdrawn can't be confirmed: {e}")),
        }
    }
    let Some(url) = subject["consentRecord"]["id"].as_str() else {
        if credential.get("credentialStatus").is_none() {
            found.ok("It can't be withdrawn");
        }
        return;
    };
    let Some(Record { record, keys }) = trust.records.get(url) else {
        return found.unsure("Whether it was withdrawn can't be confirmed: no record from a registry this page trusts");
    };
    let signed =
        verify_proofs(record).unwrap_or_default().iter().any(|p| p.valid && keys.iter().any(|k| k == did_of_vm(&p.verification_method)));
    if !signed || record["id"] != url || record["assetBinding"]["hash"] != subject["assetBinding"]["hash"] {
        return found
            .unsure("Whether it was withdrawn can't be confirmed: the registry's record isn't signed by it, or is for another file");
    }
    let entry =
        record["consents"].as_array().into_iter().flatten().find(|c| c["credential"].is_string() && c["credential"] == credential["id"]);
    let as_of = record["asOf"].as_str().unwrap_or_default();
    match entry.and_then(|e| e["status"].as_str()) {
        Some("active") => found.ok(format!("It still stands, according to the registry on {as_of}")),
        Some("withdrawn") => found.add(
            Outcome::Withdrawn,
            format!(
                "It was withdrawn on {}, according to the registry",
                entry.and_then(|e| e["since"].as_str()).unwrap_or("an unknown date")
            ),
        ),
        _ => found.unsure("Whether it was withdrawn can't be confirmed: the registry's record doesn't mention it"),
    }
}

fn identities(store: &Value, consent_label: &str, results: &Value) -> Vec<Identity> {
    let consent = format!("self#jumbf=c2pa.assertions/{consent_label}");
    let mut out = Vec::new();
    for (label, assertion) in store.as_object().into_iter().flatten().filter(|(label, _)| is_label(label, "cawg.identity")) {
        let payload = match &assertion["signer_payload"] {
            Value::String(s) => serde_json::from_str(s).unwrap_or_default(),
            v => v.clone(),
        };
        if !payload["referenced_assertions"].as_array().into_iter().flatten().any(|a| a["url"] == consent.as_str()) {
            continue;
        }
        let suffix = format!("c2pa.assertions/{label}");
        let about = |kind: &str| {
            results[kind]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|s| s["url"].as_str().is_some_and(|u| u.ends_with(&suffix)))
                .filter_map(|s| s["code"].as_str())
                .collect::<Vec<_>>()
        };
        // Without a valid signature it says nothing about who signed.
        if !about("success").contains(&"cawg.x509.signature.validated") {
            continue;
        }
        let Some(chain) = cose_chain(&assertion["signature"]) else { continue };
        let Ok(cert) = signer_cert(&chain[0]) else { continue };
        out.push(Identity { cert, chain, trusted: about("failure").is_empty() });
    }
    out
}

/// The certificates in a COSE_Sign1's protected x5chain header (label 33), leaf first.
fn cose_chain(signature: &Value) -> Option<Vec<Vec<u8>>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ciborium::Value as Cbor;
    let value: Cbor = ciborium::from_reader(STANDARD.decode(b64(signature)).ok()?.as_slice()).ok()?;
    let parts = match value {
        Cbor::Tag(18, inner) => *inner,
        v => v,
    };
    let parts = parts.into_array().ok()?;
    let protected: Cbor = ciborium::from_reader(parts.first()?.as_bytes()?.as_slice()).ok()?;
    let headers = [protected, parts.get(1)?.clone()];
    let chain = headers.iter().filter_map(|h| h.as_map()).flatten().find(|(k, _)| k.as_integer() == Some(33.into()))?.1.clone();
    let chain: Vec<Vec<u8>> = match chain {
        Cbor::Bytes(b) => vec![b],
        Cbor::Array(a) => a.into_iter().map(|c| c.into_bytes().ok()).collect::<Option<_>>()?,
        _ => return None,
    };
    (!chain.is_empty()).then_some(chain)
}

/// Byte strings in the detailed report have the form `b64'<base64>'`.
fn b64(v: &Value) -> &str {
    let s = v.as_str().unwrap_or_default();
    s.strip_prefix("b64'").and_then(|s| s.strip_suffix('\'')).unwrap_or(s)
}

/// Fails early, so that a missing root doesn't look like an untrusted signer.
pub fn root_is_readable(pem: &str) -> bool {
    pem_chain_to_der(pem).is_ok()
}
