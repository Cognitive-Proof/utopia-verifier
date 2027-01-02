//! What only this program can tell about a card or certificate that names the person an agent signed for: whether signatures
//! hold, and what certificates and revocation lists say. What follows from it is decided in `src/person.ts`.

use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD, Engine};
use cawg_consent_test::{
    identity::{check_signer, CardIssuer},
    status_bit,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use x509_parser::prelude::*;

use crate::status::{dates_signed_by_document, signed_by_document};

#[derive(Deserialize)]
#[serde(tag = "about", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Question {
    /// Is the `ecdsa-sd-2023` proof by the issuer whose DID document this is?
    Card { card: Value, did_document: Value, contexts: HashMap<String, Value> },
    /// Is the status list signed by that issuer?
    StatusList { document: Value, did_document: Value },
    RevocationDates { document: Value, did_document: Value },
    StatusBit { encoded_list: String, index: usize },
    /// `chain` and `crls` are DER in base64, the leaf first. The answer is null if the chain can't be read.
    Certificates { chain: Vec<String>, roots: String, crls: Vec<String> },
}

pub fn answer(question: Question) -> Result<Value, String> {
    let id = |document: &Value| document["id"].as_str().unwrap_or_default().to_string();
    Ok(match question {
        Question::Card { card, did_document, contexts } => {
            // As of its first moment and for its own holder, so that only the proof decides
            let holder = card["credentialSubject"]["id"].as_str().unwrap_or_default();
            let from = card["validFrom"].as_str().unwrap_or_default();
            let identity = json!({ "type": "credential", "credential": card });
            json!(check_signer(&identity, holder, from, "", &[CardIssuer { did_document, contexts }]).is_ok())
        }
        Question::StatusList { document, did_document } => json!(signed_by_document(&document, &id(&did_document), &did_document).is_ok()),
        Question::RevocationDates { document, did_document } => {
            json!(dates_signed_by_document(&document, &id(&did_document), &did_document).is_ok())
        }
        Question::StatusBit { encoded_list, index } => json!(status_bit(&encoded_list, index).map_err(|e| e.to_string())?),
        Question::Certificates { chain, roots, crls } => json!(certificates(&chain, &roots, &crls).ok()),
    })
}

/// Times are in seconds since 1970.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Chain {
    /// The leaf's Ed25519 key, in base64.
    key: Option<String>,
    common_names: Vec<String>,
    empty_subject: bool,
    uris: Vec<String>,
    /// Each certificate is by the next one, which may issue it, and the leaf may sign documents.
    holds: bool,
    /// It leads to one of the roots.
    trusted: bool,
    authority: String,
    certificates: Vec<Certificate>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Certificate {
    not_before: i64,
    not_after: i64,
    /// A root the page trusts. Nobody can revoke it but the page.
    root: bool,
    crl: Option<Crl>,
}

/// The latest list by the certificate's issuer, and what it says of the certificate.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Crl {
    from: i64,
    until: Option<i64>,
    /// Not a delta, nor limited to some certificates or reasons.
    complete: bool,
    /// Since when it keeps certificates that have ended (`expiredCertsOnCRL`).
    keeps_from: Option<i64>,
    revoked: Option<Revoked>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Revoked {
    at: i64,
    compromised: bool,
    since: Option<i64>,
}

const DOCUMENT_SIGNING: &str = "1.3.6.1.5.5.7.3.36";
const ED25519: &str = "1.3.101.112";
const CRL_NUMBER: &str = "2.5.29.20";
const AUTHORITY_KEY: &str = "2.5.29.35";
const EXPIRED_CERTS_ON_CRL: &str = "2.5.29.60";
const REASON: &str = "2.5.29.21";
const INVALIDITY_DATE: &str = "2.5.29.24";

fn certificates(chain: &[String], roots: &str, crls: &[String]) -> Result<Chain, String> {
    if chain.is_empty() || chain.len() > 5 {
        return Err("expected 1 to 5 certificates".into());
    }
    let ders = chain.iter().map(|c| STANDARD.decode(c).map_err(|e| e.to_string())).collect::<Result<Vec<_>, _>>()?;
    let pems: Vec<Pem> = Pem::iter_from_buffer(roots.as_bytes()).filter_map(Result::ok).collect();
    let trusted_roots: Vec<X509Certificate> = pems.iter().filter_map(|p| whole(X509Certificate::from_der(&p.contents)).ok()).collect();
    let mut certs = ders.iter().map(|der| whole(X509Certificate::from_der(der))).collect::<Result<Vec<_>, _>>()?;

    let raw = |cert: &X509Certificate| (cert.tbs_certificate.as_ref().to_vec(), cert.signature_value.as_ref().to_vec());
    let mut trusted = trusted_roots.iter().any(|root| raw(root) == raw(certs.last().expect("not empty")));
    if !trusted {
        if let Some(root) = trusted_roots.iter().find(|root| issued(certs.last().expect("not empty"), root)) {
            certs.push(root.clone());
            trusted = true;
        }
    }

    let lists: Vec<Vec<u8>> = crls.iter().filter_map(|c| STANDARD.decode(c).ok()).collect();
    let lists: Vec<CertificateRevocationList> = lists.iter().filter_map(|der| whole(CertificateRevocationList::from_der(der)).ok()).collect();

    let links = certs.windows(2).enumerate().all(|(below, pair)| issued(&pair[0], &pair[1]) && may_issue(&pair[1], below));
    let leaf = &certs[0];
    let text = |name: &X509Name| name.iter_common_name().map(|c| c.as_str().unwrap_or_default().to_string()).collect::<Vec<_>>();
    let key = leaf.public_key();
    let is_ed25519 = key.algorithm.algorithm.to_id_string() == ED25519 && key.subject_public_key.data.len() == 32;
    let uris = match leaf.subject_alternative_name() {
        Ok(Some(san)) => san.value.general_names.iter().filter_map(|n| if let GeneralName::URI(u) = n { Some(u.to_string()) } else { None }).collect(),
        Ok(None) => vec![],
        Err(e) => return Err(e.to_string()),
    };
    let top = certs.last().expect("not empty").subject();
    let empty_subject = leaf.subject().iter().next().is_none();
    let found = Chain {
        key: is_ed25519.then(|| STANDARD.encode(&key.subject_public_key.data)),
        common_names: text(leaf.subject()),
        empty_subject,
        uris,
        holds: links && signs_documents(leaf),
        trusted,
        authority: text(top).into_iter().next().unwrap_or_else(|| top.to_string()),
        certificates: certs
            .iter()
            .enumerate()
            .map(|(i, cert)| Certificate {
                not_before: cert.validity().not_before.timestamp(),
                not_after: cert.validity().not_after.timestamp(),
                root: trusted && i + 1 == certs.len(),
                crl: certs.get(i + 1).and_then(|issuer| latest(cert, issuer, &lists)),
            })
            .collect(),
    };
    Ok(found)
}

fn whole<T, E: std::fmt::Display>(parsed: Result<(&[u8], T), E>) -> Result<T, String> {
    match parsed {
        Ok(([], value)) => Ok(value),
        Ok(_) => Err("trailing bytes".into()),
        Err(e) => Err(e.to_string()),
    }
}

fn issued(cert: &X509Certificate, issuer: &X509Certificate) -> bool {
    cert.issuer() == issuer.subject() && cert.verify_signature(Some(issuer.public_key())).is_ok()
}

/// `below` is how many intermediates are under it.
fn may_issue(issuer: &X509Certificate, below: usize) -> bool {
    let depth = matches!(issuer.basic_constraints(), Ok(Some(b)) if b.value.ca && b.value.path_len_constraint.is_none_or(|n| below as u64 <= u64::from(n)));
    depth && issuer.key_usage().is_ok_and(|u| u.is_none_or(|u| u.value.key_cert_sign()))
}

fn signs_documents(leaf: &X509Certificate) -> bool {
    let end = leaf.basic_constraints().is_ok_and(|b| b.is_none_or(|b| !b.value.ca));
    let signs = leaf.key_usage().is_ok_and(|u| u.is_none_or(|u| u.value.digital_signature()));
    let purpose = matches!(leaf.extended_key_usage(), Ok(Some(u)) if u.value.email_protection || u.value.other.iter().any(|o| o.to_id_string() == DOCUMENT_SIGNING));
    end && signs && purpose
}

fn latest(cert: &X509Certificate, issuer: &X509Certificate, lists: &[CertificateRevocationList]) -> Option<Crl> {
    let may_sign = issuer.key_usage().is_ok_and(|u| u.is_none_or(|u| u.value.crl_sign()));
    lists
        .iter()
        .filter(|list| may_sign && list.issuer() == issuer.subject() && list.verify_signature(issuer.public_key()).is_ok())
        .map(|list| read(list, cert))
        .max_by_key(|list| (list.complete, list.from))
}

fn read(list: &CertificateRevocationList, cert: &X509Certificate) -> Crl {
    // A delta (2.5.29.27) or a part (2.5.29.28) says nothing about a certificate that isn't on it. Nor does a list that
    // says something else this page has to understand
    let known = |e: &X509Extension, oids: &[&str]| !e.critical || oids.contains(&e.oid.to_id_string().as_str());
    let partial = |e: &X509Extension| ["2.5.29.27", "2.5.29.28"].contains(&e.oid.to_id_string().as_str());
    let mut complete = list.extensions().iter().all(|e| known(e, &[CRL_NUMBER, AUTHORITY_KEY, EXPIRED_CERTS_ON_CRL]) && !partial(e));
    let keeps_from = list
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == EXPIRED_CERTS_ON_CRL)
        .and_then(|e| whole(ASN1Time::from_der(e.value)).ok())
        .map(|t| t.timestamp());
    let mut revoked = None;
    for entry in list.iter_revoked_certificates() {
        complete &= entry.extensions().iter().all(|e| known(e, &[REASON, INVALIDITY_DATE]));
        if entry.raw_serial() == cert.raw_serial() {
            revoked = Some(Revoked {
                at: entry.revocation_date.timestamp(),
                compromised: entry.reason_code().is_some_and(|(_, reason)| reason == ReasonCode::KeyCompromise),
                since: entry.invalidity_date().map(|(_, since)| since.timestamp()),
            });
        }
    }
    Crl { from: list.last_update().timestamp(), until: list.next_update().map(|t| t.timestamp()), complete, keeps_from, revoked }
}
