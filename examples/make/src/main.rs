//! Makes the consent and registry examples: `cargo run` in this folder.
//!
//! The people are invented and their keys are fixed seeds, so nothing here identifies anyone. Needs
//! ../c2pa-rs-utopia-verifier, ../consent-a-tron and ../public-testfiles beside this repository.

use std::{fs, io::Cursor, path::PathBuf};

use anyhow::Result;
use c2pa::{
    identity::{
        builder::{IdentityAssertionBuilder, IdentityAssertionSigner},
        x509::X509CredentialHolder,
        TrustRegistryClaim,
    },
    Builder, BuilderIntent, Context, DigitalSourceType, SigningAlg,
};
use c2pa_raw_crypto::signer_from_private_key;
use cawg_consent_test::{
    add_proof, add_proof_as, build_credential, build_status_list,
    contract::{Consent, Contract, Party},
    verify_proofs,
    did_key, hard_binding_sha256, CredentialParams, Industry, StatusEntry, GUILD_SCHEMA_ID,
    identity::{card_identity, x509_identity},
    pem_chain_to_der,
};
use ed25519_dalek::{pkcs8::EncodePrivateKey, SigningKey};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256};
use serde_json::{json, Value};

const CONSENT_RECORD: &str = "https://consent-registry.example/m/8Qw3";
/// The example entry in the draft `cawg.registry` specification.
const FILM: &str = "https://film-registry.utopia-world.dev/f/7Kq3xZpQ2m";
/// The live example guild. The last place in its list is one it will not get to.
const GUILD: &str = "did:web:registry.cognitive-proof.com";
const GUILD_TYPE: &str = "ExampleGuildLikenessConsentCredential";
const GUILD_LIST: &str = "https://consent.cognitive-proof.com/status/1";
const GUILD_INDEX: usize = 131_071;
const PERFORMERS: &str = "performers-registry.utopia-world.dev";
const SENT: &str = "2026-12-01T10:00:00Z";
const SIGNED: &str = "2026-12-02T09:30:00Z";

fn beside(path: &str) -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../..")).join(path)
}

struct Person {
    key: SigningKey,
    chain_pem: String,
}

struct Ca(CertifiedIssuer<'static, KeyPair>);

impl Ca {
    fn new() -> Result<Self> {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, "Example CAWG Root");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        Ok(Self(CertifiedIssuer::self_signed(p, KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?)?))
    }

    fn person(&self, seed: u8, name: &str) -> Result<Person> {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, name);
        p.distinguished_name.push(DnType::OrganizationName, "Example CAWG CA");
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection];
        p.use_authority_key_identifier_extension = true;
        p.not_before = rcgen::date_time_ymd(2026, 1, 1);
        p.not_after = rcgen::date_time_ymd(2036, 1, 1);
        let key = SigningKey::from_bytes(&[seed; 32]);
        let cert = p.signed_by(&KeyPair::try_from(key.to_pkcs8_der()?.as_bytes())?, &self.0)?;
        Ok(Person { key, chain_pem: cert.pem() + &self.0.pem() })
    }
}

struct File<'a> {
    format: &'a str,
    asset: &'a [u8],
    assertions: Vec<(&'a str, Value)>,
    signer: &'a Person,
    role: &'a str,
    trust: Vec<TrustRegistryClaim>,
}

/// Signs the claim with c2pa-rs's test certificate, and the CAWG identity assertion with `signer`'s.
fn sign(file: File) -> Result<Vec<u8>> {
    let certs = beside("c2pa-rs-utopia-verifier/sdk/tests/fixtures/certs");
    let claim = signer_from_private_key(&fs::read(certs.join("es256.pem"))?, SigningAlg::Es256)?;
    let mut signer = IdentityAssertionSigner::new(claim, pem_chain_to_der(&fs::read_to_string(certs.join("es256.pub"))?)?);

    let key = file.signer.key.to_pkcs8_pem(Default::default())?;
    let holder = X509CredentialHolder::from_raw_signer(
        signer_from_private_key(key.as_bytes(), SigningAlg::Ed25519)?,
        pem_chain_to_der(&file.signer.chain_pem)?,
    );
    let mut identity = IdentityAssertionBuilder::for_credential_holder(holder);
    identity.add_referenced_assertions(&file.assertions.iter().map(|(label, _)| *label).collect::<Vec<_>>());
    identity.add_roles(&[file.role]);
    identity.add_trust_registry_claims(&file.trust);
    signer.add_identity_assertion(identity);

    let assertions: Vec<Value> = file.assertions.iter().map(|(label, data)| json!({ "label": label, "data": data })).collect();
    let mut builder = Builder::from_context(Context::new())
        .with_definition(json!({ "claim_generator_info": [{ "name": "Utopia Verifier examples" }], "assertions": assertions }))?;
    let has_manifest = c2pa::jumbf_io::load_jumbf_from_memory(file.format, file.asset).is_ok();
    builder.set_intent(if has_manifest { BuilderIntent::Edit } else { BuilderIntent::Create(DigitalSourceType::DigitalCapture) });
    let mut out = Cursor::new(Vec::new());
    builder.sign(&signer, file.format, &mut Cursor::new(file.asset), &mut out)?;
    Ok(out.into_inner())
}

fn main() -> Result<()> {
    let consent_repo = beside("consent-a-tron");
    let photo = fs::read(consent_repo.join("fixtures/sample.jpg"))?;
    let video = fs::read(beside("public-testfiles/2.4/video/good/mp4/cogproof-20261029-C.mp4"))?;
    let out = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../media"));
    let ca = Ca::new()?;
    let sender = ca.person(1, "Sam Sender")?;
    let dana = ca.person(2, "Dana Receiver")?;
    let hash = hard_binding_sha256(&photo, "jpg")?;

    let ask = |contract: &str, party: Party, terms: Value| -> Result<Value> {
        let mut credential = Contract::load(&consent_repo, contract)?.credential(&Consent {
            sender_did: &did_key(&sender.key.verifying_key()),
            party,
            terms: terms.as_object().expect("an object"),
            asset_hash_b64: &hash,
            record_url: CONSENT_RECORD,
            valid_from: SENT,
        })?;
        add_proof(&mut credential, &sender.key, SENT)?;
        Ok(credential)
    };
    let write = |name: &str, bytes: Vec<u8>| fs::write(out.join(name), bytes);
    let registry = |url: &str| ("cawg.registry", json!({ "registries": [{ "url": url }] }));

    let proofs_hold = |credential: &Value| -> Result<()> {
        anyhow::ensure!(verify_proofs(credential)?.iter().all(|p| p.valid), "a consent signature does not verify");
        Ok(())
    };

    // Two people consent to be in a photo: one signs with a certificate, the other with an identity card.
    let mut with_certificate = ask("be-in-media", Party::Receiver("https://consent-registry.example/p/dana1"), json!({}))?;
    add_proof_as(&mut with_certificate, &dana.key, SIGNED, Some(x509_identity(&dana.chain_pem)?))?;
    let card: Value = serde_json::from_str(include_str!("../cards.json"))?;
    let card_key = SigningKey::from_bytes(&[card["holderSeed"].as_u64().expect("a seed") as u8; 32]);
    let mut with_card = ask("be-in-media", Party::Receiver("https://consent-registry.example/p/robin1"), json!({}))?;
    add_proof_as(&mut with_card, &card_key, SIGNED, Some(card_identity(&card["credential"])?))?;
    proofs_hold(&with_certificate)?;
    proofs_hold(&with_card)?;
    write("consent-people.jpg", sign(File {
        format: "image/jpeg",
        asset: &photo,
        assertions: vec![("cawg.consent", json!({ "credentials": [with_certificate, with_card] })), registry(CONSENT_RECORD)],
        signer: &sender,
        role: "cawg.creator",
        trust: vec![],
    })?)?;

    // The only rights holder licenses their own photo, with one signature.
    let license = ask("creative-commons", Party::Sender, json!({ "license": "CC-BY-4.0", "rightsHolders": "sole", "attribution": "Sam Sender" }))?;
    proofs_hold(&license)?;
    write("consent-license.jpg", sign(File {
        format: "image/jpeg",
        asset: &photo,
        assertions: vec![("cawg.consent", json!({ "credentials": [license] }))],
        signer: &sender,
        role: "cawg.creator",
        trust: vec![],
    })?)?;

    // Changed after it was signed: the license is now more generous than the one agreed to.
    let mut forged = license.clone();
    forged["credentialSubject"]["consent"]["license"] = json!("CC0-1.0");
    // A real consent, but for another photo.
    let other_photo = [&photo[..], b"another photo"].concat();
    for (name, asset, credential) in [("consent-altered.jpg", &photo, &forged), ("consent-other-photo.jpg", &other_photo, &license)] {
        write(name, sign(File {
            format: "image/jpeg",
            asset,
            assertions: vec![("cawg.consent", json!({ "credentials": [credential] }))],
            signer: &sender,
            role: "cawg.creator",
            trust: vec![],
        })?)?;
    }

    // A performer's consent under a guild's rules, with a place in the guild's status list. The performer signs the file.
    // Nobody named Sam is on the guild's trust registry, so the live one says that they may not ask for this.
    let performer = did_key(&dana.key.verifying_key());
    let mut guild_consent = build_credential(&CredentialParams {
        issuer_did: &did_key(&sender.key.verifying_key()),
        subject_id: &performer,
        asset_hash_b64: &hash,
        consent_domain: "identity",
        consent: Some(json!({
            "aspects": ["image", "likeness"], "permittedUses": ["editorial"], "aiTraining": "notAllowed", "digitalReplica": "notAllowed", "territory": "WORLD"
        })),
        industry: Some(Industry { credential_type: GUILD_TYPE, schema_id: GUILD_SCHEMA_ID, governance_framework: GUILD, trust_registry: "https://registry.cognitive-proof.com" }),
        status: Some(StatusEntry { list_url: GUILD_LIST, index: GUILD_INDEX }),
        agreement: &json!({ "note": "An invented agreement" }),
        salt: &[3; 32],
        valid_from: SENT,
        valid_until: None,
    })?;
    add_proof(&mut guild_consent, &sender.key, SENT)?;
    add_proof(&mut guild_consent, &dana.key, SIGNED)?;
    proofs_hold(&guild_consent)?;
    write("consent-guild.jpg", sign(File {
        format: "image/jpeg",
        asset: &photo,
        assertions: vec![("cawg.consent", json!({ "credentials": [guild_consent] }))],
        signer: &dana,
        role: "cawg.contributor",
        trust: vec![],
    })?)?;
    let publisher = SigningKey::from_bytes(&[10; 32]);
    let guild_list = |revoked: &[usize]| -> Result<Value> {
        let mut list = build_status_list(GUILD_LIST, &did_key(&publisher.verifying_key()), revoked)?;
        list["validFrom"] = json!(SENT);
        add_proof(&mut list, &publisher, SENT)?;
        Ok(list)
    };
    let guild = json!({
        "authority": GUILD,
        "type": GUILD_TYPE,
        "issuer": did_key(&sender.key.verifying_key()),
        "validFrom": SENT,
        "publisher": did_key(&publisher.verifying_key()),
        "listUrl": GUILD_LIST,
        "good": guild_list(&[GUILD_INDEX - 1])?,
        "revoked": guild_list(&[GUILD_INDEX])?,
    });

    // For the tests: what the page would have to trust, and what the registry would say, for these to be confirmed.
    let registry_key = SigningKey::from_bytes(&[9; 32]);
    let record = |second: &str| -> Result<Value> {
        let mut record = json!({
            "id": CONSENT_RECORD,
            "type": "ConsentRecord",
            "assetBinding": { "bindingType": "c2pa.hash.data", "alg": "sha256", "hash": hash },
            "consents": [
                { "credential": with_certificate["id"], "status": "active", "since": SIGNED },
                { "credential": with_card["id"], "status": second, "since": SIGNED },
            ],
            "asOf": "2026-12-03T00:00:00Z",
        });
        add_proof(&mut record, &registry_key, "2026-12-03T00:00:00Z")?;
        Ok(record)
    };
    fs::write(
        beside("utopia-verifier/src/fixtures/consent-trust.json"),
        serde_json::to_string_pretty(&json!({
            "cawgTrustPem": ca.0.pem(),
            "cardIssuer": card["issuer"],
            "cardList": { "url": card["listUrl"], "good": card["good"], "revoked": card["revoked"], "outOfDate": card["outOfDate"] },
            "guild": guild,
            "recordUrl": CONSENT_RECORD,
            "registryKey": did_key(&registry_key.verifying_key()),
            "active": record("active")?,
            "withdrawn": record("withdrawn")?,
        }))?,
    )?;

    write("registry-film.mp4", sign(File {
        format: "video/mp4",
        asset: &video,
        assertions: vec![registry(FILM)],
        signer: &sender,
        role: "cawg.creator",
        trust: vec![],
    })?)?;

    // What the live Utopia Performers Registry says yes and no to.
    for (file, name, entity, resource) in [
        ("trust-registry-authorized.jpg", "AUTRA (example)", "did:web:autra.utopia-world.dev", "https://autra.utopia-world.dev/credentials/AUTRAMembership/v1".to_string()),
        ("trust-registry-refused.jpg", "Unlisted Studio (example)", "did:web:studio.example", format!("https://{PERFORMERS}/credentials/LikenessConsent/v1")),
    ] {
        write(file, sign(File {
            format: "image/jpeg",
            asset: &photo,
            assertions: vec![],
            signer: &ca.person(3, name)?,
            role: "cawg.publisher",
            trust: vec![TrustRegistryClaim {
                trqp_authorization_uri: format!("https://{PERFORMERS}/authorization"),
                entity_id: entity.into(),
                authority_id: format!("did:web:{PERFORMERS}"),
                action: "issue".into(),
                resource,
                context: None,
            }],
        })?)?;
    }
    Ok(())
}
