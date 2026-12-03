//! Test credentials: Viso's flows run against a throwaway PoH issuer, so
//! tests here and in the contract crates can enrol editors. Never in
//! production builds (feature `fixtures`).

use std::sync::OnceLock;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use blind_rsa_signatures::{BlindedMessage, KeyPair, Options};
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use viso_core::poh::{blind_request, encode_reply_token, finalize_attestation, PohIssuer};

use crate::{hex, Badge, Cert, Credential};

/// Viso's sign-in proof: `persona` delegates `app_key` for `app_path`.
pub fn cert(persona: &SigningKey, app_key: &SigningKey, app_path: &str) -> Cert {
    let base = format!("http://127.0.0.1:7509{app_path}");
    let challenge = format!("wd1.{}.n1", hex(app_key.verifying_key().as_bytes()));
    let msg =
        whoiam_delegation::connect_message(persona.verifying_key().as_bytes(), &base, &challenge, 7);
    Cert { base, challenge, ts: 7, sig: hex(&persona.sign(&msg).to_bytes()) }
}

/// A throwaway issuer for `provider` (2048-bit RSA: slow, so tests share one).
pub fn issuer(key_id: &'static str, provider: &'static str) -> (PohIssuer<'static>, KeyPair) {
    let kp = KeyPair::generate(&mut OsRng, 2048).unwrap();
    let spki: &'static [u8] = Box::leak(kp.pk.to_der().unwrap().into_boxed_slice());
    (PohIssuer { key_id, provider, tier: "age1y", epoch: "2026", spki_der: spki }, kp)
}

/// Runs Viso's blind-signing flow: the `poh:<provider>` slot for `persona`.
pub fn slot(iss: &PohIssuer<'_>, kp: &KeyPair, persona: &[u8; 32]) -> Vec<u8> {
    let (blinded, pending) = blind_request(&mut OsRng, iss, persona).unwrap();
    let blinded = URL_SAFE_NO_PAD.decode(blinded).unwrap();
    let sig = kp.sk.blind_sign(&mut OsRng, BlindedMessage(blinded), &Options::default()).unwrap();
    let token = encode_reply_token(iss.key_id, &sig.0).unwrap();
    finalize_attestation(&token, &pending, &[*iss]).unwrap()
}

/// One GitHub issuer shared by every test in the process.
pub fn github() -> &'static (PohIssuer<'static>, KeyPair) {
    static G: OnceLock<(PohIssuer<'static>, KeyPair)> = OnceLock::new();
    G.get_or_init(|| issuer("github:age1y:2026", "github"))
}

/// The issuer list that admits [`credential`]s.
pub fn issuers() -> &'static [PohIssuer<'static>] {
    std::slice::from_ref(&github().0)
}

/// A full credential: `persona` signed in with `app_key` and holds a
/// GitHub badge from [`github`].
pub fn credential(persona: &SigningKey, app_key: &SigningKey, app_path: &str) -> Credential {
    let pk = persona.verifying_key().to_bytes();
    let (iss, kp) = github();
    Credential { persona: pk, cert: cert(persona, app_key, app_path), badge: Badge::Poh(slot(iss, kp, &pk)) }
}

/// An issuer from a stored secret key (DER), e.g. the fake node's.
pub fn issuer_from_der(
    key_id: &'static str,
    provider: &'static str,
    secret_der: &[u8],
) -> Result<(PohIssuer<'static>, KeyPair), String> {
    let sk = blind_rsa_signatures::SecretKey::from_der(secret_der).map_err(|e| e.to_string())?;
    let pk = sk.public_key().map_err(|e| e.to_string())?;
    let spki: &'static [u8] = Box::leak(pk.to_der().map_err(|e| e.to_string())?.into_boxed_slice());
    Ok((PohIssuer { key_id, provider, tier: "fake", epoch: "seed", spki_der: spki }, KeyPair { pk, sk }))
}

/// Viso's connect proof signed at a chosen time (the fake node's sign-in).
pub fn cert_at(persona: &SigningKey, app_key: &SigningKey, base: &str, ts: u64) -> Cert {
    let challenge = format!("wd1.{}.fake", hex(app_key.verifying_key().as_bytes()));
    let msg = whoiam_delegation::connect_message(persona.verifying_key().as_bytes(), base, &challenge, ts);
    Cert { base: base.into(), challenge, ts, sig: hex(&persona.sign(&msg).to_bytes()) }
}
