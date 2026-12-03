//! Who may write: a Viso persona that signed in to an app (a `wd1.`
//! delegation certificate naming the app key that signs the writes) and
//! proves it is a person, with one of Viso's anonymous PoH badges
//! (`poh:github` or `poh:google` slot) or a Freenet ghostkey (`ghostkey` slot).
//! `docs/dapp-integration.md` §5–6 in github.com/scobru/viso.
//!
//! Everything is in the [`Credential`], so a contract checks it from the
//! write alone: no read of the persona's Viso contract, no clock.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
pub use viso_core::poh::{PohIssuer, POH_ISSUERS};
pub use whoiam_delegation::Cert;

#[cfg(any(test, feature = "fixtures"))]
pub mod fixtures;

/// PoH providers that admit an editor. A provider Viso adds later counts only
/// once it is listed here.
pub const POH_PROVIDERS: &[&str] = &["github", "google"];

/// What the app stores per signed-in persona and attaches to its writes.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Credential {
    pub persona: [u8; 32],
    /// Viso's connect proof over the challenge `wd1.<app key hex>.<nonce>`.
    pub cert: Cert,
    pub badge: Badge,
}

/// A personhood badge: the persona's Viso slot bytes, copied verbatim.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub enum Badge {
    /// A `poh:<provider>` slot: CBOR `PohAttestationV1`.
    Poh(#[serde(with = "serde_bytes")] Vec<u8>),
    /// The `ghostkey` slot: CBOR bundle from the ghostkeys delegate.
    Ghostkey(#[serde(with = "serde_bytes")] Vec<u8>),
}

/// A checked credential.
#[derive(Clone, PartialEq, Debug)]
pub struct Editor {
    pub persona: VerifyingKey,
    /// The key that signs this persona's writes in this app.
    pub app_key: VerifyingKey,
    pub proof: Proof,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Proof {
    /// `provider` is one of [`POH_PROVIDERS`].
    Poh { provider: String, key_id: String },
    /// `fingerprint`: ghostkeys' own; `info`: the notary's, e.g. `donation_amount:20`.
    Ghostkey { fingerprint: String, info: String },
}

impl Credential {
    /// Checks the credential for the app served at `app_path`
    /// (`/v1/contract/web/<id>/`) against Viso's pinned issuers and the
    /// Freenet ghostkey master key.
    pub fn check(&self, app_path: &str) -> Result<Editor, String> {
        self.check_with(app_path, POH_ISSUERS)
    }

    /// [`Credential::check`] with an explicit PoH issuer registry. Only
    /// issuers of a provider in [`POH_PROVIDERS`] admit anyone.
    pub fn check_with(&self, app_path: &str, issuers: &[PohIssuer<'_>]) -> Result<Editor, String> {
        let persona = VerifyingKey::from_bytes(&self.persona).map_err(|e| e.to_string())?;
        let app_key = whoiam_delegation::check(&hex(&self.persona), app_path, &self.cert)?;
        let proof = match &self.badge {
            Badge::Poh(slot) => {
                let b = viso_core::poh::verify_attestation_with(slot, &self.persona, issuers)?;
                if !POH_PROVIDERS.contains(&b.provider.as_str()) {
                    return Err(format!("{} badges do not admit editors", b.provider));
                }
                Proof::Poh { provider: b.provider, key_id: b.key_id }
            }
            Badge::Ghostkey(slot) => {
                let b = viso_core::ghostkey::verify_badge(slot, &self.persona)?;
                Proof::Ghostkey { fingerprint: b.fingerprint, info: b.info }
            }
        };
        Ok(Editor { persona, app_key, proof })
    }
}

/// The site owner's enrolment needs no badge: checks only that `cert` is
/// `owner`'s delegation for `app_path` and returns the app key it names.
pub fn owner_app_key(owner: &[u8; 32], app_path: &str, cert: &Cert) -> Result<VerifyingKey, String> {
    whoiam_delegation::check(&hex(owner), app_path, cert)
}

impl Editor {
    /// Checks the app key's signature on one write.
    pub fn verify_write(&self, msg: &[u8], sig: &Signature) -> Result<(), String> {
        self.app_key.verify(msg, sig).map_err(|_| "bad write signature".into())
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    use crate::fixtures::{cert as fx_cert, issuer, slot};

    const APP: &str = "/v1/contract/web/Wiki1/";

    fn cert(persona: &SigningKey, app_key: &SigningKey) -> Cert {
        fx_cert(persona, app_key, APP)
    }

    #[test]
    fn github_badge_admits_the_persona_only() {
        let (persona, app) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
        let pk = persona.verifying_key().to_bytes();
        let (iss, kp) = issuer("github:age1y:2026", "github");
        let badge = slot(&iss, &kp, &pk);
        let cred = Credential { persona: pk, cert: cert(&persona, &app), badge: Badge::Poh(badge.clone()) };

        let ed = cred.check_with(APP, &[iss]).unwrap();
        assert_eq!(ed.app_key, app.verifying_key());
        assert_eq!(ed.proof, Proof::Poh { provider: "github".into(), key_id: "github:age1y:2026".into() });
        ed.verify_write(b"edit", &app.sign(b"edit")).unwrap();
        assert!(ed.verify_write(b"edit", &persona.sign(b"edit")).is_err());

        // revoked issuer, another app, another persona's badge
        assert!(cred.check_with(APP, &[]).is_err());
        assert!(cred.check_with("/v1/contract/web/Other/", &[iss]).is_err());
        let other = SigningKey::generate(&mut OsRng);
        let stolen = Credential { persona: other.verifying_key().to_bytes(), cert: cert(&other, &app), badge: Badge::Poh(badge) };
        assert!(stolen.check_with(APP, &[iss]).is_err());
    }

    #[test]
    fn google_admits_unlisted_providers_do_not() {
        let (persona, app) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
        let pk = persona.verifying_key().to_bytes();
        let (google, kp) = issuer("google:verified:2026", "google");
        let cred = Credential { persona: pk, cert: cert(&persona, &app), badge: Badge::Poh(slot(&google, &kp, &pk)) };
        let ed = cred.check_with(APP, &[google]).unwrap();
        assert_eq!(ed.proof, Proof::Poh { provider: "google".into(), key_id: "google:verified:2026".into() });

        let (other, kp) = issuer("mastodon:any:2026", "mastodon");
        let cred = Credential { badge: Badge::Poh(slot(&other, &kp, &pk)), ..cred };
        assert!(cred.check_with(APP, &[other]).is_err());
    }

    /// The accepting path is viso-core's (its tests use a throwaway master);
    /// here: a chain not rooted in the Freenet master key admits no one.
    #[test]
    fn foreign_ghostkey_chain_is_refused() {
        use ghostkey_lib::{
            armorable::Armorable, ghost_key_certificate::GhostkeyCertificateV1,
            notary_certificate::NotaryCertificateV1,
        };
        let (persona, app) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
        let pk = persona.verifying_key().to_bytes();
        let (master_sk, _) = ghostkey_lib::util::create_keypair(&mut OsRng).unwrap();
        let (notary, notary_sk) = NotaryCertificateV1::new(&master_sk, &"donation_amount:20".to_string()).unwrap();
        let (gcert, sk) = GhostkeyCertificateV1::new(&notary, &notary_sk);
        #[derive(Serialize)]
        struct Scoped {
            requestor: String,
            payload: Vec<u8>,
        }
        let mut scoped = vec![];
        let payload = viso_core::ghostkey::binding_payload(&pk);
        ciborium::ser::into_writer(&Scoped { requestor: "viso".into(), payload }, &mut scoped).unwrap();
        let sig = sk.sign(&scoped).to_bytes().to_vec();
        let bundle =
            viso_core::ghostkey::bundle_from_sign_result(scoped, sig, gcert.to_armored_string().unwrap()).unwrap();
        let cred = Credential { persona: pk, cert: cert(&persona, &app), badge: Badge::Ghostkey(bundle) };
        assert!(cred.check(APP).unwrap_err().contains("chain"));
    }

    #[test]
    fn no_badge_no_entry() {
        let (persona, app) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
        let cred = Credential { persona: persona.verifying_key().to_bytes(), cert: cert(&persona, &app), badge: Badge::Poh(vec![]) };
        assert!(cred.check(APP).is_err());
        let cred = Credential { badge: Badge::Ghostkey(vec![]), ..cred };
        assert!(cred.check(APP).is_err());
    }
}
