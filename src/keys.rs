//! Command's own keys (agentux ADR 0031, agentux-protocol ADR 0022): the
//! node CA (ECDSA P-256) and the command-signing key (Ed25519). The
//! operator creates them once on the host with `deploy/scripts/keys.sh`,
//! which keeps them as Podman secrets; this module is the cryptography
//! behind it, run by `agentux-command-keys` inside the image with no
//! network.
//!
//! The keys travel between the script and the binary as lines
//! `CA_KEY=…`, `CA_CERTIFICATE=…`, `SIGNING_KEY=…` (standard base64 of the
//! PKCS#8 keys and the DER certificate), never through files. The copy the
//! operator keeps is sealed with a passphrase ([`seal`]): PBKDF2-HMAC-SHA256
//! and AES-256-GCM.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::KeyPair as _;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use auxp::signature::{Ed25519Signer, TrustMaterial};

/// The Podman secret each key is kept in, by its line name.
pub const SECRETS: &[(&str, &str)] = &[
    ("CA_KEY", "agentux-command-node-ca-key"),
    ("CA_CERTIFICATE", "agentux-command-node-ca-certificate"),
    ("SIGNING_KEY", "agentux-command-signing-key"),
];

/// How long the node CA is valid.
pub const CA_YEARS: i32 = 10;
/// The CA certificate's subject.
pub const CA_NAME: &str = "AgentUX Command node CA";
/// PBKDF2 rounds for the sealed copy.
pub const PBKDF2_ITERATIONS: u32 = 600_000;

/// Command's keys.
pub struct Keys {
    /// The node CA's ECDSA P-256 key, PKCS#8 DER.
    pub ca_key: Vec<u8>,
    /// The node CA's self-signed certificate, DER.
    pub ca_certificate: Vec<u8>,
    /// The command-signing Ed25519 key, PKCS#8 DER.
    pub signing_key: Vec<u8>,
    /// During a rotation, the key that replaces it: published to nodes with
    /// it, not used to sign until [`Self::finish_rotation`].
    pub next_signing_key: Option<Vec<u8>>,
}

impl Keys {
    /// New keys: a CA valid from yesterday for [`CA_YEARS`] years, and a
    /// signing key.
    pub fn generate(today: chrono::NaiveDate) -> Result<Self, String> {
        use chrono::Datelike as _;
        let ca = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("cannot create the CA key: {e}"))?;
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, CA_NAME);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let start = today.pred_opt().unwrap_or(today);
        params.not_before =
            rcgen::date_time_ymd(start.year(), start.month() as u8, start.day() as u8);
        params.not_after = rcgen::date_time_ymd(
            start.year() + CA_YEARS,
            start.month() as u8,
            start.day().min(28) as u8,
        );
        let certificate = params
            .self_signed(&ca)
            .map_err(|e| format!("cannot create the CA certificate: {e}"))?;
        let signing = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|e| format!("cannot create the signing key: {e}"))?;
        let keys = Self {
            ca_key: ca.serialize_der(),
            ca_certificate: certificate.der().to_vec(),
            signing_key: signing.as_ref().to_vec(),
            next_signing_key: None,
        };
        keys.check()?;
        Ok(keys)
    }

    /// Starts a rotation of the signing key (agentux-protocol ADR 0022): a
    /// new key that nodes are given beside the current one, which still
    /// signs.
    pub fn begin_rotation(&mut self) -> Result<(), String> {
        if self.next_signing_key.is_some() {
            return Err("a rotation is under way: finish it first".into());
        }
        let next = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|e| format!("cannot create the signing key: {e}"))?;
        self.next_signing_key = Some(next.as_ref().to_vec());
        self.check()
    }

    /// Ends a rotation: the new key signs, and the old one is gone.
    pub fn finish_rotation(&mut self) -> Result<(), String> {
        self.signing_key = self
            .next_signing_key
            .take()
            .ok_or("no rotation is under way")?;
        self.check()
    }

    /// Checks the keys parse, and that the certificate holds the CA key.
    pub fn check(&self) -> Result<(), String> {
        let ca = rcgen::KeyPair::try_from(self.ca_key.as_slice())
            .map_err(|e| format!("CA_KEY is not a PKCS#8 key: {e}"))?;
        if !ca.is_compatible(&rcgen::PKCS_ECDSA_P256_SHA256) {
            return Err("CA_KEY is not an ECDSA P-256 key".into());
        }
        let point = ca.public_key_raw();
        if !self.ca_certificate.windows(point.len()).any(|w| w == point) {
            return Err("CA_CERTIFICATE does not hold CA_KEY's public key".into());
        }
        self.signer()?;
        if let Some(next) = &self.next_signing_key
            && key_id_of(next)? == self.key_id()?
        {
            return Err("the next signing key is the current one".into());
        }
        Ok(())
    }

    /// The signing key's id: `ed25519-` and the first 16 hex digits of the
    /// SHA-256 of its public key, so it needs no storage of its own.
    pub fn key_id(&self) -> Result<String, String> {
        key_id_of(&self.signing_key)
    }

    /// The signer for commands.
    pub fn signer(&self) -> Result<Ed25519Signer, String> {
        Ed25519Signer::from_pkcs8(&self.key_id()?, &self.signing_key)
    }

    /// What nodes trust: the CA certificate and the signing key, and during
    /// a rotation the next one too.
    pub fn trust(&self) -> Result<TrustMaterial, String> {
        trust_of(
            &self.ca_certificate,
            &self.signing_key,
            self.next_signing_key.as_deref(),
        )
    }

    /// The trust anchor `auxe2_` tokens carry.
    pub fn anchor(&self) -> Result<String, String> {
        self.trust()?.anchor()
    }

    /// Whether `token` carries these keys' anchor.
    pub fn check_token(&self, token: &str) -> Result<(), String> {
        if auxp::enrollment::token_instance(token).is_none() {
            return Err("not an enrollment token".into());
        }
        let Some(carried) = auxp::enrollment::token_trust_anchor(token) else {
            return Err(
                "an auxe1_ token carries no trust anchor: the node can not check the keys it receives"
                    .into(),
            );
        };
        if carried != self.anchor()? {
            return Err(
                "the token carries another trust anchor than this host's keys: do not use it"
                    .into(),
            );
        }
        Ok(())
    }

    /// `NAME=base64` lines, one per key.
    pub fn to_lines(&self) -> String {
        format!(
            "CA_KEY={}\nCA_CERTIFICATE={}\nSIGNING_KEY={}\n",
            STANDARD.encode(&self.ca_key),
            STANDARD.encode(&self.ca_certificate),
            encode_signing(&self.signing_key, self.next_signing_key.as_deref())
        )
    }

    /// Keys from [`Self::to_lines`]' format.
    pub fn from_lines(text: &str) -> Result<Self, String> {
        let mut found = [None, None, None];
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (name, value) = line
                .split_once('=')
                .ok_or_else(|| "expected NAME=base64 lines".to_string())?;
            let slot = SECRETS
                .iter()
                .position(|(n, _)| *n == name)
                .ok_or_else(|| format!("unknown key {name}"))?;
            found[slot] = Some(value.to_string());
        }
        let [Some(ca_key), Some(ca_certificate), Some(signing)] = found else {
            return Err("expected CA_KEY, CA_CERTIFICATE and SIGNING_KEY".into());
        };
        let decode = |name: &str, value: &str| {
            STANDARD
                .decode(value)
                .map_err(|e| format!("{name} is not base64: {e}"))
        };
        let (signing_key, next_signing_key) = decode_signing(&signing)?;
        let keys = Self {
            ca_key: decode("CA_KEY", &ca_key)?,
            ca_certificate: decode("CA_CERTIFICATE", &ca_certificate)?,
            signing_key,
            next_signing_key,
        };
        keys.check()?;
        Ok(keys)
    }
}

/// The signing key secret's text: the current key, then during a rotation
/// a comma and the next one, each standard base64 of its PKCS#8.
fn encode_signing(current: &[u8], next: Option<&[u8]>) -> String {
    match next {
        Some(next) => format!("{},{}", STANDARD.encode(current), STANDARD.encode(next)),
        None => STANDARD.encode(current),
    }
}

/// The keys in [`encode_signing`]'s text.
fn decode_signing(text: &str) -> Result<(Vec<u8>, Option<Vec<u8>>), String> {
    let decode = |value: &str| {
        STANDARD
            .decode(value.trim())
            .map_err(|e| format!("SIGNING_KEY is not base64: {e}"))
    };
    match text.trim().split(',').collect::<Vec<_>>().as_slice() {
        [current] => Ok((decode(current)?, None)),
        [current, next] => Ok((decode(current)?, Some(decode(next)?))),
        _ => Err("SIGNING_KEY holds one key, or two during a rotation".into()),
    }
}

/// The trust material of a CA certificate and the signing keys.
fn trust_of(
    ca_certificate: &[u8],
    current: &[u8],
    next: Option<&[u8]>,
) -> Result<TrustMaterial, String> {
    let mut command_keys =
        vec![Ed25519Signer::from_pkcs8(&key_id_of(current)?, current)?.public_key()];
    if let Some(next) = next {
        command_keys.push(Ed25519Signer::from_pkcs8(&key_id_of(next)?, next)?.public_key());
    }
    Ok(TrustMaterial {
        ca_certificates: vec![URL_SAFE_NO_PAD.encode(ca_certificate)],
        command_keys,
    })
}

fn key_id_of(signing_key: &[u8]) -> Result<String, String> {
    let pair = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(signing_key)
        .map_err(|e| format!("SIGNING_KEY is not an Ed25519 PKCS#8 key: {e}"))?;
    let digest = Sha256::digest(pair.public_key().as_ref());
    Ok(format!("ed25519-{}", &hex::encode(digest)[..16]))
}

/// What a running Command needs to sign commands and to tell nodes what to
/// trust: the signing key and the node CA certificate, read from the files
/// the Podman secrets are mounted as. The CA key is not needed for it.
pub struct Signing {
    signer: Ed25519Signer,
    trust: TrustMaterial,
    anchor: String,
}

impl Signing {
    /// From the secrets' contents: standard base64 of the PKCS#8 signing key
    /// (during a rotation, a comma and the next key) and of the DER CA
    /// certificate. The first key signs; nodes are given both.
    pub fn from_secrets(signing_key: &str, ca_certificate: &str) -> Result<Self, String> {
        let (signing_key, next) = decode_signing(signing_key)?;
        let ca_certificate = STANDARD
            .decode(ca_certificate.trim())
            .map_err(|e| format!("the node CA certificate is not base64: {e}"))?;
        rustls::RootCertStore::empty()
            .add(rustls::pki_types::CertificateDer::from(
                ca_certificate.clone(),
            ))
            .map_err(|e| format!("the node CA certificate is not a CA certificate: {e}"))?;
        let signer = Ed25519Signer::from_pkcs8(&key_id_of(&signing_key)?, &signing_key)?;
        let trust = trust_of(&ca_certificate, &signing_key, next.as_deref())?;
        let anchor = trust.anchor()?;
        Ok(Self {
            signer,
            trust,
            anchor,
        })
    }

    /// From the two files.
    pub fn read(
        signing_key_file: &std::path::Path,
        ca_certificate_file: &std::path::Path,
    ) -> Result<Self, String> {
        let read = |path: &std::path::Path| {
            std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
        };
        Self::from_secrets(&read(signing_key_file)?, &read(ca_certificate_file)?)
    }

    pub fn signer(&self) -> &Ed25519Signer {
        &self.signer
    }

    /// The trust material nodes receive at enrollment.
    pub fn trust(&self) -> &TrustMaterial {
        &self.trust
    }

    /// The trust anchor new `auxe2_` tokens carry.
    pub fn anchor(&self) -> &str {
        &self.anchor
    }
}

/// The sealed copy the operator keeps.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sealed {
    pub version: u32,
    pub kdf: String,
    pub iterations: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

const AAD: &[u8] = b"agentux-command-keys v1";

fn key_from(passphrase: &str, salt: &[u8], iterations: u32) -> Result<LessSafeKey, String> {
    let mut key = [0u8; 32];
    aws_lc_rs::pbkdf2::derive(
        aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(iterations).ok_or("iterations must be positive")?,
        salt,
        passphrase.as_bytes(),
        &mut key,
    );
    let unbound = UnboundKey::new(&AES_256_GCM, &key).map_err(|e| e.to_string())?;
    Ok(LessSafeKey::new(unbound))
}

/// Seals `keys` with `passphrase`, which must be at least 12 characters.
pub fn seal(keys: &Keys, passphrase: &str) -> Result<String, String> {
    if passphrase.chars().count() < 12 {
        return Err("the passphrase must be at least 12 characters".into());
    }
    let random = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    random.fill(&mut salt).map_err(|e| e.to_string())?;
    random.fill(&mut nonce).map_err(|e| e.to_string())?;
    let key = key_from(passphrase, &salt, PBKDF2_ITERATIONS)?;
    let mut data = keys.to_lines().into_bytes();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(AAD),
        &mut data,
    )
    .map_err(|e| e.to_string())?;
    let sealed = Sealed {
        version: 1,
        kdf: "pbkdf2-sha256".into(),
        iterations: PBKDF2_ITERATIONS,
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(data),
    };
    serde_json::to_string_pretty(&sealed).map_err(|e| e.to_string())
}

/// Opens a copy made by [`seal`].
pub fn unseal(text: &str, passphrase: &str) -> Result<Keys, String> {
    let sealed: Sealed =
        serde_json::from_str(text).map_err(|e| format!("not a sealed key copy: {e}"))?;
    if sealed.version != 1 || sealed.kdf != "pbkdf2-sha256" {
        return Err("unsupported sealed key copy".into());
    }
    let decode = |name: &str, value: &str| {
        STANDARD
            .decode(value)
            .map_err(|e| format!("{name} is not base64: {e}"))
    };
    let salt = decode("salt", &sealed.salt)?;
    let nonce: [u8; 12] = decode("nonce", &sealed.nonce)?
        .try_into()
        .map_err(|_| "nonce must be 12 bytes")?;
    let mut data = decode("ciphertext", &sealed.ciphertext)?;
    let key = key_from(passphrase, &salt, sealed.iterations)?;
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(AAD),
            &mut data,
        )
        .map_err(|_| "wrong passphrase, or the copy was altered")?;
    let text = std::str::from_utf8(plain).map_err(|e| e.to_string())?;
    Keys::from_lines(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys::generate(chrono::NaiveDate::from_ymd_opt(2026, 12, 10).unwrap()).unwrap()
    }

    #[test]
    fn keys_round_trip_through_lines_and_keep_their_anchor() {
        let keys = keys();
        let anchor = keys.anchor().unwrap();
        assert_eq!(anchor.len(), 64);
        let back = Keys::from_lines(&keys.to_lines()).unwrap();
        assert_eq!(back.anchor().unwrap(), anchor);
        assert!(keys.key_id().unwrap().starts_with("ed25519-"));
        assert_ne!(super::tests::keys().anchor().unwrap(), anchor);
    }

    #[test]
    fn mismatched_or_partial_keys_are_refused() {
        let one = keys();
        let two = keys();
        let mixed = Keys {
            ca_key: two.ca_key.clone(),
            ca_certificate: one.ca_certificate.clone(),
            signing_key: one.signing_key.clone(),
            next_signing_key: None,
        };
        assert!(mixed.check().is_err());
        assert!(Keys::from_lines("CA_KEY=AAAA\n").is_err());
        assert!(Keys::from_lines(&format!("{}OTHER=AAAA\n", one.to_lines())).is_err());
    }

    #[test]
    fn the_ca_certificate_is_a_trust_anchor_rustls_accepts() {
        let keys = keys();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                keys.ca_certificate.clone(),
            ))
            .unwrap();
        assert_eq!(roots.len(), 1);
    }

    #[test]
    fn tokens_are_checked_against_the_hosts_anchor() {
        let keys = keys();
        let instance = "cmd-0123456789abcdef";
        let good = auxp::enrollment::token_v2(instance, &keys.anchor().unwrap(), &"a".repeat(64));
        keys.check_token(&good).unwrap();
        let forged = auxp::enrollment::token_v2(instance, &"d".repeat(64), &"a".repeat(64));
        assert!(keys.check_token(&forged).is_err());
        let old = auxp::enrollment::token(instance, &"a".repeat(64));
        assert!(keys.check_token(&old).is_err());
    }

    #[test]
    fn a_running_command_reads_the_same_anchor_from_its_secrets() {
        let keys = keys();
        let signing = Signing::from_secrets(
            &STANDARD.encode(&keys.signing_key),
            &format!("{}\n", STANDARD.encode(&keys.ca_certificate)),
        )
        .unwrap();
        assert_eq!(signing.anchor(), keys.anchor().unwrap());
        assert!(Signing::from_secrets(&STANDARD.encode(&keys.signing_key), "AAAA").is_err());
        assert!(Signing::from_secrets("AAAA", &STANDARD.encode(&keys.ca_certificate)).is_err());
    }

    #[test]
    fn a_rotation_publishes_the_next_key_then_retires_the_old_one() {
        let mut keys = keys();
        let before = keys.anchor().unwrap();
        let old = keys.signer().unwrap().public_key();
        assert!(keys.finish_rotation().is_err(), "none under way");

        keys.begin_rotation().unwrap();
        assert!(keys.begin_rotation().is_err(), "one at a time");
        let during = keys.trust().unwrap();
        assert_eq!(during.command_keys.len(), 2);
        assert_eq!(during.command_keys[0], old, "the old key still signs");
        assert_ne!(during.anchor().unwrap(), before);
        // Through the lines, the sealed copy and the secrets alike.
        let back = Keys::from_lines(&keys.to_lines()).unwrap();
        assert_eq!(back.anchor().unwrap(), during.anchor().unwrap());
        let signing = Signing::from_secrets(
            &encode_signing(&keys.signing_key, keys.next_signing_key.as_deref()),
            &STANDARD.encode(&keys.ca_certificate),
        )
        .unwrap();
        assert_eq!(signing.trust(), &during);
        assert_eq!(signing.signer().public_key(), old);

        let new = during.command_keys[1].clone();
        keys.finish_rotation().unwrap();
        let after = keys.trust().unwrap();
        assert_eq!(after.command_keys, vec![new]);
        assert_eq!(keys.next_signing_key, None);
        assert!(
            Signing::from_secrets("AAAA,AAAA,AAAA", &STANDARD.encode(&keys.ca_certificate))
                .is_err()
        );
    }

    #[test]
    fn the_sealed_copy_opens_only_with_its_passphrase() {
        let keys = keys();
        let sealed = seal(&keys, "correct horse battery").unwrap();
        assert!(!sealed.contains(&STANDARD.encode(&keys.signing_key)));
        let back = unseal(&sealed, "correct horse battery").unwrap();
        assert_eq!(back.anchor().unwrap(), keys.anchor().unwrap());
        assert!(unseal(&sealed, "wrong horse battery").is_err());
        assert!(seal(&keys, "short").is_err());
        let mut altered: Sealed = serde_json::from_str(&sealed).unwrap();
        altered.ciphertext = STANDARD.encode([0u8; 64]);
        assert!(
            unseal(
                &serde_json::to_string(&altered).unwrap(),
                "correct horse battery"
            )
            .is_err()
        );
    }
}
