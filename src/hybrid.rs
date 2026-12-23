//! The quantum-safe key exchange of sessions, the signal channel, sealed
//! heartbeats and packets for devices: ML-KEM-768 (FIPS 203) together with
//! X25519, combined as in X-Wing (draft-connolly-cfrg-xwing-kem). The shared
//! secret stays unknown to an attacker who can break one of the two.
//!
//! neodesk-server/crypto/hybrid does the same in Go and the web viewer in
//! TypeScript. The three share src/testdata/hybrid_vectors.json, whose first cases
//! are the draft's own.

use crate::{anyhow::anyhow, bail, ResultType};
use aws_lc_rs::{
    digest,
    kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768},
};
use sodiumoxide::{
    crypto::{
        generichash,
        scalarmult::curve25519::{scalarmult, scalarmult_base, GroupElement, Scalar},
        secretbox,
    },
    randombytes::randombytes_into,
    utils::{memcmp, memzero},
};
use std::convert::TryInto;
use zeroize::Zeroizing;

const KEM_PUBLIC_KEY_SIZE: usize = 1184;
const KEM_PRIVATE_KEY_SIZE: usize = 2400;
const KEM_CIPHERTEXT_SIZE: usize = 1088;
const X25519_SIZE: usize = 32;

/// Bytes of a public key: ML-KEM-768, then X25519.
pub const PUBLIC_KEY_SIZE: usize = KEM_PUBLIC_KEY_SIZE + X25519_SIZE;
/// Bytes of a ciphertext: ML-KEM-768, then X25519.
pub const CIPHERTEXT_SIZE: usize = KEM_CIPHERTEXT_SIZE + X25519_SIZE;

/// The first byte of [`PrivateKey::to_stored`].
const STORED_FORMAT: u8 = 1;

/// X-Wing's label, a picture of the plane: \./ over /^\
const XWING_LABEL: &[u8] = &[0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// A shared secret, wiped when dropped. It is no key yet: [`Secret::key`]
/// makes one for a use.
pub struct Secret([u8; 32]);

impl Drop for Secret {
    fn drop(&mut self) {
        memzero(&mut self.0);
    }
}

impl Secret {
    /// The key for one use: BLAKE2b-256, keyed with the secret, over
    /// [`frame`]. The label names the use and the direction, the parts are
    /// what both sides saw, so a changed one gives them different keys.
    pub fn key(&self, label: &str, parts: &[&[u8]]) -> ResultType<secretbox::Key> {
        generichash::hash(&frame(label, parts), Some(secretbox::KEYBYTES), Some(&self.0))
            .ok()
            .and_then(|hash| secretbox::Key::from_slice(hash.as_ref()))
            .ok_or_else(|| anyhow!("key derivation failed"))
    }
}

/// The label and the parts, each with its length in front as 32 bits
/// little-endian: what [`Secret::key`] hashes and what a signature covers.
pub fn frame(label: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in std::iter::once(label.as_bytes()).chain(parts.iter().copied()) {
        out.extend_from_slice(&(part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// A private key, opens what was encapsulated to its public key.
pub struct PrivateKey {
    kem: DecapsulationKey,
    x25519: Scalar,
    public_key: Vec<u8>,
}

impl PrivateKey {
    pub fn generate() -> ResultType<Self> {
        let kem = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| anyhow!("no ML-KEM key"))?;
        let kem_public = kem
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| anyhow!("no ML-KEM key"))?;
        let mut x25519 = Scalar([0; X25519_SIZE]);
        randombytes_into(&mut x25519.0);
        let public_key = [kem_public.as_ref(), &scalarmult_base(&x25519).0].concat();
        Ok(Self { kem, x25519, public_key })
    }

    /// The key to store: [`STORED_FORMAT`], the expanded ML-KEM key of FIPS
    /// 203 and the X25519 key. aws-lc can't read a seed back, so it isn't the
    /// 32 bytes the server stores. The copy is wiped when it is dropped.
    pub fn to_stored(&self) -> ResultType<Zeroizing<Vec<u8>>> {
        let kem = self.kem.key_bytes().map_err(|_| anyhow!("no ML-KEM key"))?;
        Ok(Zeroizing::new([&[STORED_FORMAT][..], kem.as_ref(), &self.x25519.0].concat()))
    }

    /// The key [`PrivateKey::to_stored`] gave.
    pub fn from_stored(stored: &[u8]) -> ResultType<Self> {
        if stored.len() != 1 + KEM_PRIVATE_KEY_SIZE + X25519_SIZE || stored[0] != STORED_FORMAT {
            bail!("not a stored hybrid key of format {STORED_FORMAT}");
        }
        let (kem, x25519) = stored[1..].split_at(KEM_PRIVATE_KEY_SIZE);
        let x25519 = Scalar::from_slice(x25519).ok_or_else(|| anyhow!("not an X25519 key"))?;
        // The library gives no public key for a key read back. FIPS 203 has it
        // inside the expanded key, after the 1152 bytes of the PKE key.
        let kem_public = &kem[1152..1152 + KEM_PUBLIC_KEY_SIZE];
        let public_key = [kem_public, &scalarmult_base(&x25519).0].concat();
        if digest::digest(&digest::SHA3_256, kem_public).as_ref() != &kem[2336..2368] {
            bail!("the stored hybrid key is damaged");
        }
        let kem = DecapsulationKey::new(&ML_KEM_768, kem).map_err(|_| anyhow!("not an ML-KEM key"))?;
        let key = Self { kem, x25519, public_key };
        // The hash says nothing about the private half
        let (ciphertext, secret) = encapsulate(&key.public_key)?;
        if !memcmp(&key.decapsulate(&ciphertext)?.0, &secret.0) {
            bail!("the stored hybrid key is damaged");
        }
        Ok(key)
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The secret a ciphertext carries. One made for another key, or changed
    /// on the way, mostly gives another secret and no error, so the caller
    /// finds out when the data doesn't open.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> ResultType<Secret> {
        if ciphertext.len() != CIPHERTEXT_SIZE {
            bail!("the hybrid ciphertext has {} bytes, want {CIPHERTEXT_SIZE}", ciphertext.len());
        }
        let (kem, sent) = ciphertext.split_at(KEM_CIPHERTEXT_SIZE);
        let kem_secret = self
            .kem
            .decapsulate(Ciphertext::from(kem))
            .map_err(|_| anyhow!("the ML-KEM ciphertext does not open"))?;
        let ours = &self.public_key[KEM_PUBLIC_KEY_SIZE..];
        combine(kem_secret.as_ref(), &agree(&self.x25519, sent)?, sent, ours)
    }
}

/// A new secret and the ciphertext that carries it to the owner of
/// `public_key`.
pub fn encapsulate(public_key: &[u8]) -> ResultType<(Vec<u8>, Secret)> {
    if public_key.len() != PUBLIC_KEY_SIZE {
        bail!("the hybrid key has {} bytes, want {PUBLIC_KEY_SIZE}", public_key.len());
    }
    let (kem_public, theirs) = public_key.split_at(KEM_PUBLIC_KEY_SIZE);
    let (kem_ciphertext, kem_secret) = EncapsulationKey::new(&ML_KEM_768, kem_public)
        .map_err(|_| anyhow!("not an ML-KEM key"))?
        .encapsulate()
        .map_err(|_| anyhow!("not an ML-KEM key"))?;
    let mut ephemeral = Scalar([0; X25519_SIZE]);
    randombytes_into(&mut ephemeral.0);
    let sent = scalarmult_base(&ephemeral).0;
    let secret = combine(kem_secret.as_ref(), &agree(&ephemeral, theirs)?, &sent, theirs)?;
    Ok(([kem_ciphertext.as_ref(), &sent].concat(), secret))
}

fn agree(ours: &Scalar, theirs: &[u8]) -> ResultType<GroupElement> {
    let theirs = GroupElement::from_slice(theirs).ok_or_else(|| anyhow!("not an X25519 key"))?;
    scalarmult(ours, &theirs).map_err(|_| anyhow!("not an X25519 key"))
}

fn combine(kem: &[u8], x25519: &GroupElement, sent: &[u8], public: &[u8]) -> ResultType<Secret> {
    let mut hash = digest::Context::new(&digest::SHA3_256);
    for part in [kem, &x25519.0, sent, public, XWING_LABEL] {
        hash.update(part);
    }
    Ok(Secret(hash.finish().as_ref().try_into()?))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::Value;
    use sodiumoxide::crypto::sign;

    pub(crate) fn unhex(value: &Value) -> Vec<u8> {
        let text = value.as_str().unwrap();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    pub(crate) fn vectors() -> Value {
        serde_json::from_str(include_str!("testdata/hybrid_vectors.json")).unwrap()
    }

    pub(crate) fn key_of(case: &Value) -> PrivateKey {
        let stored = [vec![1], unhex(&case["mlkem_expanded"]), unhex(&case["x25519"])].concat();
        PrivateKey::from_stored(&stored).unwrap()
    }

    #[test]
    fn test_hybrid_shared_vectors() {
        let v = vectors();
        let cases = v["kem"].as_array().unwrap();
        assert!(cases.len() > 2);
        for case in cases {
            let key = key_of(case);
            assert_eq!(key.public_key(), unhex(&case["public_key"]), "{}", case["name"]);
            let secret = key.decapsulate(&unhex(&case["ciphertext"])).unwrap();
            assert_eq!(secret.0.to_vec(), unhex(&case["secret"]), "{}", case["name"]);
        }
        let first = key_of(&cases[0]);
        for case in v["changed"].as_array().unwrap() {
            let secret = first.decapsulate(&unhex(&case["ciphertext"])).unwrap();
            assert_eq!(secret.0.to_vec(), unhex(&case["secret"]));
        }
        for case in v["refused"]["public_keys"].as_array().unwrap() {
            assert!(encapsulate(&unhex(&case["value"])).is_err(), "{}", case["why"]);
        }
        for case in v["refused"]["ciphertexts"].as_array().unwrap() {
            assert!(first.decapsulate(&unhex(&case["value"])).is_err(), "{}", case["why"]);
        }
    }

    /// Every layout of the contract with a key or a signature.
    #[test]
    fn test_hybrid_layout_vectors() {
        let v = vectors();
        let uses = v["uses"].as_array().unwrap();
        assert!(uses.len() > 12);
        for u in uses {
            let label = u["label"].as_str().unwrap();
            let parts: Vec<Vec<u8>> =
                u["parts"].as_array().unwrap().iter().map(|p| unhex(&p["value"])).collect();
            let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            if u["signature"].is_string() {
                let public = sign::PublicKey::from_slice(&unhex(&u["public_key"])).unwrap();
                let signature = sign::Signature::from_bytes(&unhex(&u["signature"])).unwrap();
                assert!(sign::verify_detached(&signature, &frame(label, &parts), &public), "{label}");
                continue;
            }
            let case = v["kem"].as_array().unwrap().iter().find(|c| c["name"] == u["kem"]).unwrap();
            let secret = key_of(case).decapsulate(&unhex(&case["ciphertext"])).unwrap();
            let key = secret.key(label, &parts).unwrap();
            assert_eq!(key.0.to_vec(), unhex(&u["key"]), "{label}");
            let nonce = secretbox::Nonce([0; secretbox::NONCEBYTES]);
            assert_eq!(secretbox::seal(&unhex(&u["plain"]), &nonce, &key), unhex(&u["box"]), "{label}");
        }
    }

    #[test]
    fn test_hybrid_secret_needs_both_halves() {
        let key = PrivateKey::generate().unwrap();
        let (ciphertext, secret) = encapsulate(key.public_key()).unwrap();
        assert_eq!(key.decapsulate(&ciphertext).unwrap().0, secret.0);
        for at in [5, KEM_CIPHERTEXT_SIZE + 5] {
            let mut changed = ciphertext.clone();
            changed[at] ^= 1;
            assert!(key.decapsulate(&changed).map_or(true, |s| s.0 != secret.0));
        }
        assert!(key.decapsulate(&ciphertext[1..]).is_err());
    }

    #[test]
    fn test_hybrid_refuses_a_key_that_is_none() {
        let mut key = PrivateKey::generate().unwrap().public_key().to_vec();
        assert!(encapsulate(&key[1..]).is_err());
        // 0xfff is above the modulus, so these bytes encode no ML-KEM key
        key[..KEM_PUBLIC_KEY_SIZE].fill(0xff);
        assert!(encapsulate(&key).is_err());
    }

    #[test]
    fn test_hybrid_stored_key_is_the_same_key() {
        let key = PrivateKey::generate().unwrap();
        let stored = key.to_stored().unwrap();
        let again = PrivateKey::from_stored(&stored).unwrap();
        assert_eq!(again.public_key(), key.public_key());
        assert_eq!(again.to_stored().unwrap(), stored);
        let (ciphertext, secret) = encapsulate(key.public_key()).unwrap();
        assert_eq!(again.decapsulate(&ciphertext).unwrap().0, secret.0);
        assert!(PrivateKey::from_stored(&stored[1..]).is_err());
        // Damage in the private part, the public one and its hash
        for at in [1, 600, 1152, 1500, 2337] {
            let mut damaged = stored.clone();
            damaged[at] ^= 0x40;
            assert!(PrivateKey::from_stored(&damaged).is_err(), "byte {at}");
        }
        assert!(PrivateKey::from_stored(&[&[2], &stored[1..]].concat()).is_err());
    }
}
