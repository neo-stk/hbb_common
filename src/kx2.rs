//! Key exchange version 2, for sessions and the channel to the ID server:
//! ML-KEM-768 with X25519 (`hybrid`), one key per direction. The contract is
//! docs/hybrid-encryption.md in the server's repository.
//!
//! The responder (the device in a session, the server on its channel) puts a
//! public key made for the connection into `nd_kem_pk` of the message it
//! signs. An initiator that knows version 2 answers with `nd_kem_ct` and
//! nothing else. RustDesk's version numbers stay what they are, so a later
//! version 2 of theirs can't be taken for this one.

use crate::{bail, hybrid, tcp, ResultType};
use sodiumoxide::crypto::{secretbox::Key, sign};

/// The number of this version in the minimum an admin sets and in what a
/// device reports to the server. It never travels in a handshake.
pub const VERSION: u32 = 2;

const INITIATOR: &str = "neodesk kx2 initiator";
const RESPONDER: &str = "neodesk kx2 responder";

/// The keys of one side of a connection.
pub struct SessionKeys {
    pub send: Key,
    pub recv: Key,
}

/// The version a peer offers: `nd_kem_pk` and the version number from the
/// message it signed. A key of another length is an error, and so the end of
/// the connection.
pub fn offered(kx_version: u32, kem_pk: &[u8]) -> ResultType<u32> {
    match kem_pk.len() {
        0 => Ok(tcp::kx_version_for(kx_version)),
        hybrid::PUBLIC_KEY_SIZE => Ok(VERSION),
        n => bail!("Handshake failed: the hybrid key has {n} bytes"),
    }
}

/// What a message signed with crypto_sign covers: everything after the
/// signature, as it was received.
pub fn signed_bytes(signed: &[u8]) -> &[u8] {
    signed.get(sign::SIGNATUREBYTES..).unwrap_or_default()
}

/// The initiator's side: the `nd_kem_ct` to send for the key the peer signed,
/// and the keys of the connection.
pub fn initiate(kem_pk: &[u8], signed_bytes: &[u8]) -> ResultType<(Vec<u8>, SessionKeys)> {
    let (ciphertext, secret) = hybrid::encapsulate(kem_pk)?;
    let (initiator, responder) = keys(&secret, signed_bytes, &ciphertext)?;
    Ok((ciphertext, SessionKeys { send: initiator, recv: responder }))
}

/// The responder's side: the keys of the connection from the `nd_kem_ct` that
/// came back. `signed_bytes` is the message as it went out. A ciphertext that
/// was changed gives other keys and no error; the first frame doesn't open
/// then.
pub fn respond(key: &hybrid::PrivateKey, signed_bytes: &[u8], ciphertext: &[u8]) -> ResultType<SessionKeys> {
    let secret = key.decapsulate(ciphertext)?;
    let (initiator, responder) = keys(&secret, signed_bytes, ciphertext)?;
    Ok(SessionKeys { send: responder, recv: initiator })
}

fn keys(secret: &hybrid::Secret, signed_bytes: &[u8], ciphertext: &[u8]) -> ResultType<(Key, Key)> {
    let ran = VERSION.to_le_bytes();
    let parts = [signed_bytes, ciphertext, &ran[..]];
    Ok((secret.key(INITIATOR, &parts)?, secret.key(RESPONDER, &parts)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hybrid::tests::{key_of, unhex, vectors}, tcp::Encrypt};
    use bytes::BytesMut;

    fn open(e: &mut Encrypt, sealed: &[u8]) -> Option<Vec<u8>> {
        let mut bytes = BytesMut::from(sealed);
        e.dec(&mut bytes).ok().map(|_| bytes.to_vec())
    }

    #[test]
    fn test_kx2_shared_vectors() {
        let v = vectors();
        let session = &v["messages"]["session"];
        let (signed, ciphertext) = (unhex(&session["signed_payload"]), unhex(&session["nd_kem_ct"]));
        let ours = respond(&key_of(&v["kem"][0]), &signed, &ciphertext).unwrap();
        // The responder's frames are what it seals, the initiator's what it opens
        let mut responder = Encrypt::new_pair(ours);
        let mut seen = 0;
        for frame in v["frames"].as_array().unwrap() {
            let (plain, sealed) = (unhex(&frame["plain"]), unhex(&frame["sealed"]));
            if frame["side"] == "responder" {
                assert_eq!(responder.enc(&plain), sealed);
            } else {
                assert_eq!(open(&mut responder, &sealed), Some(plain));
            }
            seen += 1;
        }
        assert_eq!(seen, 3);
        // The signal channel's keys, over other signed bytes
        let uses = v["uses"].as_array().unwrap();
        for (label, initiator) in [(INITIATOR, true), (RESPONDER, false)] {
            let u = uses
                .iter()
                .find(|u| u["use"].as_str().unwrap().starts_with("signal") && u["label"] == label)
                .unwrap();
            let part = |n: usize| unhex(&u["parts"][n]["value"]);
            let keys = respond(&key_of(&v["kem"][2]), &part(0), &part(1)).unwrap();
            let key = if initiator { keys.recv } else { keys.send };
            assert_eq!(key.0.to_vec(), unhex(&u["key"]), "{label}");
        }
    }

    #[test]
    fn test_kx2_both_sides_agree_and_a_change_shows() {
        let key = hybrid::PrivateKey::generate().unwrap();
        let signed = b"the signed identity";
        let pair = |signed_here: &[u8], change: Option<usize>| {
            let (mut ciphertext, initiator) = initiate(key.public_key(), signed).unwrap();
            if let Some(at) = change {
                ciphertext[at] ^= 1;
            }
            let responder = respond(&key, signed_here, &ciphertext).unwrap();
            (Encrypt::new_pair(initiator), Encrypt::new_pair(responder))
        };
        let (mut a, mut b) = pair(signed, None);
        for text in ["one", "two"] {
            let sealed = a.enc(text.as_bytes());
            assert_eq!(open(&mut b, &sealed), Some(text.into()));
            let back = b.enc(text.as_bytes());
            assert_ne!(sealed, back, "both directions use one key");
            assert_eq!(open(&mut a, &back), Some(text.into()));
        }
        for (what, (mut a, mut b)) in [
            ("signed bytes", pair(b"the signed identitz", None)),
            ("ML-KEM part", pair(signed, Some(7))),
            ("X25519 part", pair(signed, Some(1100))),
        ] {
            assert_eq!(open(&mut b, &a.enc(b"first")), None, "{what}");
            assert_eq!(open(&mut a, &b.enc(b"first")), None, "{what}");
        }
        assert!(respond(&key, signed, &[0; 100]).is_err());
    }

    #[test]
    fn test_kx2_is_offered_by_the_key_and_not_by_a_number() {
        assert_eq!(offered(0, &[]).unwrap(), 0);
        assert_eq!(offered(1, &[]).unwrap(), 1);
        // Whatever RustDesk may call 2
        assert_eq!(offered(2, &[]).unwrap(), 1);
        assert_eq!(offered(1, &[0; hybrid::PUBLIC_KEY_SIZE]).unwrap(), 2);
        assert!(offered(1, &[0; 32]).is_err());
        assert_eq!(signed_bytes(&[7; 70]), &[7; 6]);
        assert!(signed_bytes(&[7; 10]).is_empty());
    }
}
