//! Letters: sealed messages for an agent that is not there.
//!
//! A letter is signed by its sender's identity key and then sealed with
//! HPKE (RFC 9180) to the recipient's letter key, an X-Wing key (X25519
//! with ML-KEM-768), so a copy kept today stays closed to a later quantum
//! computer. Whoever holds a letter for delivery sees its size and who it
//! is for, and nothing else.
//!
//! A letter has no forward secrecy: whoever later takes the recipient's
//! letter key can open every letter sealed to it.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use iroh::{PublicKey, SecretKey, Signature};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

type LetterSecret = <XWing as Kem>::PrivateKey;
type LetterPublic = <XWing as Kem>::PublicKey;
type Encapped = <XWing as Kem>::EncappedKey;

/// Largest sealed letter, as text. A letter is posted as one request, so
/// this stays under the default limit on a request.
pub const MAX_LETTER: usize = 8 << 20;
const INFO: &[u8] = b"plink letter 1";
const CARD: &[u8] = b"plink letter key 1";

/// What a sender signs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Letter {
    /// Chosen by the sender, at random. A worker does a task once per ID.
    pub id: String,
    /// The sender's endpoint ID. Checked against the signature on opening.
    pub from: String,
    /// The recipient's endpoint ID, so a letter cannot be passed on to
    /// someone else as if it had been written to them.
    pub to: String,
    /// When the sender says it wrote this, in seconds. Only a claim.
    pub sent: u64,
    pub body: Value,
}

/// An agent's means of sending and opening letters: its identity key to
/// sign with, and its letter key to be written to.
pub struct Postbox {
    identity: SecretKey,
    secret: LetterSecret,
    public: LetterPublic,
}

impl Postbox {
    /// Loads the letter key from `dir/letter.key`, making it on first use.
    pub fn open(dir: &Path, identity: SecretKey) -> Result<Self> {
        let path = dir.join("letter.key");
        let secret = match fs::read_to_string(&path) {
            Ok(text) => {
                let bytes = hex::decode(text.trim()).context("the letter key is not hex")?;
                LetterSecret::from_bytes(&bytes).map_err(|e| anyhow!("the letter key: {e}"))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(dir)?;
                let (secret, _) = XWing::gen_keypair();
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?;
                writeln!(file, "{}", hex::encode(secret.to_bytes()))?;
                secret
            }
            Err(e) => return Err(e).with_context(|| path.display().to_string()),
        };
        let public = XWing::sk_to_pk(&secret);
        Ok(Self {
            identity,
            secret,
            public,
        })
    }

    pub fn id(&self) -> String {
        self.identity.public().to_string()
    }

    /// This agent's letter key, signed by its identity key, for others to
    /// seal letters to. Safe to leave with anyone: a holder cannot swap the
    /// key without the signature failing.
    pub fn card(&self) -> Value {
        let key = self.public.to_bytes();
        let signature = self.identity.sign(&[CARD, &key[..]].concat());
        json!({
            "id": self.id(),
            "key": B64.encode(key),
            "sig": hex::encode(signature.to_bytes()),
        })
    }

    /// Signs `body` as a letter to the owner of `card` and seals it.
    /// Returns the letter's ID and the sealed text.
    pub fn seal(&self, card: &Value, to: &str, body: Value) -> Result<(String, String)> {
        let key = card_key(card, to)?;
        let letter = Letter {
            id: hex::encode(rand::random::<[u8; 16]>()),
            from: self.id(),
            to: to.to_owned(),
            sent: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            body,
        };
        // The signature is over these exact bytes, which travel as they are.
        let text = serde_json::to_string(&letter)?;
        let signature = self.identity.sign(text.as_bytes());
        let signed = json!({"letter": text, "sig": hex::encode(signature.to_bytes())}).to_string();
        let (encapped, sealed) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeS::Base,
            &key,
            INFO,
            signed.as_bytes(),
            to.as_bytes(),
        )
        .map_err(|e| anyhow!("sealing: {e}"))?;
        let mut bytes = encapped.to_bytes().to_vec();
        bytes.extend_from_slice(&sealed);
        Ok((letter.id, B64.encode(bytes)))
    }

    /// Opens a letter sealed to this agent and checks who signed it.
    pub fn unseal(&self, sealed: &str) -> Result<Letter> {
        let bytes = B64.decode(sealed).context("a letter that is not base64")?;
        ensure!(bytes.len() > Encapped::size(), "a letter too short to open");
        let (encapped, sealed) = bytes.split_at(Encapped::size());
        let encapped = Encapped::from_bytes(encapped).map_err(|e| anyhow!("opening: {e}"))?;
        let me = self.id();
        let signed = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeR::Base,
            &self.secret,
            &encapped,
            INFO,
            sealed,
            me.as_bytes(),
        )
        .map_err(|_| anyhow!("the letter was not sealed to this key"))?;
        let signed: Value = serde_json::from_slice(&signed).context("a letter that is not JSON")?;
        let text = signed["letter"].as_str().context("a letter with no text")?;
        let letter: Letter = serde_json::from_str(text).context("a letter of another shape")?;
        ensure!(letter.to == me, "a letter written to someone else");
        verify(&letter.from, text.as_bytes(), signed["sig"].as_str())
            .context("the letter is not signed by the key it says it is from")?;
        Ok(letter)
    }
}

fn verify(id: &str, message: &[u8], signature: Option<&str>) -> Result<()> {
    let key = PublicKey::from_str(id).map_err(|e| anyhow!("{id:?} is not an endpoint ID: {e}"))?;
    let bytes: [u8; 64] = hex::decode(signature.context("no signature")?)?
        .try_into()
        .map_err(|_| anyhow!("a signature of the wrong length"))?;
    key.verify(message, &Signature::from_bytes(&bytes))
        .map_err(|e| anyhow!("{e}"))
}

/// Checks that a card is `id`'s own, and returns the letter key in it.
fn card_key(card: &Value, id: &str) -> Result<LetterPublic> {
    if card["id"] != id {
        bail!("the card is not for {id}");
    }
    let key = B64
        .decode(card["key"].as_str().context("a card with no key")?)
        .context("a card whose key is not base64")?;
    verify(id, &[CARD, &key[..]].concat(), card["sig"].as_str())
        .context("the card is not signed by the key it is for")?;
    LetterPublic::from_bytes(&key).map_err(|e| anyhow!("the card's key: {e}"))
}

/// Checks that a card is `id`'s own.
pub fn check_card(card: &Value, id: &str) -> Result<()> {
    card_key(card, id).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn postbox() -> (tempfile::TempDir, Postbox) {
        let dir = tempfile::TempDir::new().unwrap();
        let postbox = Postbox::open(dir.path(), SecretKey::generate()).unwrap();
        (dir, postbox)
    }

    #[test]
    fn a_letter_opens_for_its_recipient_and_nobody_else() {
        let (_a, alice) = postbox();
        let (_b, bob) = postbox();
        let (_c, carol) = postbox();
        let (id, sealed) = alice
            .seal(&bob.card(), &bob.id(), json!({"text": "hello"}))
            .unwrap();

        let letter = bob.unseal(&sealed).unwrap();
        assert_eq!(
            (letter.id, letter.from, letter.body),
            (id, alice.id(), json!({"text": "hello"}))
        );
        assert!(carol.unseal(&sealed).is_err());
        assert!(!sealed.contains("hello"));

        // One changed character and it no longer opens.
        let mut bent = sealed.into_bytes();
        let last = bent.len() - 1;
        bent[last] = if bent[last] == b'A' { b'B' } else { b'A' };
        assert!(bob.unseal(&String::from_utf8(bent).unwrap()).is_err());
    }

    #[test]
    fn a_letter_key_survives_a_restart() {
        let dir = tempfile::TempDir::new().unwrap();
        let identity = SecretKey::generate();
        let first = Postbox::open(dir.path(), identity.clone()).unwrap();
        let (_s, sender) = postbox();
        let (_, sealed) = sender.seal(&first.card(), &first.id(), json!(1)).unwrap();
        let again = Postbox::open(dir.path(), identity).unwrap();
        assert!(again.unseal(&sealed).is_ok());
    }

    #[test]
    fn a_card_with_a_swapped_key_is_refused() {
        let (_a, alice) = postbox();
        let (_b, bob) = postbox();
        let (_m, mallory) = postbox();
        // The keeper of the cards hands out its own key under Bob's name.
        let mut swapped = bob.card();
        swapped["key"] = mallory.card()["key"].clone();
        assert!(alice.seal(&swapped, &bob.id(), json!(1)).is_err());
        // Or hands out Mallory's whole card when asked for Bob's.
        assert!(alice.seal(&mallory.card(), &bob.id(), json!(1)).is_err());
        assert!(check_card(&bob.card(), &bob.id()).is_ok());
    }

    #[test]
    fn a_letter_resealed_to_someone_else_is_refused() {
        let (_a, alice) = postbox();
        let (_b, bob) = postbox();
        let (_c, carol) = postbox();
        // Bob opens Alice's letter and seals the signed text again, to Carol,
        // hoping Carol takes it as written to her by Alice.
        let (_, sealed) = alice
            .seal(&bob.card(), &bob.id(), json!({"do": "it"}))
            .unwrap();
        let letter = bob.unseal(&sealed).unwrap();
        let text = serde_json::to_string(&letter).unwrap();
        let signed = json!({"letter": text, "sig": "00".repeat(64)}).to_string();
        let key = card_key(&carol.card(), &carol.id()).unwrap();
        let (encapped, body) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeS::Base,
            &key,
            INFO,
            signed.as_bytes(),
            carol.id().as_bytes(),
        )
        .unwrap();
        let mut bytes = encapped.to_bytes().to_vec();
        bytes.extend_from_slice(&body);
        let refusal = carol.unseal(&B64.encode(bytes)).unwrap_err();
        assert!(
            refusal.to_string().contains("written to someone else"),
            "{refusal}"
        );
    }
}
