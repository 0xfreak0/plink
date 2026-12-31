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

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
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
const CARD: &[u8] = b"plink letter key 2";
/// How many agents' cards a sender remembers the date of.
const MAX_SEEN: usize = 4096;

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
    /// Where the newest card seen for each agent written to is noted.
    seen: PathBuf,
}

/// Writes a file only its owner can read, so that a reader sees all of it
/// or none of it. `Ok(false)` if `keep` is set and the file was already
/// there, in which case it is left as it was.
fn write_private(path: &Path, text: &str, keep: bool) -> std::io::Result<bool> {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}.tmp", hex::encode(rand::random::<[u8; 8]>())));
    let tmp = PathBuf::from(name);
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        if keep {
            // A link, unlike a rename, never replaces what is there.
            match fs::hard_link(&tmp, path) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(e) => Err(e),
            }
        } else {
            fs::rename(&tmp, path).map(|()| true)
        }
    })();
    let _ = fs::remove_file(&tmp);
    written
}

fn read_key(path: &Path) -> Result<Option<LetterSecret>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| path.display().to_string()),
    };
    if fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0) {
        eprintln!(
            "plink: {} can be read by other users; run chmod 600 on it",
            path.display()
        );
    }
    let bytes = hex::decode(text.trim()).context("the letter key is not hex")?;
    LetterSecret::from_bytes(&bytes)
        .map(Some)
        .map_err(|e| anyhow!("the letter key in {}: {e}", path.display()))
}

impl Postbox {
    /// Loads the letter key from `dir/letter.key`, making it on first use.
    pub fn open(dir: &Path, identity: SecretKey) -> Result<Self> {
        let path = dir.join("letter.key");
        let secret = match read_key(&path)? {
            Some(secret) => secret,
            None => {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .with_context(|| dir.display().to_string())?;
                let (secret, _) = XWing::gen_keypair();
                let text = format!("{}\n", hex::encode(secret.to_bytes()));
                // The key appears whole or not at all. If another plink
                // made one in the meantime, that one is the key.
                if write_private(&path, &text, true).with_context(|| path.display().to_string())? {
                    secret
                } else {
                    read_key(&path)?.context("the letter key was removed while it was read")?
                }
            }
        };
        let public = XWing::sk_to_pk(&secret);
        Ok(Self {
            identity,
            secret,
            public,
            seen: dir.join("cards-seen.json"),
        })
    }

    pub fn id(&self) -> String {
        self.identity.public().to_string()
    }

    /// This agent's letter key and the time, signed by its identity key,
    /// for others to seal letters to. Safe to leave with anyone: a holder
    /// cannot swap the key without the signature failing, and a sender
    /// that has seen this card takes no older one in its place.
    pub fn card(&self) -> Value {
        let issued = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.card_at(issued)
    }

    fn card_at(&self, issued: u64) -> Value {
        let key = self.public.to_bytes();
        let signature = self.identity.sign(&card_text(&key, issued));
        json!({
            "id": self.id(),
            "key": B64.encode(key),
            "issued": issued,
            "sig": hex::encode(signature.to_bytes()),
        })
    }

    /// Refuses a card older than the newest one this agent has seen for
    /// `id`, and remembers this one. Whoever keeps the cards could
    /// otherwise go on handing out a key its owner has replaced.
    fn newest(&self, id: &str, issued: u64) -> Result<()> {
        let mut seen: BTreeMap<String, u64> = match fs::read_to_string(&self.seen) {
            Ok(text) => serde_json::from_str(&text).with_context(|| {
                format!(
                    "{} is damaged; remove it to start again",
                    self.seen.display()
                )
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e).with_context(|| self.seen.display().to_string()),
        };
        let before = seen.get(id).copied();
        if before.is_some_and(|before| issued < before) {
            bail!(
                "the card for {id} is older than one seen before; its keeper may be handing out a key that was replaced"
            );
        }
        if before != Some(issued) {
            seen.insert(id.to_owned(), issued);
            // Forget the oldest cards first.
            while seen.len() > MAX_SEEN {
                let Some(oldest) = seen
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(id, _)| id.clone())
                else {
                    break;
                };
                seen.remove(&oldest);
            }
            write_private(&self.seen, &serde_json::to_string(&seen)?, false)
                .with_context(|| self.seen.display().to_string())?;
        }
        Ok(())
    }

    /// Signs `body` as a letter to the owner of `card` and seals it.
    /// Returns the letter's ID and the sealed text.
    pub fn seal(&self, card: &Value, to: &str, body: Value) -> Result<(String, String)> {
        let (key, issued) = card_key(card, to)?;
        self.newest(to, issued)?;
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

/// What the owner of a card signs: its letter key and when it said so.
fn card_text(key: &[u8], issued: u64) -> Vec<u8> {
    [CARD, key, &issued.to_be_bytes()].concat()
}

/// Checks that a card is `id`'s own, and returns the letter key in it and
/// when it was issued.
fn card_key(card: &Value, id: &str) -> Result<(LetterPublic, u64)> {
    if card["id"] != id {
        bail!("the card is not for {id}");
    }
    let key = B64
        .decode(card["key"].as_str().context("a card with no key")?)
        .context("a card whose key is not base64")?;
    let issued = card["issued"]
        .as_u64()
        .context("a card with no date; its owner must publish it again")?;
    verify(id, &card_text(&key, issued), card["sig"].as_str())
        .context("the card is not signed by the key it is for")?;
    let key = LetterPublic::from_bytes(&key).map_err(|e| anyhow!("the card's key: {e}"))?;
    Ok((key, issued))
}

/// Checks that a card is `id`'s own.
pub fn check_card(card: &Value, id: &str) -> Result<()> {
    card_key(card, id).map(|_| ())
}

/// Checks that a card is `id`'s own. Returns it with nothing in it but
/// what the signature covers, and when it was issued.
pub fn clean_card(card: &Value, id: &str) -> Result<(Value, u64)> {
    let (_, issued) = card_key(card, id)?;
    let clean = json!({
        "id": id,
        "key": card["key"],
        "issued": issued,
        "sig": card["sig"],
    });
    Ok((clean, issued))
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
    fn an_older_card_than_one_seen_is_refused() {
        let (_a, alice) = postbox();
        let (_b, bob) = postbox();
        let (old, new) = (bob.card_at(1000), bob.card_at(2000));
        alice.seal(&old, &bob.id(), json!(1)).unwrap();
        alice.seal(&new, &bob.id(), json!(1)).unwrap();
        alice.seal(&new, &bob.id(), json!(1)).unwrap();
        // The keeper of the cards goes back to the one Bob replaced.
        let refusal = alice.seal(&old, &bob.id(), json!(1)).unwrap_err();
        assert!(refusal.to_string().contains("older"), "{refusal}");
        // Nor can it move the date on a card: the date is signed.
        let mut dated = old.clone();
        dated["issued"] = json!(3000);
        assert!(alice.seal(&dated, &bob.id(), json!(1)).is_err());
        let mut undated = old;
        undated.as_object_mut().unwrap().remove("issued");
        assert!(alice.seal(&undated, &bob.id(), json!(1)).is_err());
    }

    #[test]
    fn a_card_is_stored_without_what_its_signature_does_not_cover() {
        let (_b, bob) = postbox();
        let mut card = bob.card();
        card["padding"] = json!("x".repeat(1000));
        let (clean, issued) = clean_card(&card, &bob.id()).unwrap();
        assert_eq!(clean, bob.card_at(issued));
    }

    #[test]
    fn first_runs_at_the_same_time_end_with_one_letter_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().join("home");
        let identity = SecretKey::generate();
        let keys: Vec<Value> = std::thread::scope(|scope| {
            let runs: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let postbox = Postbox::open(&home, identity.clone()).unwrap();
                        postbox.card()["key"].clone()
                    })
                })
                .collect();
            runs.into_iter().map(|run| run.join().unwrap()).collect()
        });
        assert!(keys.iter().all(|key| *key == keys[0]));
        let names: Vec<_> = fs::read_dir(&home)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["letter.key"], "nothing half-written is left");
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&home.join("letter.key")), 0o600);
        assert_eq!(mode(&home), 0o700);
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
        let (key, _) = card_key(&carol.card(), &carol.id()).unwrap();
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
