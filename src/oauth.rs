//! OAuth for the door, for an assistant that will not take a pasted key.
//!
//! The door is both the protected resource and its authorization server,
//! as the MCP authorization spec allows. What is served:
//!
//! - protected resource metadata (RFC 9728) and authorization server
//!   metadata (RFC 8414);
//! - dynamic client registration (RFC 7591);
//! - the authorization code grant with PKCE (S256 only), and refresh.
//!
//! The grant itself, PKCE, redirect matching and the error answers are
//! `oxide-auth`'s. What is written here is what that library leaves to
//! its user: where clients and tokens are kept, the two metadata
//! documents, registration, and how the owner says yes.
//!
//! There is one owner and no accounts. The owner says yes by typing a
//! pairing code into the door's page; `plink door pair LABEL` made that
//! code a few minutes earlier, it works once, and the tokens that come of
//! it act under LABEL. Anyone on the internet can register a client and
//! open the page. Without a code that gets them nothing.
//!
//! Not served: Client ID Metadata Documents (the door would have to fetch
//! addresses a stranger names), token revocation and introspection
//! endpoints, and anything for a client that runs in a browser page.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use oxide_auth::endpoint::{
    AccessTokenFlow, AuthorizationFlow, OwnerConsent, RefreshFlow, Solicitation,
};
use oxide_auth::frontends::simple::endpoint::{FnSolicitor, Generic, Vacant};
use oxide_auth::frontends::simple::extensions::{AddonList, Extended, Pkce};
use oxide_auth::frontends::simple::request::{Body, Request, Response, Status};
use oxide_auth::primitives::authorizer::AuthMap;
use oxide_auth::primitives::generator::{RandomGenerator, TagGrant};
use oxide_auth::primitives::grant::{Extensions, Grant};
use oxide_auth::primitives::issuer::{IssuedToken, Issuer, RefreshedToken, TokenType};
use oxide_auth::primitives::registrar::{
    BoundClient, ClientUrl, ExactUrl, PreGrant, RegisteredUrl, Registrar, RegistrarError,
};
use oxide_auth::primitives::scope::Scope;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

/// The one scope there is. What a token may do is its label's grant.
const SCOPE: &str = "mcp";
/// How long a pairing code works.
pub const PAIRING_MINUTES: i64 = 10;
/// How long an authorization code works. This is `oxide-auth`'s figure,
/// not one that can be set here.
const CODE_MINUTES: i64 = 10;
/// How long a client that holds no tokens is safe from being pushed out
/// by newer registrations: long enough to type a pairing code and trade
/// the authorization code for tokens.
const SETTLING_MINUTES: i64 = PAIRING_MINUTES + CODE_MINUTES;
/// How many clients may register in one minute, all strangers together.
const REGISTRATIONS_A_MINUTE: u32 = 20;
const ACCESS_MINUTES: i64 = 60;
/// A refresh token unused this long stops working.
const REFRESH_DAYS: i64 = 90;
/// Registration is open to strangers, so what it can fill is bounded.
const MAX_CLIENTS: usize = 64;
const MAX_REDIRECTS: usize = 12;

fn digest(secret: &str) -> String {
    hex::encode(Sha256::digest(secret))
}

/// Compares without stopping at the first difference.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn now() -> i64 {
    Utc::now().timestamp()
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

fn time(at: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(at, 0).unwrap_or_default()
}

// ---------------------------------------------------------------------
// What is kept on disk

#[derive(Serialize, Deserialize, Clone)]
struct Client {
    name: String,
    redirects: Vec<String>,
    /// The digest of its secret, when it asked for one.
    secret: Option<String>,
    at: i64,
}

#[derive(Serialize, Deserialize, Clone)]
struct Token {
    label: String,
    client: String,
    redirect: String,
    /// Digests; the tokens themselves are only ever with the client.
    access: String,
    access_until: i64,
    refresh: String,
    refresh_until: i64,
    /// What every refresh token descended from one sign-in carries, so
    /// that one of them used a second time takes the rest with it.
    #[serde(default)]
    family: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct Pairing {
    label: String,
    code: String,
    until: i64,
}

#[derive(Serialize, Deserialize, Default)]
struct Store {
    #[serde(default)]
    clients: BTreeMap<String, Client>,
    #[serde(default)]
    tokens: Vec<Token>,
    #[serde(default)]
    pairing: Vec<Pairing>,
    /// When each label was last unpaired, in milliseconds. A code given
    /// out before then is no longer traded for tokens.
    #[serde(default)]
    unpaired: BTreeMap<String, i64>,
}

fn store_file(dir: &Path) -> PathBuf {
    dir.join("door-oauth.json")
}

fn load(dir: &Path) -> std::io::Result<Store> {
    match fs::read(store_file(dir)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(std::io::Error::other),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Store::default()),
        Err(e) => Err(e),
    }
}

/// Makes the door's directory if it is not there, for its owner only:
/// the record in it holds what assistants asked for.
pub fn private_dir(dir: &Path) -> std::io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

/// Takes the lock under which the door's files are changed, making the
/// directory first. It is let go when what is returned is dropped.
pub fn locked(dir: &Path) -> std::io::Result<File> {
    private_dir(dir)?;
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join("door-oauth.lock"))?;
    lock.lock()?;
    Ok(lock)
}

/// Reads the store, changes it and writes it back, with the file locked
/// against the door and the command line doing so at once.
fn change<T>(dir: &Path, f: impl FnOnce(&mut Store) -> T) -> std::io::Result<T> {
    let _lock = locked(dir)?;
    let mut store = load(dir)?;
    let out = f(&mut store);
    let t = now();
    store.pairing.retain(|p| p.until > t);
    store.tokens.retain(|k| k.refresh_until > t);
    // Once every code from before an unpairing has run out, the time of
    // it has nothing left to refuse.
    let live = (t - (CODE_MINUTES + 1) * 60) * 1000;
    store.unpaired.retain(|_, at| *at > live);
    let tmp = store_file(dir).with_extension("tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&serde_json::to_vec(&store).map_err(std::io::Error::other)?)?;
    file.sync_all()?;
    fs::rename(tmp, store_file(dir))?;
    Ok(out)
}

pub fn plain_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Makes a pairing code for `label` and returns it. Typed into the
/// door's page within a few minutes, it lets one client act as `label`.
pub fn pair(dir: &Path, label: &str) -> Result<String> {
    ensure!(plain_label(label), "a label is letters, digits, - and _");
    let raw = hex::encode(rand::random::<[u8; 10]>());
    let stored = Pairing {
        label: label.to_owned(),
        code: digest(&raw),
        until: now() + PAIRING_MINUTES * 60,
    };
    change(dir, |store| {
        // One code per label at a time.
        store.pairing.retain(|p| p.label != label);
        store.pairing.push(stored);
    })?;
    let groups: Vec<&str> = (0..4).map(|i| &raw[i * 5..i * 5 + 5]).collect();
    Ok(groups.join("-"))
}

/// Takes away every token and pairing code under `label`, and the worth
/// of any authorization code already given out for it. Returns how many
/// tokens went.
pub fn unpair(dir: &Path, label: &str) -> Result<usize> {
    Ok(change(dir, |store| {
        let before = store.tokens.len();
        store.tokens.retain(|t| t.label != label);
        store.pairing.retain(|p| p.label != label);
        store.unpaired.insert(label.to_owned(), now_ms());
        before - store.tokens.len()
    })?)
}

/// The labels that hold tokens.
pub fn paired(dir: &Path) -> Result<Vec<String>> {
    let mut labels: Vec<String> = load(dir)?.tokens.into_iter().map(|t| t.label).collect();
    labels.sort();
    labels.dedup();
    Ok(labels)
}

/// Uses up a pairing code, if it is a good one.
fn redeem(dir: &Path, typed: &str) -> Option<String> {
    let typed: String = typed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let typed = digest(&typed);
    change(dir, |store| {
        let t = now();
        let at = store
            .pairing
            .iter()
            .position(|p| p.until > t && same(&p.code, &typed))?;
        Some(store.pairing.remove(at).label)
    })
    .ok()
    .flatten()
}

// ---------------------------------------------------------------------
// What oxide-auth asks of its user

struct Clients<'a>(&'a Path);

impl Registrar for Clients<'_> {
    fn bound_redirect<'a>(&self, bound: ClientUrl<'a>) -> Result<BoundClient<'a>, RegistrarError> {
        let store = load(self.0).map_err(|_| RegistrarError::PrimitiveError)?;
        let client = store
            .clients
            .get(bound.client_id.as_ref())
            .ok_or(RegistrarError::Unspecified)?;
        // Matched as text: nothing is normalised before comparing.
        let redirect = match &bound.redirect_uri {
            Some(asked) => client.redirects.iter().find(|r| *r == asked.as_str()),
            None if client.redirects.len() == 1 => client.redirects.first(),
            None => None,
        }
        .ok_or(RegistrarError::Unspecified)?;
        let exact = ExactUrl::new(redirect.clone()).map_err(|_| RegistrarError::Unspecified)?;
        Ok(BoundClient {
            client_id: bound.client_id,
            redirect_uri: Cow::Owned(RegisteredUrl::Exact(exact)),
        })
    }

    fn negotiate(
        &self,
        client: BoundClient,
        _scope: Option<Scope>,
    ) -> Result<PreGrant, RegistrarError> {
        Ok(PreGrant {
            client_id: client.client_id.into_owned(),
            redirect_uri: client.redirect_uri.into_owned(),
            scope: scope(),
        })
    }

    fn check(&self, client_id: &str, passphrase: Option<&[u8]>) -> Result<(), RegistrarError> {
        let store = load(self.0).map_err(|_| RegistrarError::PrimitiveError)?;
        let client = store
            .clients
            .get(client_id)
            .ok_or(RegistrarError::Unspecified)?;
        let ok = match (&client.secret, passphrase) {
            (None, None) => true,
            (Some(known), Some(given)) => same(known, &hex::encode(Sha256::digest(given))),
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(RegistrarError::Unspecified)
        }
    }
}

fn scope() -> Scope {
    SCOPE.parse().expect("a plain word is a scope")
}

struct Tokens<'a> {
    dir: &'a Path,
    random: RandomGenerator,
    /// Set when a code was turned down because its label had been
    /// unpaired since: the client's fault to hear of, not the door's.
    unpaired: bool,
}

/// The family a refresh token says it is of. Only someone who has held a
/// refresh token of that family knows the name.
fn family_of(refresh: &str) -> Option<&str> {
    let (family, _) = refresh.strip_prefix("plinkrt_")?.split_once('.')?;
    (!family.is_empty()).then_some(family)
}

impl<'a> Tokens<'a> {
    fn new(dir: &'a Path) -> Self {
        Self {
            dir,
            random: RandomGenerator::new(32),
            unpaired: false,
        }
    }

    /// A new pair of tokens for `grant`, in place of `old` if given.
    fn mint(&mut self, grant: &Grant, old: Option<&str>) -> Result<(String, String, i64), ()> {
        let access = format!("plinkat_{}", self.random.tag(0, grant)?);
        let tag = self.random.tag(1, grant)?;
        let until = now() + ACCESS_MINUTES * 60;
        let mut row = Token {
            label: grant.owner_id.clone(),
            client: grant.client_id.clone(),
            redirect: grant.redirect_uri.to_string(),
            access: digest(&access),
            access_until: until,
            refresh: String::new(),
            refresh_until: now() + REFRESH_DAYS * 86400,
            family: hex::encode(rand::random::<[u8; 16]>()),
        };
        let old = old.map(digest);
        // A code says when it runs out, which is how its age is known.
        let issued = grant.until.timestamp_millis() - CODE_MINUTES * 60_000;
        let mut unpaired = false;
        let done = change(self.dir, |store| {
            match &old {
                // A refresh token is spent when it is used, and the new
                // one stays in its family.
                Some(old) => {
                    let at = store.tokens.iter().position(|t| same(&t.refresh, old))?;
                    let spent = store.tokens.remove(at);
                    if !spent.family.is_empty() {
                        row.family = spent.family;
                    }
                }
                None => {
                    // The owner unpaired the label after saying yes.
                    if store
                        .unpaired
                        .get(&row.label)
                        .is_some_and(|at| issued <= *at)
                    {
                        unpaired = true;
                        return None;
                    }
                    // Signing in again replaces what that client held.
                    store
                        .tokens
                        .retain(|t| t.label != row.label || t.client != row.client);
                }
            }
            let refresh = format!("plinkrt_{}.{tag}", row.family);
            row.refresh = digest(&refresh);
            store.tokens.push(row);
            Some(refresh)
        });
        self.unpaired |= unpaired;
        match done {
            Ok(Some(refresh)) => Ok((access, refresh, until)),
            _ => Err(()),
        }
    }

    /// A refresh token that is not the current one of any sign-in was
    /// either spent or stolen, and there is no telling which holder is
    /// the thief. Everything descended from the same sign-in goes
    /// (RFC 9700, 4.14.2); the client signs in again.
    fn replayed(&self, refresh: &str) {
        let Some(family) = family_of(refresh) else {
            return;
        };
        let of_it = |t: &Token| same(&t.family, family);
        // Nothing is written for a token that names no family here.
        if load(self.dir).is_ok_and(|store| store.tokens.iter().any(of_it)) {
            let _ = change(self.dir, |store| store.tokens.retain(|t| !of_it(t)));
        }
    }

    fn find(&self, pick: impl Fn(&Token) -> Option<i64>) -> Result<Option<Grant>, ()> {
        let store = load(self.dir).map_err(|_| ())?;
        let t = now();
        Ok(store.tokens.iter().find_map(|row| {
            let until = pick(row).filter(|until| *until > t)?;
            Some(Grant {
                owner_id: row.label.clone(),
                client_id: row.client.clone(),
                scope: scope(),
                redirect_uri: row.redirect.parse().ok()?,
                until: time(until),
                extensions: Extensions::new(),
            })
        }))
    }
}

impl Issuer for Tokens<'_> {
    fn issue(&mut self, grant: Grant) -> Result<IssuedToken, ()> {
        let (token, refresh, until) = self.mint(&grant, None)?;
        Ok(IssuedToken {
            token,
            refresh: Some(refresh),
            until: time(until),
            token_type: TokenType::Bearer,
        })
    }

    fn refresh(&mut self, refresh: &str, grant: Grant) -> Result<RefreshedToken, ()> {
        let (token, new, until) = self.mint(&grant, Some(refresh))?;
        Ok(RefreshedToken {
            token,
            refresh: Some(new),
            until: time(until),
            token_type: TokenType::Bearer,
        })
    }

    fn recover_token<'a>(&'a self, token: &'a str) -> Result<Option<Grant>, ()> {
        let token = digest(token);
        self.find(|row| same(&row.access, &token).then_some(row.access_until))
    }

    fn recover_refresh<'a>(&'a self, token: &'a str) -> Result<Option<Grant>, ()> {
        let known = digest(token);
        let found = self.find(|row| same(&row.refresh, &known).then_some(row.refresh_until))?;
        if found.is_none() {
            self.replayed(token);
        }
        Ok(found)
    }
}

// ---------------------------------------------------------------------
// The endpoints

/// What the door hands over of an HTTP request.
pub struct Ask<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub authorization: Option<&'a str>,
    pub body: &'a [u8],
}

/// What it gets back.
pub struct Answer {
    pub status: u16,
    pub content_type: &'static str,
    pub location: Option<String>,
    pub www_authenticate: Option<String>,
    pub body: String,
}

impl Answer {
    fn json(status: u16, body: Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            location: None,
            www_authenticate: None,
            body: body.to_string(),
        }
    }

    fn page(status: u16, body: String) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            location: None,
            www_authenticate: None,
            body,
        }
    }

    fn error(status: u16, error: &str, description: &str) -> Self {
        Self::json(
            status,
            json!({"error": error, "error_description": description}),
        )
    }
}

pub struct OAuth {
    dir: PathBuf,
    /// The door's public address, which is also the issuer.
    issuer: String,
    /// The MCP endpoint's public address: what a token is for.
    resource: String,
    /// Authorization codes. They live a few minutes and are not kept
    /// across a restart.
    codes: Mutex<AuthMap<RandomGenerator>>,
    /// The minute being counted and how many registered in it.
    registered: Mutex<(i64, u32)>,
}

/// The client an `Authorization: Basic` header names.
fn basic_user(header: &str) -> Option<String> {
    let scheme = header.get(..6)?;
    if !scheme.eq_ignore_ascii_case("Basic ") {
        return None;
    }
    let pair = STANDARD.decode(&header[6..]).ok()?;
    let user = pair.split(|b| *b == b':').next()?;
    String::from_utf8(user.to_vec()).ok()
}

fn form(text: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(text.as_bytes())
        .into_owned()
        .collect()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Whether a client may be sent back to this address: over TLS, or to
/// the machine the browser is on.
fn redirect_allowed(uri: &str) -> bool {
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    if url.fragment().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        _ => false,
    }
}

impl OAuth {
    /// `public_url` is where the outside world reaches the door, as the
    /// proxy in front of it is addressed: `https://door.example.com`.
    pub fn new(dir: &Path, public_url: &str, mcp_path: &str) -> Result<Self> {
        let url = Url::parse(public_url).with_context(|| public_url.to_owned())?;
        let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1"));
        ensure!(
            url.scheme() == "https" || (url.scheme() == "http" && local),
            "the public address is https"
        );
        ensure!(
            url.path() == "/" && url.query().is_none() && url.fragment().is_none(),
            "the public address is a scheme and a host, with no path"
        );
        // As a browser and a careful client spell it: lower case, and no
        // port where it is the scheme's own. Both compare it exactly.
        let issuer = url.origin().ascii_serialization();
        Ok(Self {
            dir: dir.to_owned(),
            resource: format!("{issuer}{mcp_path}"),
            issuer,
            codes: Mutex::new(AuthMap::new(RandomGenerator::new(32))),
            registered: Mutex::new((0, 0)),
        })
    }

    /// Whether `path` is one of the sign-in addresses, whatever the
    /// method it is asked with.
    pub fn knows(path: &str) -> bool {
        matches!(
            path,
            "/.well-known/oauth-protected-resource"
                | "/.well-known/oauth-protected-resource/mcp"
                | "/.well-known/oauth-authorization-server"
                | "/register"
                | "/authorize"
                | "/token"
        )
    }

    pub fn origin(&self) -> &str {
        &self.issuer
    }

    /// What a request without a good token is told, so that a client can
    /// find its way to signing in.
    pub fn challenge(&self) -> String {
        format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\", scope=\"{SCOPE}\"",
            self.issuer
        )
    }

    /// Whose access token this is, if it is one of the door's and has
    /// not run out: the label it acts under and the client it was given
    /// to. The store is read each time, so unpairing takes effect at
    /// once.
    pub fn who(&self, token: &str) -> Option<(String, String)> {
        let grant = Tokens::new(&self.dir).recover_token(token).ok()??;
        Some((grant.owner_id, grant.client_id))
    }

    /// Counts one registration against this minute's allowance; `false`
    /// when the allowance is spent.
    fn may_register(&self) -> bool {
        let minute = now() / 60;
        let mut registered = self.registered.lock().unwrap_or_else(|e| e.into_inner());
        if registered.0 != minute {
            *registered = (minute, 0);
        }
        registered.1 += 1;
        registered.1 <= REGISTRATIONS_A_MINUTE
    }

    /// Answers a request if it is one of OAuth's.
    pub fn handle(&self, ask: &Ask) -> Option<Answer> {
        Some(match (ask.method, ask.path) {
            (
                "GET",
                "/.well-known/oauth-protected-resource"
                | "/.well-known/oauth-protected-resource/mcp",
            ) => Answer::json(
                200,
                json!({
                    "resource": self.resource,
                    "authorization_servers": [self.issuer],
                    "scopes_supported": [SCOPE],
                    "bearer_methods_supported": ["header"],
                }),
            ),
            ("GET", "/.well-known/oauth-authorization-server") => Answer::json(
                200,
                json!({
                    "issuer": self.issuer,
                    "authorization_endpoint": format!("{}/authorize", self.issuer),
                    "token_endpoint": format!("{}/token", self.issuer),
                    "registration_endpoint": format!("{}/register", self.issuer),
                    "scopes_supported": [SCOPE],
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported":
                        ["none", "client_secret_basic", "client_secret_post"],
                    "authorization_response_iss_parameter_supported": true,
                }),
            ),
            ("POST", "/register") => self.register(ask.body),
            ("GET" | "POST", "/authorize") => self.authorize(ask),
            ("POST", "/token") => self.token(ask),
            _ => return None,
        })
    }

    /// RFC 8707: a token asked for some other server is not given.
    fn for_us(&self, resource: Option<&String>) -> bool {
        resource.is_none_or(|r| {
            let r = r.trim_end_matches('/');
            r == self.resource || r == self.issuer
        })
    }

    fn register(&self, body: &[u8]) -> Answer {
        let bad = |why: &str| Answer::error(400, "invalid_client_metadata", why);
        let Ok(Value::Object(meta)) = serde_json::from_slice::<Value>(body) else {
            return bad("the body is a JSON object");
        };
        let redirects: Option<Vec<String>> = meta
            .get("redirect_uris")
            .and_then(Value::as_array)
            .and_then(|list| list.iter().map(|v| v.as_str().map(str::to_owned)).collect());
        let Some(redirects) = redirects.filter(|r| !r.is_empty() && r.len() <= MAX_REDIRECTS)
        else {
            return bad("redirect_uris is a short list of addresses");
        };
        if !redirects.iter().all(|r| redirect_allowed(r)) {
            return Answer::error(
                400,
                "invalid_redirect_uri",
                "a redirect address is https, or http on this machine",
            );
        }
        // RFC 7591 has a client that does not say get a secret.
        let method = meta
            .get("token_endpoint_auth_method")
            .and_then(Value::as_str)
            .unwrap_or("client_secret_basic");
        let secret = match method {
            "none" => None,
            "client_secret_basic" | "client_secret_post" => Some(format!(
                "plinkcs_{}",
                hex::encode(rand::random::<[u8; 32]>())
            )),
            _ => return bad("token_endpoint_auth_method is not one the door knows"),
        };
        let name: String = meta
            .get("client_name")
            .and_then(Value::as_str)
            .unwrap_or("an unnamed client")
            .chars()
            .filter(|c| !c.is_control())
            .take(80)
            .collect();
        let id = format!("plinkc_{}", hex::encode(rand::random::<[u8; 16]>()));
        let at = now();
        let client = Client {
            name: name.clone(),
            redirects: redirects.clone(),
            secret: secret.as_deref().map(digest),
            at,
        };
        let full = || {
            Answer::error(
                429,
                "too_many_clients",
                "no room for another client just now; try again in a few minutes",
            )
        };
        if !self.may_register() {
            return Answer::error(
                429,
                "slow_down",
                "too many clients are registering; try again in a minute",
            );
        }
        // The client to forget to make room: the oldest that holds
        // nothing. One that holds tokens is never pushed out, and nor is
        // one young enough to be in the middle of signing in.
        let idle = |store: &Store| {
            store
                .clients
                .iter()
                .filter(|(_, c)| c.at <= at - SETTLING_MINUTES * 60)
                .filter(|(id, _)| store.tokens.iter().all(|t| &t.client != *id))
                .min_by_key(|(_, c)| c.at)
                .map(|(id, _)| id.clone())
        };
        let room = |store: &Store| store.clients.len() < MAX_CLIENTS || idle(store).is_some();
        // Looked at before anything is written, so that being full costs
        // a stranger's request a read and nothing more.
        if load(&self.dir).is_ok_and(|store| !room(&store)) {
            return full();
        }
        let kept = change(&self.dir, |store| {
            if store.clients.len() >= MAX_CLIENTS {
                match idle(store) {
                    Some(idle) => store.clients.remove(&idle),
                    None => return false,
                };
            }
            store.clients.insert(id.clone(), client);
            true
        });
        match kept {
            Ok(true) => {}
            Ok(false) => return full(),
            Err(_) => return Answer::error(500, "server_error", "the client could not be kept"),
        }
        let mut out = json!({
            "client_id": id,
            "client_id_issued_at": at,
            "client_name": name,
            "redirect_uris": redirects,
            "token_endpoint_auth_method": method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": SCOPE,
        });
        if let Some(secret) = secret {
            out["client_secret"] = secret.into();
            out["client_secret_expires_at"] = 0.into();
        }
        Answer::json(201, out)
    }

    fn page(&self, sol: &Solicitation, wrong: bool) -> String {
        let grant = sol.pre_grant();
        let name = load(&self.dir)
            .ok()
            .and_then(|s| s.clients.get(&grant.client_id).map(|c| c.name.clone()))
            .unwrap_or_default();
        let back = grant.redirect_uri.to_url();
        let back = back.host_str().unwrap_or("an unknown address");
        let wrong = if wrong {
            "<p><strong>That code is not one the door is waiting for. Codes work once, for a few minutes.</strong></p>"
        } else {
            ""
        };
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>plink door</title>\
<style>body{{font:16px/1.5 system-ui,sans-serif;max-width:34em;margin:3em auto;padding:0 1em}}\
input{{font:inherit;padding:.4em;width:16em}}button{{font:inherit;padding:.4em 1em}}</style></head><body>\
<h1>Let an assistant in?</h1>\
<p>A client that calls itself <strong>{name}</strong> is asking to use this door. \
If you say yes, you will be sent back to <strong>{back}</strong>, and whoever runs that address will be able to act under the label you paired.</p>\
<p>The name is whatever the client chose to call itself. The address is the part to check.</p>\
<p>To say yes, run <code>plink door pair LABEL</code> on the machine the door runs on and type the code it prints. \
If you did not start this yourself, close this page.</p>{wrong}\
<form method=\"post\"><p><label>Pairing code <input name=\"pairing\" autocomplete=\"off\" autofocus></label></p>\
<p><button name=\"answer\" value=\"yes\">Let it in</button> <button name=\"answer\" value=\"no\">Refuse</button></p></form>\
</body></html>",
            name = escape(&name),
            back = escape(back),
        )
    }

    fn authorize(&self, ask: &Ask) -> Answer {
        let query = form(ask.query.unwrap_or_default());
        if !self.for_us(query.get("resource")) {
            return Answer::page(
                400,
                "<p>This sign-in is for some other server.</p>".to_owned(),
            );
        }
        let posted = (ask.method == "POST").then(|| form(&String::from_utf8_lossy(ask.body)));
        let request = Request {
            query,
            urlbody: HashMap::new(),
            auth: None,
        };
        let solicitor = FnSolicitor(|_: &mut Request, sol: Solicitation| {
            let ask_again = |wrong| {
                OwnerConsent::InProgress(Response {
                    status: Status::Ok,
                    body: Some(Body::Text(self.page(&sol, wrong))),
                    ..Response::default()
                })
            };
            let Some(posted) = &posted else {
                return ask_again(false);
            };
            if posted.get("answer").is_some_and(|a| a == "no") {
                return OwnerConsent::Denied;
            }
            match redeem(&self.dir, posted.get("pairing").map_or("", String::as_str)) {
                Some(label) => OwnerConsent::Authorized(label),
                None => ask_again(true),
            }
        });
        let clients = Clients(&self.dir);
        let mut codes = self.codes.lock().unwrap_or_else(|e| e.into_inner());
        let endpoint = Generic {
            registrar: &clients,
            authorizer: &mut *codes,
            issuer: Vacant,
            solicitor,
            scopes: Vacant,
            response: Vacant,
        };
        let done = AuthorizationFlow::prepare(Extended::extend_with(endpoint, pkce()))
            .and_then(|mut flow| flow.execute(request));
        match done {
            Ok(response) => {
                let mut answer = self.answer(response, "text/html; charset=utf-8");
                // RFC 9207: the client is told who is answering.
                if let Some(location) = answer.location.take() {
                    let mut url = Url::parse(&location).expect("the library made it");
                    url.query_pairs_mut().append_pair("iss", &self.issuer);
                    answer.location = Some(url.into());
                }
                answer
            }
            Err(_) => Answer::page(
                400,
                "<p>This sign-in request is not one the door can answer: the client is not registered here, or it named an address it did not register.</p>".to_owned(),
            ),
        }
    }

    fn token(&self, ask: &Ask) -> Answer {
        let mut body = form(&String::from_utf8_lossy(ask.body));
        if !self.for_us(body.get("resource")) {
            return Answer::error(
                400,
                "invalid_target",
                "this door gives tokens for itself only",
            );
        }
        // A secret sent in the body is the same secret; the library
        // looks for it in the header.
        let mut auth = ask.authorization.map(str::to_owned);
        match auth.as_deref().map(basic_user) {
            None => {
                if let (Some(id), Some(secret)) = (body.get("client_id"), body.get("client_secret"))
                {
                    let pair = STANDARD.encode(format!("{id}:{secret}"));
                    auth = Some(format!("Basic {pair}"));
                    body.remove("client_id");
                }
            }
            // Many clients name themselves in the body as well as in
            // the header. The library takes that for two attempts, so
            // the second is dropped here once it is seen to agree.
            Some(Some(user)) => {
                if body.get("client_id").is_some_and(|id| *id != user) {
                    let mut answer = Answer::error(
                        401,
                        "invalid_client",
                        "client_id in the body is not the client in the Authorization header",
                    );
                    answer.www_authenticate = Some("Basic realm=\"plink door\"".to_owned());
                    return answer;
                }
                body.remove("client_id");
            }
            // Not Basic at all: the library says so.
            Some(None) => {}
        }
        body.remove("client_secret");
        let grant_type = body.get("grant_type").cloned().unwrap_or_default();
        let request = Request {
            query: HashMap::new(),
            urlbody: body,
            auth,
        };
        let clients = Clients(&self.dir);
        let mut tokens = Tokens::new(&self.dir);
        let mut codes = self.codes.lock().unwrap_or_else(|e| e.into_inner());
        let done = match grant_type.as_str() {
            "authorization_code" => {
                let endpoint = Generic {
                    registrar: &clients,
                    authorizer: &mut *codes,
                    issuer: &mut tokens,
                    solicitor: Vacant,
                    scopes: Vacant,
                    response: Vacant,
                };
                AccessTokenFlow::prepare(Extended::extend_with(endpoint, pkce()))
                    .and_then(|mut flow| flow.execute(request))
                    .ok()
            }
            "refresh_token" => {
                let endpoint = Generic {
                    registrar: &clients,
                    authorizer: Vacant,
                    issuer: &mut tokens,
                    solicitor: Vacant,
                    scopes: Vacant,
                    response: Vacant,
                };
                RefreshFlow::prepare(endpoint)
                    .and_then(|mut flow| flow.execute(request))
                    .ok()
            }
            _ => return Answer::error(400, "unsupported_grant_type", "code or refresh"),
        };
        match done {
            Some(response) => self.answer(response, "application/json"),
            None if tokens.unpaired => Answer::error(
                400,
                "invalid_grant",
                "the label was unpaired after this code was given; sign in again",
            ),
            None => Answer::error(500, "server_error", "the door could not answer"),
        }
    }

    fn answer(&self, response: Response, text_type: &'static str) -> Answer {
        let (content_type, body) = match response.body {
            Some(Body::Json(body)) => ("application/json", body),
            Some(Body::Text(body)) => (text_type, body),
            None => (text_type, String::new()),
        };
        Answer {
            status: match response.status {
                Status::Ok => 200,
                Status::Redirect => 302,
                Status::BadRequest => 400,
                Status::Unauthorized => 401,
            },
            content_type,
            location: response.location.map(String::from),
            www_authenticate: response.www_authenticate,
            body,
        }
    }
}

fn pkce() -> AddonList {
    let mut list = AddonList::new();
    // Required, and S256 only: the library takes `plain` only if asked to.
    list.push_code(Pkce::required());
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pairing_code_works_once_and_in_any_spelling() {
        let dir = tempfile::TempDir::new().unwrap();
        let code = pair(dir.path(), "gemini").unwrap();
        assert!(
            !fs::read_to_string(store_file(dir.path()))
                .unwrap()
                .contains(&code.replace('-', ""))
        );
        assert!(redeem(dir.path(), "00000-00000-00000-00000").is_none());
        let shouted = code.to_uppercase().replace('-', " ");
        assert_eq!(redeem(dir.path(), &shouted).as_deref(), Some("gemini"));
        assert!(redeem(dir.path(), &code).is_none(), "used up");
    }

    #[test]
    fn a_pairing_code_runs_out_and_a_new_one_replaces_the_old() {
        let dir = tempfile::TempDir::new().unwrap();
        let first = pair(dir.path(), "gemini").unwrap();
        let second = pair(dir.path(), "gemini").unwrap();
        assert!(redeem(dir.path(), &first).is_none());
        change(dir.path(), |s| s.pairing[0].until = now() + 1).unwrap();
        change(dir.path(), |s| s.pairing[0].until = now() - 1).unwrap();
        assert!(redeem(dir.path(), &second).is_none());
    }

    #[test]
    fn only_tls_or_this_machine_may_be_sent_back_to() {
        assert!(redirect_allowed(
            "https://oauth-redirect.googleusercontent.com/r/app"
        ));
        assert!(redirect_allowed("http://localhost:6274/callback"));
        assert!(redirect_allowed("http://127.0.0.1/cb"));
        for bad in [
            "http://evil.example/cb",
            "javascript:alert(1)",
            "https://ok.example/cb#frag",
            "data:text/html,x",
            "not a url",
        ] {
            assert!(!redirect_allowed(bad), "{bad}");
        }
    }
}
