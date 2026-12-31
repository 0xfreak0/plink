//! Reaching each other: iroh. An agent is a key; the key is the address.
//!
//! Every endpoint here offers one TLS key exchange, the hybrid
//! X25519MLKEM768, so a connection that is not post-quantum fails. By
//! default nothing is published and no relay is used: the worker's address
//! travels in its ticket.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use biscuit_auth::PrivateKey;
use biscuit_auth::builder::Algorithm;
use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey};
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use iroh_tickets::endpoint::EndpointTicket;
use n0_future::StreamExt;
use rustls::crypto::CryptoProvider;
use tokio::task::JoinSet;

use crate::gate::Gate;

pub const ALPN: &[u8] = b"plink/mcp/1";
/// The mDNS service plink workers announce themselves under on a local
/// network, when asked to.
const LAN_SERVICE: &str = "plink";

/// How an endpoint may be reached, and through whom.
#[derive(Clone, Debug, Default)]
pub struct Reach {
    /// A relay to use, by URL. Its operator sees which keys connect.
    pub relay: Option<String>,
    /// Use the relay only: no socket anyone can dial.
    pub relay_only: bool,
    /// Use n0's public relays and address lookup. They learn who is online
    /// and who dials whom.
    pub n0: bool,
    /// The address to bind, in place of every interface.
    pub bind: Option<SocketAddr>,
    /// Use mDNS on the local network: a worker announces its key and
    /// addresses to everyone there, and a caller can dial a key it knows.
    pub lan: bool,
    /// A port to listen on again, so that a ticket outlives a restart. If
    /// it is taken, any port is used. Ignored with `bind` or `relay_only`.
    pub port: Option<u16>,
}

/// Makes an agent's directory, closed to other users.
pub fn private_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| dir.display().to_string())
}

/// Whether `dir` holds an agent's key. Commands that change a worker's or
/// a door's state ask first, so that a mistyped directory is not quietly
/// made into a new, unused one.
pub fn is_home(dir: &Path) -> bool {
    dir.join("key").is_file()
}

/// Writes a secret to `path` only if nothing is there, whole or not at
/// all, readable by its owner alone. Says whether it was written.
pub fn create_secret(path: &Path, text: &str) -> Result<bool> {
    let name = path.display().to_string();
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        writeln!(file, "{text}")?;
        file.sync_all()?;
        // A hard link fails if the name is taken, so two first runs at
        // once cannot each keep a different key.
        match fs::hard_link(&tmp, path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e),
        }
    })();
    let _ = fs::remove_file(&tmp);
    written.with_context(|| name)
}

/// This agent's key, made on first use and kept in `dir/key`.
pub fn secret_key(dir: &Path) -> Result<SecretKey> {
    let path = dir.join("key");
    if !path.exists() {
        private_dir(dir)?;
        let key = SecretKey::generate();
        if create_secret(&path, &hex::encode(key.to_bytes()))? {
            eprintln!("plink: made a new key in {}", dir.display());
            return Ok(key);
        }
    }
    let text = fs::read_to_string(&path).with_context(|| path.display().to_string())?;
    SecretKey::from_str(text.trim()).map_err(|e| anyhow!("{}: not a key: {e}", path.display()))
}

/// The same key as Biscuit wants it, for signing a hand-off. Valid while an
/// endpoint ID is an Ed25519 key, which is iroh 1.x.
pub fn signing_key(key: &SecretKey) -> Result<PrivateKey> {
    Ok(PrivateKey::from_bytes(&key.to_bytes(), Algorithm::Ed25519)?)
}

pub async fn endpoint(key: SecretKey, reach: &Reach, accept: bool) -> Result<Endpoint> {
    let pinned = reach
        .port
        .filter(|_| reach.bind.is_none() && !reach.relay_only);
    if let Some(port) = pinned
        && let Ok(endpoint) = bind(key.clone(), reach, accept, Some(port)).await
    {
        return Ok(endpoint);
    }
    bind(key, reach, accept, None).await
}

async fn bind(key: SecretKey, reach: &Reach, accept: bool, port: Option<u16>) -> Result<Endpoint> {
    // rustls marks ring's provider deprecated for having no post-quantum
    // group. Only its ciphers and signatures are used here; the one key
    // exchange offered is noq's hybrid.
    #[allow(deprecated)]
    let provider = CryptoProvider {
        kx_groups: vec![noq::crypto::rustls::X25519MLKEM768],
        ..rustls::crypto::ring::default_provider()
    };
    let mut builder = if reach.n0 {
        Endpoint::builder(presets::N0)
    } else {
        Endpoint::builder(presets::Minimal)
    };
    if let Some(url) = &reach.relay {
        let url = RelayUrl::from_str(url).map_err(|e| anyhow!("{url}: not a relay URL: {e}"))?;
        builder = builder.relay_mode(RelayMode::Custom(RelayMap::from(url)));
    }
    builder = builder.crypto_provider(Arc::new(provider)).secret_key(key);
    if accept {
        builder = builder.alpns(vec![ALPN.to_vec()]);
    }
    if reach.relay_only {
        ensure!(
            reach.relay.is_some() || reach.n0,
            "relay-only needs a relay"
        );
        builder = builder.clear_ip_transports();
    } else if let Some(addr) = reach.bind {
        builder = builder
            .clear_ip_transports()
            .bind_addr(addr)
            .map_err(|e| anyhow!("{addr}: {e}"))?;
    } else if let Some(port) = port {
        builder = builder
            .clear_ip_transports()
            .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
            .and_then(|b| b.bind_addr(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))))
            .map_err(|e| anyhow!("port {port}: {e}"))?;
    }
    let endpoint = builder.bind().await.map_err(|e| anyhow!("binding: {e}"))?;
    if reach.lan {
        // Only a worker announces itself; a caller just looks.
        endpoint
            .address_lookup()
            .map_err(|e| anyhow!("{e}"))?
            .add(lan(endpoint.id(), accept)?);
    }
    Ok(endpoint)
}

fn lan(id: EndpointId, advertise: bool) -> Result<MdnsAddressLookup> {
    MdnsAddressLookup::builder()
        .service_name(LAN_SERVICE)
        .advertise(advertise)
        .build(id)
        .map_err(|e| anyhow!("mDNS: {e}"))
}

/// Listens on the local network for `wait` and returns the plink workers
/// that announced themselves. Being found is not being trusted: this says
/// who is there, and a grant from someone you trust says what to do with it.
pub async fn nearby(wait: Duration) -> Result<Vec<EndpointAddr>> {
    let endpoint = endpoint(SecretKey::generate(), &Reach::default(), false).await?;
    let mdns = lan(endpoint.id(), false)?;
    endpoint
        .address_lookup()
        .map_err(|e| anyhow!("{e}"))?
        .add(mdns.clone());
    let mut events = mdns.subscribe().await;
    let mut found = BTreeMap::new();
    let listen = async {
        while let Some(event) = events.next().await {
            match event {
                DiscoveryEvent::Discovered { endpoint_info, .. } => {
                    let addr = endpoint_info.into_endpoint_addr();
                    found.insert(addr.id, addr);
                }
                DiscoveryEvent::Expired { endpoint_id } => {
                    found.remove(&endpoint_id);
                }
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(wait, listen).await;
    endpoint.close().await;
    Ok(found.into_values().collect())
}

/// A ticket for dialling this endpoint: its key and where to find it now.
pub async fn ticket(endpoint: &Endpoint, reach: &Reach) -> Result<String> {
    if reach.relay.is_some() || reach.n0 {
        let online = tokio::time::timeout(Duration::from_secs(15), endpoint.online()).await;
        ensure!(
            online.is_ok() || !reach.relay_only,
            "the relay did not answer"
        );
    }
    let mut addr = endpoint.addr();
    for socket in endpoint.bound_sockets() {
        if !socket.ip().is_unspecified() {
            addr = addr.with_ip_addr(socket);
        }
    }
    Ok(EndpointTicket::new(addr).to_string())
}

/// Reads a ticket, or a bare endpoint ID to be found through a relay or
/// address lookup.
pub fn target(text: &str, reach: &Reach) -> Result<EndpointAddr> {
    let mut addr = match EndpointTicket::from_str(text) {
        Ok(ticket) => EndpointAddr::from(ticket),
        Err(_) => match EndpointId::from_str(text) {
            Ok(id) => EndpointAddr::new(id),
            Err(_) => bail!("{text:?} is neither a ticket nor an endpoint ID"),
        },
    };
    if addr.relay_urls().next().is_none()
        && let Some(url) = &reach.relay
    {
        let url = RelayUrl::from_str(url).map_err(|e| anyhow!("{url}: not a relay URL: {e}"))?;
        addr = addr.with_relay_url(url);
    }
    Ok(addr)
}

/// Dials a worker and opens one MCP conversation. iroh refuses the
/// connection unless the far end holds the key in `addr`.
pub async fn dial(
    endpoint: &Endpoint,
    addr: EndpointAddr,
) -> Result<(Connection, SendStream, RecvStream)> {
    let conn = endpoint
        .connect(addr, ALPN)
        .await
        .map_err(|e| anyhow!("connecting: {e}"))?;
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow!("opening a stream: {e}"))?;
    Ok((conn, send, recv))
}

/// The keys a worker lets connect at all. A grant is still needed for
/// every request; this keeps strangers from getting that far.
pub struct Allow {
    pub any: bool,
    pub ids: Vec<EndpointId>,
    /// A file of endpoint IDs, one per line, read at each connection.
    pub file: PathBuf,
}

impl Allow {
    fn admits(&self, id: &EndpointId) -> bool {
        if self.any || self.ids.contains(id) {
            return true;
        }
        let id = id.to_string();
        fs::read_to_string(&self.file).is_ok_and(|text| text.lines().any(|l| l.trim() == id))
    }

    /// Whether anyone at all can connect.
    pub fn is_empty(&self) -> bool {
        !self.any
            && self.ids.is_empty()
            && !fs::read_to_string(&self.file)
                .is_ok_and(|text| text.lines().any(|l| !l.trim().is_empty()))
    }
}

/// Adds an endpoint ID to a worker's `allow` file, which is read at each
/// connection: a running worker lets the agent in from then on. Says
/// whether the ID was new.
pub fn allow(dir: &Path, id: &EndpointId) -> Result<bool> {
    let path = dir.join("allow");
    let id = id.to_string();
    let listed = fs::read_to_string(&path).unwrap_or_default();
    if listed.lines().any(|l| l.trim() == id) {
        return Ok(false);
    }
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| path.display().to_string())?;
    let lead = if listed.is_empty() || listed.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    file.write_all(format!("{lead}{id}\n").as_bytes())?;
    Ok(true)
}

/// Accepts connections until the endpoint closes or `stop` completes.
/// Each stream a listed peer opens is one session with the gate. On the
/// way out every session is ended and waited for, so that what a session
/// started (a server, a model, a task's directory) is cleaned up before
/// the worker exits.
pub async fn serve(
    endpoint: Endpoint,
    gate: Arc<Gate>,
    allow: Allow,
    stop: impl Future<Output = ()>,
) {
    let allow = Arc::new(allow);
    // Every task, whether for a connection or for a stream, is kept here.
    let tasks = Arc::new(Mutex::new(JoinSet::new()));
    let accept = async {
        while let Some(incoming) = endpoint.accept().await {
            let (gate, allow) = (gate.clone(), allow.clone());
            let streams = tasks.clone();
            let mut set = tasks.lock().unwrap_or_else(|e| e.into_inner());
            while set.try_join_next().is_some() {}
            set.spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let peer = conn.remote_id();
                if !allow.admits(&peer) {
                    eprintln!(
                        "plink: refused {peer}: not on the allow-list (to let it in: plink allow {peer})"
                    );
                    conn.close(VarInt::from_u32(1), b"not on the allow-list");
                    return;
                }
                let peer = peer.to_string();
                while let Ok((send, recv)) = conn.accept_bi().await {
                    // The gate caps conversations, in all and for one peer.
                    let Some(seat) = gate.seat(&peer) else {
                        eprintln!("plink: refused a conversation with {peer}: too many are open");
                        conn.close(VarInt::from_u32(2), b"too many conversations are open");
                        return;
                    };
                    let (gate, peer) = (gate.clone(), peer.clone());
                    streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .spawn(async move {
                            let _seat = seat;
                            if let Err(e) = gate.session(peer, recv, send).await {
                                eprintln!("plink: a session ended early: {e:#}");
                            }
                        });
                }
            });
        }
    };
    tokio::select! {
        () = accept => {}
        () = stop => {}
    }
    let mut set = std::mem::take(&mut *tasks.lock().unwrap_or_else(|e| e.into_inner()));
    set.shutdown().await;
}
