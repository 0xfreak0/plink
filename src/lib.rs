//! plink: MCP between agents over iroh, with every call checked against a
//! Biscuit grant. See `docs/design.md`.

pub mod audit;
pub mod backoff;
pub mod brain;
pub mod client;
pub mod connect;
pub mod door;
pub mod gate;
pub mod grant;
pub mod ledger;
pub mod letter;
pub mod line;
pub mod lines;
pub mod mailbox;
pub mod net;
pub mod oauth;
pub mod post;
pub mod server;
pub mod strict;
pub mod toolbox;

/// `_meta` key under which a caller presents its grant on each request.
pub const GRANT_META: &str = "plink/grant";
/// `_meta` key under which the gate tells the wrapped server who is calling.
pub const PEER_META: &str = "plink/peer";

/// An invite is a ticket and a grant in one line: `plink:TICKET#GRANT`.
pub fn split_invite(text: &str) -> Option<(&str, &str)> {
    text.strip_prefix("plink:")?.split_once('#')
}
