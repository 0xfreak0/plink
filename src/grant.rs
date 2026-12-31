//! Grants: Biscuit tokens that name the key allowed to use them.
//!
//! Biscuit supplies the signatures, the blocks a holder appends offline and
//! the checks. Three things here are plink's own, all carried in each
//! block's free-form context field, which the block's signature covers:
//!
//! - the first block names the holder;
//! - a later block may hand the grant to another holder, and counts only if
//!   it is a third-party block signed by the holder before it;
//! - a block declares the budgets it checks, so the worker knows which
//!   counters to supply and to charge.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow, bail, ensure};
use biscuit_auth::builder::{Algorithm, AuthorizerBuilder, BlockBuilder, Fact, Term};
use biscuit_auth::{AuthorizerLimits, Biscuit, PrivateKey, PublicKey, UnverifiedBiscuit, error};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Most argument leaves the gate will describe to a grant.
pub const MAX_LEAVES: usize = 256;
const MAX_DEPTH: usize = 16;
/// Strings longer than this are not offered to checks; a limit on such an
/// argument therefore refuses the call.
const MAX_STRING: usize = 4096;
/// Longest token the gate will read. A grant with every limit and
/// several hand-offs comes to a few thousand characters.
pub const MAX_TOKEN: usize = 32 << 10;
/// Most blocks in one grant, so that checking one costs a bounded amount.
const MAX_BLOCKS: usize = 32;
/// Most budgets one grant may declare, over all its blocks.
const MAX_BUDGETS: usize = 16;

/// Who may present a grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Holder {
    /// The iroh endpoint ID the grant must be presented from.
    pub id: String,
    /// The Ed25519 key, in hex, that must sign a hand-off to the next holder.
    pub key: String,
}

impl Holder {
    /// The holder for an iroh 1.x endpoint, whose ID is its Ed25519 public
    /// key in hex. This is the one place that assumes so: iroh 2.0 is
    /// announced to change what an endpoint ID is.
    pub fn of_endpoint(id: &str) -> Result<Self> {
        let key = PublicKey::from_bytes_hex(id, Algorithm::Ed25519)
            .map_err(|e| anyhow!("{id:?} is not an endpoint ID: {e}"))?;
        Ok(Self {
            id: id.to_ascii_lowercase(),
            key: key.to_bytes_hex(),
        })
    }
}

/// What plink keeps in a block's context field.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    plink: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    holder: Option<Holder>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    budgets: Vec<String>,
}

/// The limits one block places on a grant.
#[derive(Clone, Debug, Default)]
pub struct Terms {
    /// Tools the grant covers. In the first block these are the rights; in a
    /// later block they narrow the rights to this list.
    pub tools: Vec<String>,
    /// `(tool, pointer, value)`: the argument at this JSON Pointer must equal
    /// the value whenever the tool is called.
    pub exact: Vec<(String, String, Value)>,
    /// `(tool, pointer, prefix)`: the argument must be a string starting so.
    pub prefix: Vec<(String, String, String)>,
    /// `(tool, pointers)`: the tool may be given no argument outside these.
    pub only_args: Vec<(String, Vec<String>)>,
    /// The most bytes one call's arguments may come to, written out as
    /// JSON. With a budget of calls this bounds the total.
    pub max_bytes: Option<u64>,
    /// `(tool, types)`: every content block the tool is given must be of
    /// one of these media types.
    pub content: Vec<(String, Vec<String>)>,
    /// A budget of tool calls.
    pub calls: Option<u64>,
    pub expires: Option<SystemTime>,
    /// The one worker the grant is for.
    pub worker: Option<String>,
    /// How many times the grant may change holder.
    pub max_handoffs: Option<u64>,
}

fn params<const N: usize>(pairs: [(&str, Term); N]) -> HashMap<String, Term> {
    pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

fn scalar(value: &Value) -> Result<Term> {
    match value {
        Value::String(s) => Ok(s.as_str().into()),
        Value::Bool(b) => Ok((*b).into()),
        Value::Number(n) => n
            .as_i64()
            .map(Term::from)
            .context("only whole numbers can be limited"),
        _ => bail!("only strings, whole numbers and booleans can be limited"),
    }
}

fn strings(items: &[String]) -> Term {
    items
        .iter()
        .map(|s| Term::from(s.as_str()))
        .collect::<BTreeSet<_>>()
        .into()
}

/// Builds the block for `terms`. Checks on a tool are written so that they
/// pass while no tool is being called (`listing(true)`), which is how a
/// holder may list tools under a grant that limits one of them.
///
/// Returns the block and the note for its context field, apart, because a
/// first block is built through `BiscuitBuilder`, which takes them apart.
fn block(terms: &Terms, first: bool, holder: Option<&Holder>) -> Result<(BlockBuilder, String)> {
    let none = HashMap::new;
    let mut b = BlockBuilder::new();
    let mut note = Note {
        plink: 1,
        holder: holder.cloned(),
        budgets: Vec::new(),
    };

    if first {
        ensure!(
            !terms.tools.is_empty(),
            "a grant must cover at least one tool"
        );
        for tool in &terms.tools {
            b = b.code_with_params(
                "right({tool});",
                params([("tool", tool.as_str().into())]),
                none(),
            )?;
        }
    } else if !terms.tools.is_empty() {
        b = b.code_with_params(
            "check if listing(true) or tool($t), {tools}.contains($t);",
            params([("tools", strings(&terms.tools))]),
            none(),
        )?;
    }
    for (tool, pointer, value) in &terms.exact {
        b = b.code_with_params(
            "check if listing(true) or tool($t), $t != {tool} or tool({tool}), arg({pointer}, {value});",
            params([
                ("tool", tool.as_str().into()),
                ("pointer", pointer.as_str().into()),
                ("value", scalar(value)?),
            ]),
            none(),
        )?;
    }
    for (tool, pointer, prefix) in &terms.prefix {
        b = b.code_with_params(
            "check if listing(true) or tool($t), $t != {tool} or tool({tool}), arg({pointer}, $v), $v.starts_with({prefix});",
            params([
                ("tool", tool.as_str().into()),
                ("pointer", pointer.as_str().into()),
                ("prefix", prefix.as_str().into()),
            ]),
            none(),
        )?;
    }
    for (tool, pointers) in &terms.only_args {
        b = b.code_with_params(
            "check all tool({tool}), arg_path($p), {pointers}.contains($p);",
            params([
                ("tool", tool.as_str().into()),
                ("pointers", strings(pointers)),
            ]),
            none(),
        )?;
    }
    if let Some(max) = terms.max_bytes {
        let max = i64::try_from(max).context("the size limit is too large")?;
        b = b.code_with_params(
            "check if listing(true) or bytes($n), $n <= {max};",
            params([("max", max.into())]),
            none(),
        )?;
    }
    for (tool, types) in &terms.content {
        b = b.code_with_params(
            "check all tool({tool}), content_type($m), {types}.contains($m);",
            params([("tool", tool.as_str().into()), ("types", strings(types))]),
            none(),
        )?;
    }
    if let Some(calls) = terms.calls {
        let id = hex::encode(rand::random::<[u8; 8]>());
        let max = i64::try_from(calls).context("the call budget is too large")?;
        b = b.code_with_params(
            "check if spent({id}, $n), $n < {max};",
            params([("id", id.as_str().into()), ("max", max.into())]),
            none(),
        )?;
        note.budgets.push(id);
    }
    if let Some(expires) = terms.expires {
        b = b.code_with_params(
            "check if time($t), $t < {expires};",
            params([("expires", expires.into())]),
            none(),
        )?;
    }
    if let Some(worker) = &terms.worker {
        b = b.code_with_params(
            "check if worker({worker});",
            params([("worker", worker.as_str().into())]),
            none(),
        )?;
    }
    if let Some(max) = terms.max_handoffs {
        let max = i64::try_from(max).context("the hand-off limit is too large")?;
        b = b.code_with_params(
            "check if handoffs($n), $n <= {max};",
            params([("max", max.into())]),
            none(),
        )?;
    }
    Ok((b, serde_json::to_string(&note)?))
}

/// Signs a new grant for `holder` with the owner's key.
pub fn issue(owner: &PrivateKey, holder: &Holder, terms: &Terms) -> Result<String> {
    let (first, note) = block(terms, true, Some(holder))?;
    let token = Biscuit::builder().merge(first).context(note).build(owner)?;
    Ok(token.to_base64()?)
}

/// Appends a block that only restricts. Needs no key: anyone holding the
/// token can narrow it, and nobody can widen it.
pub fn narrow(token: &str, terms: &Terms) -> Result<String> {
    let token = UnverifiedBiscuit::from_base64(token)?;
    let (block, note) = block(terms, false, None)?;
    Ok(token.append(block.context(note))?.to_base64()?)
}

/// Hands the grant to `to`, signed by the current holder's key, with
/// `terms` as further limits.
pub fn handoff(token: &str, current: &PrivateKey, to: &Holder, terms: &Terms) -> Result<String> {
    let token = UnverifiedBiscuit::from_base64(token)?;
    let ids = identifiers(token.revocation_identifiers());
    let chain = chain_of(&token.context(), &ids, |i| token.block_external_key(i))?;
    ensure!(
        current.public().to_bytes_hex() == chain.holder.key,
        "this key does not hold the grant; its holder is {}",
        chain.holder.id
    );
    let (block, note) = block(terms, false, Some(to))?;
    let signed = token
        .third_party_request()?
        .create_block(current, block.context(note))?;
    Ok(token
        .append_third_party(&signed.serialize()?)?
        .to_base64()?)
}

/// A budget of calls, and the block that declares it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Budget {
    /// The name the block's check asks for.
    pub id: String,
    /// The identifier of the declaring block, which is what the budget
    /// is counted under: no other block can spend it.
    pub block: String,
}

struct Chain {
    holder: Holder,
    handoffs: u64,
    budgets: Vec<Budget>,
}

fn identifiers(ids: Vec<Vec<u8>>) -> Vec<String> {
    ids.iter().map(hex::encode).collect()
}

/// Walks the blocks' contexts: who holds the grant now, after how many
/// hand-offs, and which budgets the blocks declare. `ids` are the blocks'
/// identifiers, in order.
///
/// A block that needs no key can write anything in its note, so a budget
/// is tied to the block declaring it and may be named once in a grant: a
/// holder cannot charge a budget twice, or one declared somewhere else.
fn chain_of(
    contexts: &[Option<String>],
    ids: &[String],
    external_key: impl Fn(usize) -> Result<Option<PublicKey>, error::Token>,
) -> Result<Chain> {
    ensure!(
        contexts.len() <= MAX_BLOCKS,
        "the grant has more than {MAX_BLOCKS} blocks"
    );
    let mut seen = BTreeSet::new();
    let mut declared = |i: usize, budgets: Vec<String>| -> Result<Vec<Budget>> {
        let block = ids
            .get(i)
            .with_context(|| format!("block {i} has no identifier"))?;
        let mut out = Vec::new();
        for id in budgets {
            let plain = id.len() == 16
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            ensure!(plain, "block {i} declares a budget plink did not name");
            ensure!(
                seen.insert(id.clone()),
                "block {i} declares a budget the grant already has"
            );
            ensure!(
                seen.len() <= MAX_BUDGETS,
                "the grant declares more than {MAX_BUDGETS} budgets"
            );
            let block = block.clone();
            out.push(Budget { id, block });
        }
        Ok(out)
    };
    let note = |i: usize| -> Result<Option<Note>> {
        let Some(text) = contexts.get(i).and_then(Option::as_ref) else {
            return Ok(None);
        };
        let note: Note = serde_json::from_str(text)
            .with_context(|| format!("block {i} carries a note plink cannot read"))?;
        ensure!(note.plink == 1, "block {i} is for another version of plink");
        Ok(Some(note))
    };
    let first = note(0)?.context("this token is not a plink grant")?;
    let mut chain = Chain {
        holder: first.holder.context("the grant names no holder")?,
        handoffs: 0,
        budgets: declared(0, first.budgets)?,
    };
    for i in 1..contexts.len() {
        let Some(note) = note(i)? else { continue };
        chain.budgets.extend(declared(i, note.budgets)?);
        if let Some(next) = note.holder {
            let signer = external_key(i)?
                .with_context(|| format!("block {i} names a holder but no holder signed it"))?;
            ensure!(
                signer.to_bytes_hex() == chain.holder.key,
                "block {i} hands the grant on but its holder did not sign it"
            );
            chain.holder = next;
            chain.handoffs += 1;
        }
    }
    Ok(chain)
}

/// One request, as a grant sees it.
pub struct Call<'a> {
    /// The endpoint ID of the worker doing the checking.
    pub worker: &'a str,
    /// The tool being called, or `None` for a request that calls none.
    pub tool: Option<&'a str>,
    pub arguments: &'a Value,
    /// Calls already charged to each budget the grant declares.
    pub spent: &'a HashMap<String, u64>,
}

/// A grant whose signatures and chain of holders have been checked.
pub struct Grant {
    token: Biscuit,
    pub holder: Holder,
    pub handoffs: u64,
    /// The budgets the grant's blocks declare.
    pub budgets: Vec<Budget>,
    /// One identifier per block, for revocation and for the record.
    pub ids: Vec<String>,
}

impl Grant {
    /// Checks the token's signatures against the owners this worker trusts,
    /// and its chain of holders.
    pub fn verify(token: &str, owners: &[PublicKey]) -> Result<Self> {
        ensure!(
            token.len() <= MAX_TOKEN,
            "the grant is longer than {MAX_TOKEN} characters"
        );
        let token = owners
            .iter()
            .find_map(|owner| Biscuit::from_base64(token, *owner).ok())
            .context("no owner this worker trusts signed the grant")?;
        let ids = identifiers(token.revocation_identifiers());
        let chain = chain_of(&token.context(), &ids, |i| token.block_external_key(i))?;
        Ok(Self {
            token,
            holder: chain.holder,
            handoffs: chain.handoffs,
            budgets: chain.budgets,
            ids,
        })
    }

    /// The identifier budgets are counted under.
    pub fn root(&self) -> &str {
        &self.ids[0]
    }

    /// Runs the grant's checks against one call. `Err` is the reason, in
    /// words the caller's model can read.
    pub fn authorize(&self, call: &Call) -> Result<(), String> {
        self.try_authorize(call)
            .map_err(|e| format!("the grant could not be checked: {e}"))?
            .map_err(|e| {
                let why = refusal(e, call.tool);
                // A limit on types failed on content that could not be
                // read: say what was wrong with the content.
                match content_types(call.arguments) {
                    Err(unreadable) if why.contains("content_type(") => unreadable,
                    _ => why,
                }
            })
    }

    fn try_authorize(&self, call: &Call) -> Result<Result<(), error::Token>> {
        let fact = |name: &str, terms: Vec<Term>| Fact::new(name.to_owned(), terms);
        let handoffs = i64::try_from(self.handoffs)?;
        let mut a = AuthorizerBuilder::new()
            .time()
            .set_limits(AuthorizerLimits {
                max_facts: 4 * MAX_LEAVES as u64,
                max_time: Duration::from_millis(250),
                ..Default::default()
            })
            .fact(fact("worker", vec![call.worker.into()]))?
            .fact(fact("handoffs", vec![handoffs.into()]))?;
        a = match call.tool {
            Some(tool) => a.fact(fact("tool", vec![tool.into()]))?,
            None => a.fact(fact("listing", vec![true.into()]))?,
        };
        let mut leaves = Vec::new();
        flatten(call.arguments, &mut String::new(), 0, &mut leaves).map_err(|e| anyhow!(e))?;
        for (pointer, value) in leaves {
            if let Some(value) = value {
                a = a.fact(fact("arg", vec![pointer.as_str().into(), value]))?;
            }
            a = a.fact(fact("arg_path", vec![pointer.into()]))?;
        }
        if call.tool.is_some() {
            let bytes = i64::try_from(written_len(call.arguments))?;
            a = a.fact(fact("bytes", vec![bytes.into()]))?;
            // Any tool may have an argument called "content". Where it
            // does not read as content blocks it gets a type no grant
            // can name, so a grant that limits types refuses the call
            // and a grant that does not leaves it to the tool.
            let kinds = content_types(call.arguments)
                .unwrap_or_else(|_| BTreeSet::from([UNREADABLE.to_owned()]));
            for kind in kinds {
                a = a.fact(fact("content_type", vec![kind.as_str().into()]))?;
            }
        }
        for (budget, spent) in call.spent {
            let spent = i64::try_from(*spent)?;
            a = a.fact(fact("spent", vec![budget.as_str().into(), spent.into()]))?;
        }
        // Facts from later blocks are not trusted by these policies, so a
        // block cannot give itself a right.
        a = a.code("allow if listing(true); allow if tool($t), right($t); deny if true;")?;
        Ok(a.build(&self.token)?.authorize().map(|_| ()))
    }
}

/// How long a value is when written out as JSON, without writing it.
pub(crate) fn written_len(value: &Value) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    // Counting cannot fail.
    let _ = serde_json::to_writer(&mut count, value);
    count.0
}

/// What the first bytes of some well-known formats say they are.
fn sniff(start: &[u8]) -> Option<&'static str> {
    Some(match start {
        [0x89, b'P', b'N', b'G', ..] => "image/png",
        [0xff, 0xd8, 0xff, ..] => "image/jpeg",
        [b'G', b'I', b'F', b'8', ..] => "image/gif",
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => "image/webp",
        [b'%', b'P', b'D', b'F', ..] => "application/pdf",
        _ => return None,
    })
}

/// The type given to a "content" argument that is not content blocks.
/// It has no slash, so `--content` cannot allow it.
const UNREADABLE: &str = "?";

/// One MCP content block, as the media type it claims and its bytes.
pub struct Block {
    pub kind: String,
    pub bytes: Vec<u8>,
}

/// Reads the MCP content blocks in a call's `content` argument: text,
/// image, audio and embedded resource. A block whose bytes are plainly
/// some other well-known format than it says is refused, so that a limit
/// on types means what it says for those formats.
pub fn content_blocks(arguments: &Value) -> Result<Vec<Block>, String> {
    use base64::Engine;
    let decode = |data: &Value| {
        base64::engine::general_purpose::STANDARD
            .decode(data.as_str().ok_or("a content block has no data")?)
            .map_err(|_| "a content block's data is not Base64".to_owned())
    };
    let blocks = match arguments.get("content") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(blocks)) => blocks,
        Some(_) => return Err("\"content\" is a list of content blocks".to_owned()),
    };
    let mut out = Vec::new();
    for block in blocks {
        let text = |v: &Value| v.as_str().map(|s| s.as_bytes().to_vec());
        let (kind, bytes) = match block["type"].as_str() {
            Some("text") => (
                "text/plain".to_owned(),
                text(&block["text"]).ok_or("a text block has no text")?,
            ),
            Some("image" | "audio") => (
                block["mimeType"]
                    .as_str()
                    .ok_or("a content block has no mimeType")?
                    .to_owned(),
                decode(&block["data"])?,
            ),
            Some("resource") => {
                let resource = &block["resource"];
                match text(&resource["text"]) {
                    Some(bytes) => (
                        resource["mimeType"]
                            .as_str()
                            .unwrap_or("text/plain")
                            .to_owned(),
                        bytes,
                    ),
                    None => (
                        resource["mimeType"]
                            .as_str()
                            .unwrap_or("application/octet-stream")
                            .to_owned(),
                        decode(&resource["blob"])?,
                    ),
                }
            }
            _ => return Err("a content block is text, image, audio or resource".to_owned()),
        };
        let plain = kind.len() <= 100
            && kind
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.+-".contains(&b));
        if !plain {
            return Err("a content block's mimeType is not a media type".to_owned());
        }
        let is = sniff(&bytes);
        let known = [
            "image/png",
            "image/jpeg",
            "image/gif",
            "image/webp",
            "application/pdf",
        ];
        if (is.is_some() || known.contains(&kind.as_str())) && is != Some(kind.as_str()) {
            return Err(format!("a content block says it is {kind} and is not"));
        }
        out.push(Block { kind, bytes });
    }
    Ok(out)
}

fn content_types(arguments: &Value) -> Result<BTreeSet<String>, String> {
    Ok(content_blocks(arguments)?
        .into_iter()
        .map(|b| b.kind)
        .collect())
}

fn refusal(e: error::Token, tool: Option<&str>) -> String {
    use error::{FailedCheck, Logic, Token};
    let checks = match e {
        Token::FailedLogic(Logic::Unauthorized { checks, .. })
        | Token::FailedLogic(Logic::NoMatchingPolicy { checks }) => checks,
        other => return format!("the grant could not be checked: {other}"),
    };
    if checks.is_empty() {
        return match tool {
            Some(tool) => format!("the grant does not cover the tool {tool:?}"),
            None => "the grant does not allow this".to_owned(),
        };
    }
    let mut text = "the grant does not allow this".to_owned();
    for (i, check) in checks.iter().enumerate() {
        let rule = match check {
            FailedCheck::Block(c) => &c.rule,
            FailedCheck::Authorizer(c) => &c.rule,
        };
        let _ = write!(text, "{} {rule}", if i == 0 { ":" } else { ";" });
    }
    text
}

/// Lists an argument value's leaves by JSON Pointer (RFC 6901). A leaf has
/// a term when a check can compare it: a short string, a whole number or a
/// boolean.
fn flatten(
    value: &Value,
    pointer: &mut String,
    depth: usize,
    out: &mut Vec<(String, Option<Term>)>,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("the arguments are nested too deeply".to_owned());
    }
    let mut leaf = |pointer: &str, term: Option<Term>| {
        if out.len() == MAX_LEAVES {
            return Err("the arguments have too many values".to_owned());
        }
        out.push((pointer.to_owned(), term));
        Ok(())
    };
    let mut children: Vec<(String, &Value)> = match value {
        Value::Object(map) if !map.is_empty() => map
            .iter()
            .map(|(k, v)| (k.replace('~', "~0").replace('/', "~1"), v))
            .collect(),
        Value::Array(items) if !items.is_empty() => items
            .iter()
            .enumerate()
            .map(|(i, v)| (i.to_string(), v))
            .collect(),
        // An empty object at the top is a call with no arguments.
        Value::Object(_) if depth == 0 => return Ok(()),
        Value::String(s) if s.len() <= MAX_STRING => return leaf(pointer, Some(s.as_str().into())),
        Value::Bool(b) => return leaf(pointer, Some((*b).into())),
        Value::Number(n) => return leaf(pointer, n.as_i64().map(Term::from)),
        _ => return leaf(pointer, None),
    };
    let base = pointer.len();
    for (key, child) in children.drain(..) {
        pointer.push('/');
        pointer.push_str(&key);
        flatten(child, pointer, depth + 1, out)?;
        pointer.truncate(base);
    }
    Ok(())
}

/// One identifier per block, as a worker's record and `revoke` name
/// them. Checks no signature.
pub fn ids(token: &str) -> Result<Vec<String>> {
    let token = UnverifiedBiscuit::from_base64(token)?;
    Ok(identifiers(token.revocation_identifiers()))
}

/// The ID of the key a token says holds it now. Checks no signature.
pub fn holder(token: &str) -> Result<String> {
    let token = UnverifiedBiscuit::from_base64(token)?;
    let ids = identifiers(token.revocation_identifiers());
    let chain = chain_of(&token.context(), &ids, |i| token.block_external_key(i))?;
    Ok(chain.holder.id)
}

/// A description of a token for a person: its holders, its block
/// identifiers and the Datalog of each block. Checks no signature.
pub fn inspect(token: &str) -> Result<String> {
    let token = UnverifiedBiscuit::from_base64(token)?;
    let contexts = token.context();
    let ids = identifiers(token.revocation_identifiers());
    let mut out = String::new();
    match chain_of(&contexts, &ids, |i| token.block_external_key(i)) {
        Ok(chain) => {
            writeln!(out, "holder:    {}", chain.holder.id)?;
            writeln!(out, "hand-offs: {}", chain.handoffs)?;
        }
        Err(e) => writeln!(out, "not usable: {e:#}")?,
    }
    writeln!(out, "signatures not checked")?;
    for i in 0..token.block_count() {
        writeln!(
            out,
            "\nblock {i}  id {}",
            ids.get(i).map(String::as_str).unwrap_or_default()
        )?;
        if let Some(key) = token.block_external_key(i)? {
            writeln!(out, "signed by {}", key.to_bytes_hex())?;
        }
        if let Some(Some(note)) = contexts.get(i) {
            writeln!(out, "note {note}")?;
        }
        out.push_str(token.print_block_source(i)?.trim_end());
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn leaves_are_named_by_json_pointer() {
        let mut out = Vec::new();
        let args = json!({"path": "a", "opts": {"deep/er": [1, true, null, 1.5]}, "none": {}});
        flatten(&args, &mut String::new(), 0, &mut out).unwrap();
        let pointers: Vec<_> = out.iter().map(|(p, t)| (p.as_str(), t.is_some())).collect();
        assert_eq!(
            pointers,
            [
                ("/none", false),
                ("/opts/deep~1er/0", true),
                ("/opts/deep~1er/1", true),
                ("/opts/deep~1er/2", false),
                ("/opts/deep~1er/3", false),
                ("/path", true),
            ]
        );
    }

    #[test]
    fn too_many_leaves_are_refused() {
        let args = Value::Array(vec![json!(1); MAX_LEAVES + 1]);
        assert!(flatten(&args, &mut String::new(), 0, &mut Vec::new()).is_err());
    }
}
