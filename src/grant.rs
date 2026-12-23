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
    let chain = chain_of(&token.context(), |i| token.block_external_key(i))?;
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

struct Chain {
    holder: Holder,
    handoffs: u64,
    budgets: Vec<String>,
}

/// Walks the blocks' contexts: who holds the grant now, after how many
/// hand-offs, and which budgets the blocks declare.
fn chain_of(
    contexts: &[Option<String>],
    external_key: impl Fn(usize) -> Result<Option<PublicKey>, error::Token>,
) -> Result<Chain> {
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
        budgets: first.budgets,
    };
    for i in 1..contexts.len() {
        let Some(note) = note(i)? else { continue };
        chain.budgets.extend(note.budgets);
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
    pub budgets: Vec<String>,
    /// One identifier per block, for revocation and for the record.
    pub ids: Vec<String>,
}

impl Grant {
    /// Checks the token's signatures against the owners this worker trusts,
    /// and its chain of holders.
    pub fn verify(token: &str, owners: &[PublicKey]) -> Result<Self> {
        let token = owners
            .iter()
            .find_map(|owner| Biscuit::from_base64(token, *owner).ok())
            .context("no owner this worker trusts signed the grant")?;
        let chain = chain_of(&token.context(), |i| token.block_external_key(i))?;
        let ids = token
            .revocation_identifiers()
            .iter()
            .map(hex::encode)
            .collect();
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
            .map_err(|e| refusal(e, call.tool))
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

/// A description of a token for a person: its holders, its block
/// identifiers and the Datalog of each block. Checks no signature.
pub fn inspect(token: &str) -> Result<String> {
    let token = UnverifiedBiscuit::from_base64(token)?;
    let contexts = token.context();
    let ids = token.revocation_identifiers();
    let mut out = String::new();
    match chain_of(&contexts, |i| token.block_external_key(i)) {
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
            ids.get(i).map(hex::encode).unwrap_or_default()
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
