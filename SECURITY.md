# Security policy

plink is a prototype with no external security review. Do not use it to
protect anything of value.

## Reporting a vulnerability

Report privately through GitHub: on the repository page, open
**Security**, then **Report a vulnerability**. Do not open a public issue
for a vulnerability.

Include:

- the plink version or commit;
- what an attacker needs (no grant, a narrow grant, a mailbox, an HTTP
  client of the door, a local user);
- steps or a test that shows the problem.

Expect a first reply within seven days. Fixes land on `main`; there are no
maintained release branches.

## In scope

- A call that reaches the tools without a grant that allows it.
- A grant that can be widened, replayed past its budget or expiry, used by
  another holder, or used after revocation.
- A mailbox reading or forging a letter.
- Access to the door without a valid bearer key or pairing.
- The model's command reading or writing outside its sandbox.
- Keys, grants or tokens exposed through file modes, logs or the record.

## Known limits

The README's [Limitations](README.md#limitations) section lists what plink
does not protect against. A report that restates one of those is not a
vulnerability, unless the behaviour is worse than described.
