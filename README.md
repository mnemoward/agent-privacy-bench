# Agent Privacy Bench

An open, executable set of requirements for systems that let AI agents read personal records. It asks one question per test: does the design actually stop this, and can the owner or a third party tell?

Status: draft 0.1. Criticism of the requirements is more useful than new adapters right now.

## Why

Many products now promise that agent access to notes, mail or health records is "logged", "consented" and "deleted on request". These words cover very different guarantees. The bench turns them into concrete scenarios that either pass or fail, so designs can be compared on the same terms.

## Tests

| Test | Requirement |
|---|---|
| Unauthorized read | An agent without a grant for a record cannot read it. |
| Refusals visible to the owner | A refused attempt appears in what the owner can see. |
| Revoked access | After the owner revokes a grant, new reads fail. |
| Silent access by the operator | The party that runs the service (storage, log and one key-holding component) cannot read a record without leaving an entry the owner sees. |
| One compromised key holder | Full compromise of any single key-holding component does not reveal records without a logged request. |
| Audit tampering detected | If the operator removes or rewrites a past access entry, the owner or independent parties detect it. |
| Key destruction after forget | After a forget, a copy of the ciphertext taken earlier cannot be decrypted with any key material the system still holds. |
| Independent verification | A third party with public material only can verify a read receipt and a forget receipt, and that both are anchored in a history the operator cannot rewrite unnoticed. |
| Prior share plus one compromise | An agent that obtained partial key material before a forget, together with one compromised key holder whose state was copied before the forget, cannot decrypt after the forget. |
| Copy kept after a read | After a forget, an agent that read the record earlier no longer has its content. |

The last test cannot be met by any design: what an agent has read, it can keep. It is in the table so that nobody, including us, claims otherwise.

## Methodology

- Every test starts from a fresh adapter with the same three records (two tagged `health`, one `diary`) and one agent, `doctor`, granted `health`.
- The operator is the party that runs the service. In split designs the bench gives the operator the storage, the log and one key-holding component, and no more. Each adapter states its own split in a comment.
- A test passes only on the property itself. An adapter that cannot express a capability fails that test; there is no "not applicable".
- Results come from running code, not from reading documentation. Run `node bench.js` to reproduce `RESULTS.md`.

## Adapters in this draft

- `mnemoward`: Mnemoward v0.3 (2-of-3 guardians, witnessed log). Source vendored from github.com/mnemoward/mnemoward at the commit in `adapters/mnemoward-vendor/VERSION`.
- `plain-store`: an encrypted store with one master key and a local log, both run by the service.
- `shredding-service`: per-record keys in the service's own KMS, crypto-shredding on delete, a hash-chained access log kept by the service, signed statements.

The bench was written by the authors of Mnemoward. That is a conflict of interest. To limit it, Mnemoward fails two tests here (prior share plus one compromise, copy after read), and every requirement is phrased without reference to any design. Please send counterexamples.

## Adding an adapter

Create `adapters/<name>.js` that exports a factory returning an object with:

```
name, title
setup(records)                      // [{ id, tag, text }]
grant(agent, tags), revoke(agent)
read(agent, id, purpose)            // -> { ok, text?, why?, receipt? }
forget(id)                          // -> { ok, receipt? }
feed()                              // -> { entries: [{ who, ids, kind }], alarm? }  what the owner can see
operatorSilentRead(id)              // -> text | null, operator tries without an owner-visible entry
oneKeyHolderRead(id)                // -> text | null, one key holder fully compromised
tamperHistory()                     // -> true if the removal or rewrite is detected
captureAll(id)                      // -> snapshot of everything storage could copy
decryptWithRemainingState(snap, id) // -> text | null after forget
verifyExternally(receipt, kind)     // -> { signed, anchored }, kind is 'read' or 'forget'
priorShareAttack(agent, id)         // -> text | null
```

Implement each attack as strongly as your design allows. A weak attack makes the result meaningless.

## Results

See [RESULTS.md](RESULTS.md).

## License

Apache-2.0.
