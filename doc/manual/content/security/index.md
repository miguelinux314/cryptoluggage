# Security model

!!! warning "Not covered: an open session, or write access"
    While a Luggage is **open**, whoever uses your session (or memory, a keylogger, or your user on a machine with a
    TPM slot) can add or remove keyslots and change the passphrase **without being asked again**. Whoever can **write**
    the file can delete it or roll it back (detected, not prevented). Details [below](#what-is-not-covered) and in
    [Limits](limits.md).

## The horizon

!!! success "What this is built for"
    **Eve has a copy of every resting Luggage you own**: every `.lug` on your disks, in your backups and sync
    folders, on a stolen laptop, for as long as she likes. **She gets nothing of value** from any of them.

She needs one more thing that is not in the files: a passphrase you typed, a hardware key you hold, or this
machine's TPM. The design goal is that *the file alone is worthless*, and that nothing in it ages into
something useful (see [Post-quantum](post-quantum.md)).

```mermaid
flowchart LR
  subgraph rest["At rest (Eve can have all of this)"]
    F1["vault.lug"]
    F2["backups, cloud copies"]
    F3["old versions"]
  end
  subgraph keys["Never in the files"]
    P["passphrase<br/>(in your head)"]
    H["FIDO2 key<br/>(in your hand)"]
    T["TPM<br/>(in this machine)"]
  end
  rest -. "useless alone" .-> X["secrets and files"]
  keys == "any ONE opens" ==> X
  classDef acc fill:#5a2000,stroke:#ff5500,stroke-width:2px;
  class X acc;
```

## What Eve sees in a file

| She can see | She cannot see |
|---|---|
| it is a SQLite file with one `token_store` table | how many secrets, their names or contents |
| its total size | the file tree: names, folders, sizes |
| the format version, the KDF and its cost, the salt | how many keyslots, or of what **type** |
| `luggage_id`, an ML-DSA-87 **public** key | which rows a given write touched, or whether it was a real write |
| that most rows are ~4 KiB blocks | which blocks are real and which are decoys |

All content is AES-256-GCM, each block bound to its own identity, so rows cannot be swapped or moved unnoticed.

Someone who has **several copies of one file taken at different times** learns more than from one: which rows changed
between them (real ones and decoys alike), that rows which stayed put are probably file content, and how the number of
rows moved. It drops when much is deleted, or a long secret becomes a short one
(see [Deleting](format.md#deleting)). What is *in* the rows stays closed to her. What has been deleted is gone from
the current file, but any older copy still holds it, for whoever has the master key.

??? note "One honest caveat"
    A keyslot's public key-derivation parameters must be readable to be used, so their *shape* can hint at the likely
    factor category. The explicit type tag is encrypted and padded away; the shape is what remains.

## What she can try

| Attack with only the files | Outcome |
|---|---|
| Brute-force the passphrase offline | Each guess costs one **Argon2id** run: 2 GiB memory, 4 lanes. Your passphrase entropy is the only variable. |
| Use the FIDO2 or TPM slot | Not possible from a copy: the secret lives in the device. |
| Read secrets from a stolen copy of a *synced* vault | Same as above. Hardware slots are bound to hardware that stays behind. |
| Quantum computer, now or later | No public-key cryptography protects confidentiality; see [Post-quantum](post-quantum.md). |

So **the strength of a Luggage at rest is the strength of the weakest passphrase-type keyslot you keep**.
The built-in passphrase meter shows an estimated bit count and a ballpark time-to-crack against this exact Argon2id
cost, halved for a quantum attacker.

## What is *not* covered

Eve with your **unlocked session or memory**, a keylogger, or your **logged-in user on a machine with a TPM slot**
is a different problem. In particular, **an open Luggage allows key changes without re-authentication**: at your
unlocked session she can add her own keyslot, remove yours or change the passphrase, and is not asked for the
passphrase or your key again. So is someone who can **write** to the file: they cannot read it or forge a working keyslot,
but they can delete it or roll it back (detected, not prevented: see [Rollback](rollback.md)). The list is in
[Limits](limits.md).

## In this section

| | |
|---|---|
| [Cryptography](crypto.md) | every primitive and where it is used |
| [Post-quantum](post-quantum.md) | algorithm choices against Shor and Grover |
| [Keyslots and the master key](keyslots.md) | envelope encryption, unlock, design choices |
| [Rollback detector](rollback.md) | replacing a file with an older valid copy |
| [File format](format.md) | rows, ids, decoys, the central index |
| [Limits](limits.md) | the honest list |
