# Security model

!!! warning "Not covered: an open session, or write access"
    While a Luggage is **open**, whoever uses your session (or memory, a keylogger, or your user on a machine with a
    TPM slot) can add or remove keyslots and change the passphrase **without being asked again**. Whoever can **write**
    the file can delete it or roll it back (detected, not prevented). Details [below](#what-is-not-covered) and in
    [Limits](limits.md).

## Goal

**One file holds everything. Anyone may have it.** Eve can read it, copy it, keep every old version of it: it
tells her nothing useful. What matters is only the **keyslots**, and you decide which ones exist and how and when each
can be used.

## Anatomy

A luggage is one SQLite file. It has four kinds of content:

```mermaid
flowchart TB
  F["vault.lug: one SQLite file"]
  F --> C["① open configuration<br/>format · key-derivation settings · salt · public identity<br/><i>readable, on purpose</i>"]
  F --> K["② keyslots<br/>one entry per way in<br/><i>shape readable, contents not</i>"]
  F --> I["③ index<br/><i>encrypted</i>"]
  F --> D["④ chunks at random positions<br/>secrets · file tree · file blocks · decoys<br/><i>encrypted</i>"]
  W["a passphrase, a key, or the TPM"] -- "any ONE" --> K
  K -- "unwraps" --> M(["master key"])
  M -- "decrypts" --> I
  I -- "says where" --> D
  classDef acc fill:#5a2000,stroke:#ff5500,stroke-width:2px;
  class M acc;
```

| Part | What is in it | Readable without a key? |
|---|---|---|
| ① **Open configuration** | format version, the key-derivation settings and salt, the public identity key (`luggage_id`) | **yes**, on purpose: it is needed to start |
| ② **Keyslots** | one entry per way in: the master key, wrapped by what that way in provides, and a small encrypted label (type, device, host, date), padded so every kind looks alike | the entry's shape, yes; the key and the label, **no** |
| ③ **Index** | which random position holds which item | **no** |
| ④ **Chunks** | the secrets, the file tree, the file contents (in ~4 KiB blocks) and **decoys**, each at a random 64-bit position that changes on every write | **no** |

All content is AES-256-GCM under one random **master key**; each block is bound to its own identity, so rows cannot be
swapped or moved unnoticed. Details: [File format](format.md), [Keyslots and the master key](keyslots.md),
[Cryptography](crypto.md).

## Keyslots: what you configure

The master key never changes. Each keyslot holds a copy of it that only its own factor can unwrap, and **any one** opens
the luggage. You choose the factors, and for each one how and when it works:

| Keyslot | What opens it | How and when |
|---|---|---|
| [Passphrase](../using/passphrase.md) | what you know | anywhere, any time; every guess costs one Argon2id run (2 GiB, 4 lanes) |
| [FIDO2 key](../using/fido2.md) | a key you hold | only while it is plugged in and touched, with or without its PIN |
| [TPM](../using/tpm.md) | this machine | on that machine only, and only while its boot state is as when you enrolled it |

Adding or removing one is instant: nothing is re-encrypted. Removing one stops it opening the luggage; it does not undo
anything that a key already extracted.

## What Eve sees

| She can see | She cannot see |
|---|---|
| it is a SQLite file with one table, `token_store` | how many secrets there are, their names or contents |
| its total size, and that most rows are ~4 KiB blocks | the file tree: names, folders, sizes |
| the format version, the key-derivation cost and salt | how many keyslots there are, or of what **type** |
| the public identity key | which blocks are real and which are decoys, or which rows a write really touched |

Copies of one file taken at different times show **which rows changed** between them (real ones and decoys alike), and
how the number of rows moved. What is *in* the rows stays closed. What has been deleted is gone from the current file,
but any older copy still holds it, for whoever has the master key ([Deleting](format.md#deleting)).

??? note "One caveat"
    A passphrase keyslot's key-derivation parameters must be readable to be used, so their *shape* can hint at the likely
    factor category. The explicit type tag is encrypted and padded away; the shape is what remains.

## What she can try

| Attack with only the files | Outcome |
|---|---|
| Brute-force a passphrase offline | one Argon2id run per guess (2 GiB, 4 lanes): the passphrase's own strength is the only variable |
| Use the FIDO2 or TPM keyslot | not possible from a copy: the secret is in the device |
| Quantum computer, now or later | no public-key cryptography protects confidentiality: see [Post-quantum](post-quantum.md) |

**The strength of a luggage at rest is the strength of the weakest passphrase keyslot you keep.** The built-in
strength bar estimates it against this exact derivation cost.

## What is not covered

- **An open luggage.** Your unlocked session, its memory, a keylogger, or your user on a machine with a TPM slot, can
  read everything and **change keys without re-authentication**: add a keyslot of their own, remove yours, change the
  passphrase.
- **Write access to the file.** Someone who can write it cannot read it or forge a working keyslot, but can delete it or
  roll it back to an older valid copy. That is detected only on a machine that has seen the newer one, and only when it
  is opened: see [Rollback](rollback.md).

The whole list is in [Limits](limits.md).

## In this section

| | |
|---|---|
| [Cryptography](crypto.md) | every primitive and where it is used |
| [Post-quantum](post-quantum.md) | algorithm choices against Shor and Grover |
| [Keyslots and the master key](keyslots.md) | envelope encryption, unlock, design choices |
| [Rollback detector](rollback.md) | replacing a file with an older valid copy |
| [Decoys and extra privacy](privacy.md) | random ids, same-size rows, decoys, unlabelled keyslots |
| [File format](format.md) | rows, ids, the central index |
| [Limits](limits.md) | the honest list |
