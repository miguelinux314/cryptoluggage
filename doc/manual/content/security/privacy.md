# Decoys and extra privacy

The cryptography keeps the contents closed. These mechanisms are built into every luggage to keep
**the shape** of what is inside closed too: how much there is, what it is, which parts a write really touched, and which
keys exist. None of them is a setting: they are always on.

## What each one is for

| Mechanism | Hides | How |
|---|---|---|
| **Random row ids** | what a row is, and which rows belong together | only three ids are fixed (parameters, keyslots, index); every other row sits at a random 64-bit id that is **reassigned on every write** |
| **Rows all the same size** | whether a row is a secret, a file block or a decoy, and how big a secret is | each row holds 4,032 bytes of plaintext, padded with random bytes, so a decoy, a tiny secret and a nearly full block are the same length once encrypted |
| **Decoys** | which of the rows that changed are real | a pool of rows that hold nothing; every write moves some of them too (below) |
| **A central index, rewritten whole** | which rows a write really changed | the one place that says what each row is is itself one row, replaced on every write |
| **Keyslots that name nothing** | how many keys there are, and of what kind | the kind and device of a key are encrypted and padded to the same length for every type; unlocking tries the factor against every slot |
| **Deleting for real** | what you deleted | the old rows leave the file in the same transaction, overwritten with zeros |

## Decoys

A **decoy** is a row of random-looking data that holds nothing. It is the same size as every other row, so nothing in
the file tells it from a real one.

- **Every write moves two decoys.** The real entry (the secrets, or the file tree) is written to a fresh random id, and
  two decoys picked at random are rewritten to fresh ids with fresh random content. Someone who compares two copies of
  the file sees several rows change and cannot tell which of them mattered. Stored file content stays where it was
  written.
- **The pool is 8 to 32 decoys.** A new luggage starts with 8. 32 is the cap, four times the start, so that deletes can
  leave cover behind at a small and fixed price: about 150 KiB of file and next to no time. A bigger pool would not hide
  one write any better: that depends on the number of decoys moved per write.
- **Deleting does not shrink the file at once.** While the pool is below its cap, a fresh decoy takes the place of each
  row of a deleted file, so a small delete leaves the number of rows as it was. Past the cap **the number of rows
  drops**: see [Deleting](format.md#deleting).

## The decoy list

The index lists which rows are decoys, so that a write can pick some without reading everything else. The list is
never taken at its word: a row is deleted as a decoy only after it has been decrypted and found to hold one, a kind of
block that is never part of any content. A file's rows are deleted only if they form a chain exactly as one is written;
anything else makes cryptoluggage follow every chain first and delete only what none of them reaches. Rows it cannot
decrypt or does not recognise are never deleted.

Luggages written before cryptoluggage kept this list, or last written by a version that does not know it (such a
version drops it), have none. The next change by a current version then reads the whole Luggage once, removes the
deleted content that earlier versions left in the file, and records the list.

## Keyslots that carry no label

A keyslot holds the master key wrapped under one factor, plus a small record of what it is (type, device, host and
creation time). That record is encrypted under the master key and padded, so every kind of key has the same encrypted
length. Unlocking looks no slot up: the factor is tried against all of them until one authenticates. So the file does
not say how many keys it has, or whether they are passphrases, hardware keys or TPM bindings. See
[Keyslots and the master key](keyslots.md).

## What these do not hide

- **That rows changed.** Copies of one file taken at different times show *which rows* changed, real and decoy alike, and
  how the number of rows moved.
- **The size.** The total size, and that most rows are about 4 KiB, are visible.
- **Old copies.** Anything deleted is gone from the current file, but a backup or a synced folder's history still holds it.
- **A shape hint in a passphrase slot.** Its key-derivation parameters must be readable to be used, so their *shape* can
  hint at the factor category.

What an attacker holding the file can and cannot see is in [the model](index.md#what-eve-sees); the whole list is in
[Limits](limits.md).
