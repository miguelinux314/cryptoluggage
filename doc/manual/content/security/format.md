# File format

A Luggage is one SQLite database with one table, `token_store(id, token)`.

Only three ids are fixed. Everything else lives at a **random 64-bit id, reassigned on every write**.

| id | Holds | Encrypted |
|---|---|---|
| `-1` | public parameters: salt, KDF and cost, `format_version`, `luggage_id` | no (needed before decryption) |
| `0` | the keyslots (JSON, padded, chained in blocks up to 1 MiB) | yes |
| `1` | the **central index**: `generation`, digest of the keyslots entry, the set of ids in use, logical item → current id, which ids are decoys | yes |
| anything else | secrets, the file tree, file content, and **decoys** | yes, resolved only through the index |

```mermaid
flowchart LR
  P["-1 params<br/>(plain)"] --> K["0 keyslots"]
  K -- master key --> X["1 index"]
  X --> S["secrets (random id)"]
  X --> T["file tree (random id)"]
  X --> B["file blocks (random ids,<br/>doubly linked)"]
  X -. "not listed as decoy" .- Dc["decoys"]
  classDef acc fill:#5a2000,stroke:#ff5500,stroke-width:2px;
  class X acc;
```

- **Structural privacy.** A change to the secrets or the tree writes the real entry to fresh random ids and moves two
  decoys, chosen at random, to fresh ids with fresh random content, so which of the rows that changed are real cannot
  be told from outside. Stored file content stays where it was written.
- **The decoy pool** holds 8 to 32 decoys. A new Luggage starts with 8; see [Deleting](#deleting) for how it grows.
  32 is the cap: four times the starting pool, so that deletes can leave cover behind, at a small and fixed price
  (about 150 KiB of file, and next to no time). A bigger pool would not hide a single write any better: that depends
  on the number of decoys moved per write.
- **The index** is the one entry that is rewritten, whole, on every write.
- **Secrets** are a JSON dictionary of name to text. **No pickle** anywhere.
- **`luggage_id`** is the hex of an ML-DSA-87 public key (5184 hex characters), derived from the master key and never
  stored separately.
- **Large content** is split across a doubly-linked chain of ~4 KiB blocks.
- `format_version` is bound into the authentication of every block.

## Deleting

What is deleted or replaced leaves the file **in the same transaction**: its rows are deleted, and SQLite overwrites
them with zeros (`secure_delete`, set on every connection). After the change, the master key finds nothing of the old
content in the file. This does not reach beyond the file as it is now: older copies (backups, the history kept by a
synced folder) still hold it, and so may blocks that the filesystem or an SSD has not reused yet, including those of
SQLite's rollback journal, which holds the old rows until the change is committed and is then deleted, not wiped.

While the pool is below its cap, a fresh decoy takes the place of each row of a deleted file, so a small delete leaves
the number of rows as it was. Past the cap **the number of rows drops**. Someone who compares copies of the file taken
before and after can see that, and roughly how much was removed (overwriting a long secret with a short one already
showed the same).

## The decoy list

The index lists which rows are decoys, so that a write can pick some without reading everything else. The list is
never taken at its word: a row is deleted as a decoy only after it has been decrypted and found to hold one, a kind of
block that is never part of any content. A file's rows are deleted only if they form a chain exactly as one is written;
anything else makes cryptoluggage follow every chain first and delete only what none of them reaches. Rows it cannot
decrypt or does not recognise are never deleted.

Luggages written before cryptoluggage kept this list, or last written by a version that does not know it (such a
version drops it), have none. The next change by a current version then reads the whole Luggage once, removes the
deleted content that earlier versions left in the file, and records the list.
