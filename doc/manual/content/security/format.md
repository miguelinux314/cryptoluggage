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
- **The decoy pool** holds 8 to 32 decoys, and the index lists them: see [Decoys and extra privacy](privacy.md).
- **The index** is the one entry that is rewritten, whole, on every write.
- **Secrets** are a JSON dictionary of name to text. **No pickle** anywhere.
- **`luggage_id`** is the hex of an ML-DSA-87 public key (5184 hex characters), derived from the master key and never
  stored separately.
- **Large content** is split across a doubly-linked chain of ~4 KiB blocks.
- `format_version` is bound into the authentication of every block.

## Deleting

What is deleted or replaced leaves the file **in the same transaction**: its rows are deleted, and SQLite overwrites
them with zeros (`secure_delete`, set on every connection). That alone is not enough: when SQLite has moved rows
between its pages earlier, a piece of a removed row (still encrypted) can be left in the unused part of a page. Only a
rebuilt file has none ([compaction](../using/maintenance.md#compact)): the copy replaces the file, and the master key
then finds nothing of the old content in it.

The file is rebuilt **at once** after a keyslot revocation or a passphrase change, and after a delete or an overwrite in
a Luggage smaller than 50 MiB. **A bigger one waits**, because rebuilding copies all of it: until 25 deletes and
overwrites have piled up, or 10 % of the file is free, whoever can open the Luggage and examines the file can find
pieces of what was removed. `--purge` on `secret rm` and `file rm`, `lug.purge()` and `cl compact` rebuild it right away.

**Not on Windows**, where compaction is not available yet: there such pieces can stay. They can also stay if the process is killed, or the rebuild fails (no room for the copy: a warning says so),
until a later rebuild. None of this reaches beyond the file as it is now: older copies (backups, the history kept by a
synced folder) still hold it, and so may blocks that the filesystem or an SSD has not reused yet, including those of
SQLite's rollback journal, which holds the old rows until the change is committed and is then deleted, not wiped.

While the pool is below its cap, a fresh decoy takes the place of each row of a deleted file, so a small delete leaves
the number of rows as it was. Past the cap **the number of rows drops**. Someone who compares copies of the file taken
before and after can see that, and roughly how much was removed (overwriting a long secret with a short one already
showed the same).
