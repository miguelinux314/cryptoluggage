# File format

A Luggage is one SQLite database with one table, `token_store(id, token)`.

## Format 2 (current)

Only three ids are fixed. Everything else lives at a **random 64-bit id, reassigned on every write**.

| id | Holds | Encrypted |
|---|---|---|
| `-1` | public parameters: salt, KDF and cost, `format_version`, `luggage_id` | no (needed before decryption) |
| `0` | the keyslots (JSON, padded, chained in blocks up to 1 MiB) | yes |
| `1` | the **central index**: `generation`, digest of the keyslots entry, the set of ids in use, logical item → current id | yes |
| anything else | secrets, the file tree, file content, and **decoys** | yes, resolved only through the index |

```mermaid
flowchart LR
  P["-1 params<br/>(plain)"] --> K["0 keyslots"]
  K -- master key --> X["1 index"]
  X --> S["secrets (random id)"]
  X --> T["file tree (random id)"]
  X --> B["file blocks (random ids,<br/>doubly linked)"]
  X -. "not listed as decoy" .- Dc["decoys"]
  classDef acc fill:#f9dcdc,color:#1a1a1a,stroke:#d63a3a,stroke-width:2px;
  class X acc;
```

- **Structural privacy.** Every write relocates the real entry *and* a handful of decoys to fresh random ids with
  fresh random content, so a write that changes one secret and a write that changes nothing real look the same.
  Deleting does not shrink the row count: the row is reused as a decoy later.
- **The index** is the one entry that changes on every write, and the first thing relocated when it does.
- **Secrets** are a JSON dictionary of structured `Secret` objects: a type/site plus identities, typed fields and
  attached files. **No pickle** anywhere in format 2.
- **`luggage_id`** is the hex of an ML-DSA-87 public key (5184 hex characters), derived from the master key and never
  stored separately.
- **Large content** is split across a doubly-linked chain of ~4 KiB blocks, so editing part of a file touches only the
  blocks that changed.
- `format_version` is bound into the authentication of every block.

## Format 1 (legacy, read and upgrade only)

Fixed ids: `-1` params (plaintext JSON since 3.1.0), `-2` the secrets dictionary, `-3` the file tree,
non-negative ids for file content. Fernet (AES-128-CBC + HMAC) with a key straight from the passphrase. Always opens,
re-keys and upgrades in place; **creating** one, or one with PBKDF2, is refused. A Luggage from before 3.1.0 needs the
sandboxed `docker/legacy-migrate/migrate-legacy.sh` first, because its parameters row was a pickle.
