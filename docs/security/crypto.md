# Cryptography

All primitives come from the maintained [`cryptography`](https://cryptography.io/) library (and `fido2`);
nothing is hand-rolled.

## Primitives

| Primitive | Used for | Format |
|---|---|---|
| **AES-256-GCM** | every content row, every keyslot wrap, keyslot `private_info`; each row authenticated against its own identity | 2 |
| **Argon2id** | passphrase → key-encryption key. Default 2 GiB, 1 pass, 4 lanes (RFC 9106 "memory not constrained") | 1, 2 |
| **HKDF-SHA256** | the master key → the identity seed, with a fixed domain-separation string | 2 |
| **ML-DSA-87** (FIPS 204) | the Luggage identity: `cl sign`, rollback records. Its public half is `luggage_id` | 2 |
| **SHA-256** | file fingerprints, index digests, the recovery-code typo check | 1, 2 |
| **CSPRNG** (`secrets`) | the 256-bit master key, all IVs and nonces | 1, 2 |
| FIDO2 `hmac-secret` | a non-extractable PRF inside the key | 2 |
| TPM 2.0 sealing | the master key sealed to the chip, optionally to PCR state | 2 |
| PBKDF2-HMAC-SHA256 (1 M iterations) | **legacy only**: opening or upgrading old Luggages. Creating one is refused | 1 |
| Fernet (AES-128-CBC + HMAC-SHA256) | **legacy only**: format 1 content | 1 |

## Two derived keys, one job each

```mermaid
flowchart TD
  M["random master key (256 bit)"] -- "AES-256-GCM" --> C["confidentiality:<br/>secrets, files, index, private_info"]
  M -- "HKDF-SHA256" --> I["ML-DSA-87 identity seed"]
  I --> S["integrity / authenticity only:<br/>sign, rollback record"]
  classDef acc fill:#f9dcdc,color:#1a1a1a,stroke:#d63a3a,stroke-width:2px;
  class M acc;
```

The key that decrypts is never the key that signs. A bug or side channel in one capability cannot leak the other. An
earlier third key (a symmetric MAC) was removed: the asymmetric identity does the same job *and* verifies without the
passphrase.

## Decisions, in one line each

| Decision | Why |
|---|---|
| Random master key, wrapped per keyslot | change a passphrase or add a key without re-encrypting |
| No "rotate the master key" operation | rotation would silently drop any keyslot whose device is not at hand |
| JSON, not pickle, in format 2 | knowing the key must not also mean code execution in the reader |
| `format_version` bound into every tag | stops a downgrade to the weaker checks |
| Argon2id by default, PBKDF2 creation refused | memory-hardness; no per-device exceptions |
| Newest format/KDF is the default for *new* files | old files stay readable for ever; the default moves forward |
| `open` on a missing path raises | a typo must not create an empty vault |
| Atomic re-key and compaction | an interruption leaves the old file or the new, never a mix |
| `backup` uses SQLite's online backup API | a byte copy of an open database may be inconsistent |
| Plaintext exports `0600`, no silent overwrite | see [Limits](limits.md#file-permissions) for Windows |
| Passphrases read into a `bytearray`, then zeroed | a `str` cannot be scrubbed ([Limits](limits.md#memory)) |

## Argon2id and the passphrase

The KDF only matters for passphrase-type slots. The defaults are deliberately generous because cryptoluggage is a
single local tool with no server-side concurrency budget, and secrets are meant to last. They are **not tuned for
constrained devices**: on a Raspberry Pi or phone pass explicit `argon2_memory_cost_kib` / `argon2_time_cost` /
`argon2_parallelism` sized to the device, rather than falling back to PBKDF2.

`change_passphrase` and `upgrade_format` move an old Luggage to the current strongest KDF unless told otherwise.
