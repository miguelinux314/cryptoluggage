# Cryptography

All primitives come from the maintained [`cryptography`](https://cryptography.io/) library (and `fido2`);
nothing is hand-rolled.

## Primitives

| Primitive | Used for |
|---|---|
| **AES-256-GCM** | every content row, every keyslot wrap, keyslot `private_info`; each row authenticated against its own identity |
| **Argon2id** | passphrase → key-encryption key. Default 2 GiB, 1 pass, 4 lanes (RFC 9106 "memory not constrained") |
| **HKDF-SHA256** | the master key → the identity seed, with a fixed domain-separation string |
| **ML-DSA-87** (FIPS 204) | the Luggage identity: `cl sign`, rollback records. Its public half is `luggage_id` |
| **SHA-256** | file fingerprints, index digests |
| **CSPRNG** (`secrets`) | the 256-bit master key, all IVs and nonces |
| FIDO2 `hmac-secret` | a non-extractable PRF inside the key |
| TPM 2.0 sealing | the master key sealed to the chip, optionally to PCR state |

## Two derived keys, one job each

```mermaid
flowchart TD
  M["random master key (256 bit)"] -- "AES-256-GCM" --> C["confidentiality:<br/>secrets, files, index, private_info"]
  M -- "HKDF-SHA256" --> I["ML-DSA-87 identity seed"]
  I --> S["integrity / authenticity only:<br/>sign, rollback record"]
  classDef acc fill:#5a2000,stroke:#ff5500,stroke-width:2px;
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
| JSON, not pickle | knowing the key must not also mean code execution in the reader |
| Argon2id | memory-hardness; no per-device exceptions |
| `open` on a missing path raises | a typo must not create an empty vault |
| Atomic re-key and compaction | an interruption leaves the old file or the new, never a mix |
| `backup` uses SQLite's online backup API | a byte copy of an open database may be inconsistent |
| Plaintext exports `0600`, no silent overwrite | see [Limits](limits.md#file-permissions) for Windows |
| Passphrases read into a `bytearray`, then zeroed | a `str` cannot be scrubbed ([Limits](limits.md#memory)) |

## Argon2id and the passphrase

The KDF only matters for passphrase-type slots. The defaults are deliberately generous because cryptoluggage is a
single local tool with no server-side concurrency budget, and secrets are meant to last. They are **not tuned for
constrained devices**. For a device that cannot spare 2 GiB there is the **low-memory** option (`cl create --low-memory`,
`Luggage.create_new(..., low_memory=True)`): 64 MiB and 3 passes, RFC 9106's second recommendation. It makes every guess
about 11 times cheaper for an attacker, so it warns when used and is never the default; see
[Devices with little RAM](../using/passphrase.md#devices-with-little-ram). Other sizes can be passed explicitly as
`argon2_memory_cost_kib` / `argon2_time_cost` / `argon2_parallelism`.

