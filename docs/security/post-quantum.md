# Post-quantum

Short version: **nothing protecting your secrets at rest relies on factoring or discrete logarithms**, so Shor's
algorithm has nothing to break, and there is no recorded-today, readable-tomorrow ("harvest now, decrypt later")
route into a file. What a quantum attacker can do is *halve* symmetric key strength (Grover) and *speed up guessing*;
the first is covered by 256-bit keys, the second is a passphrase-entropy question.

## By primitive

| Primitive | Quantum attack | Effect | Verdict |
|---|---|---|---|
| AES-256-GCM (format 2) | Grover on the key | 2²⁵⁶ → ~2¹²⁸ | **Comfortable**, the reason the master key is 256 bits |
| Master key, 256 random bits | Grover | ~2¹²⁸ | **Comfortable** |
| AES-128-CBC + HMAC (format 1 only) | Grover | ~2⁶⁴ | **Thinnest symmetric margin**: one more reason to `luggage upgrade` |
| SHA-256, HKDF | Grover on preimages, BHT on collisions | ~2¹²⁸ / impractical | Fine: used for digests and derivation, not as the sole barrier |
| Argon2id (passphrase) | Grover over *guesses* | at most a square root of the guess count, and each guess is a 2 GiB memory-hard evaluation | The cost per guess dominates. **Your passphrase entropy is the real variable** |
| Recovery code, 160 random bits | Grover | ~2⁸⁰ guesses | The smallest margin in the design: a fast KDF, 80 post-quantum bits. Beyond any plausible machine; the only slot where it shows |
| ML-DSA-87 (FIPS 204, level 5) | none known | n/a | **Post-quantum by design**; chosen so signatures outlive RSA/ECC |
| RSA / ECC / DH | Shor | broken | **Not used for confidentiality anywhere** |

## Where public-key cryptography does appear

| Where | Role | Exposure |
|---|---|---|
| `luggage_id` / `cl sign` | ML-DSA-87 signatures | post-quantum; forging one would break `sign` and rollback records, **never reveal contents** |
| FIDO2 enrolment and unlock | the `hmac-secret` PRF is symmetric; the key's own credential and the CTAP PIN-protocol handshake use classical elliptic curves **on the local USB link at unlock time** | needs an attacker already on the bus; a copy of the file does not expose it |
| TPM | the master key is sealed inside the chip; the chip's own key hierarchy is classical | hardware-bound, not math-bound: it protects against *copying the file*, and is not a post-quantum claim |

## Conclusions

- **Resting files: nothing to harvest.** Confidentiality is 256-bit symmetric plus passphrase entropy. A future quantum
  computer attacks the passphrase only through Grover, against an Argon2id that does not parallelise cheaply.
- **Pick the passphrase for the quantum case**: the built-in meter already halves its bit estimate. A long random or
  diceware-style phrase, or a recovery code as the only passphrase-type slot, removes the question.
- **Format 2 is the post-quantum posture.** Format 1's AES-128 is the one place Grover bites; upgrading is one command.
- **No PQ key exchange is needed**: the tool is local and single-party, so there is no key agreement to protect.
- The ML-DSA-87 choice means signed records you keep for decades are not at the mercy of Shor either.

!!! note "Not claimed"
    No formal proof, and no third-party audit. The quantum column above is the standard first-order analysis of each
    primitive, not a security reduction for this construction.
