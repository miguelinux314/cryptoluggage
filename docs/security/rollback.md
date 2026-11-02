# Rollback detector

The authenticated central index catches rows being deleted, injected or swapped. It cannot catch **the whole file
being replaced by an older, valid, complete copy**: that copy was genuine when made, just stale.

So opening (or re-keying) a format-2 Luggage also checks and updates a small **local record**, outside the file:
one snapshot of the Luggage's public info plus the index **generation** counter, signed with the Luggage's
ML-DSA-87 identity.

```mermaid
flowchart TD
  O[open] --> R{local record<br/>for this luggage_id?}
  R -- none / unverifiable --> N["write fresh record<br/>row: not present (amber)"]
  R -- verifies --> G{file generation<br/>vs recorded}
  G -- "≥" --> V["valid (green)"]
  G -- "<" --> I["invalid (red)<br/>typed ACCEPT to proceed"]
  classDef acc fill:#f9dcdc,color:#1a1a1a,stroke:#d63a3a,stroke-width:2px;
  class I acc;
```

| Result | Meaning | Opening |
|---|---|---|
| `valid` | a signed record exists and is at or before this generation | proceeds |
| `not present` | no usable record here: a new machine, cleared state, or a passphrase change since | proceeds; a fresh record is written |
| `invalid` | the record verifies and reports a **higher** generation than the file | stops; type `ACCEPT` (API: `accept_rollback=True`) |

- **Where**: your OS's local per-user config directory (`$XDG_CONFIG_HOME` on Linux), keyed by `luggage_id`, never
  by path. *Local*, not roaming: a synced record could itself be rolled back.
- **Updated** at open time and after a re-key, not on every write.
- **Honest scope**: a local trust anchor, not a cryptographic guarantee. It can only warn if *this machine* has seen
  a newer generation, and it needs the state directory to be outside whatever storage the attacker reaches.
- `cl info` shows `Generation (advisory)` from the plaintext params. It is forgeable and **never** what the check
  compares; the check re-derives it from the authenticated index.
- `cl info --check` is the read-only version; the API is `Luggage(..., update_rollback_detector=False)` then
  `check_rollback_detector()`.
- Format 1 has no detector.
