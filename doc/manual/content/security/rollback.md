# Rollback detector

The authenticated central index catches rows being deleted, injected or swapped. It cannot catch **the whole file
being replaced by an older, valid, complete copy**: that copy was genuine when made, just stale.

So opening (or re-keying) a Luggage also checks and updates a small **local record**, outside the file:
one snapshot of the Luggage's public info plus the index **generation** counter, signed with the Luggage's
ML-DSA-87 identity.

The record is found by the file's `luggage_id`, which is stored unencrypted. So every open first checks that the ID
is the public identity key of the master key just unlocked, and **refuses** the file if it is not (or is missing):
an older copy cannot dodge its record under another ID. That also covers a TPM keyslot bound to PCRs alone, which does
not depend on the stored ID. Commands that need no key (`cl info` without `--check`, `cl verify`) cannot check it.

```mermaid
flowchart TD
  O[open] --> R{local record<br/>for this luggage_id?}
  R -- none / unverifiable --> N["write fresh record<br/>row: not present (amber)"]
  R -- verifies --> G{file generation<br/>vs recorded}
  G -- "≥" --> V["valid (green)"]
  G -- "<" --> I["invalid (red)<br/>typed ACCEPT to proceed"]
  classDef acc fill:#5a2000,stroke:#ff5500,stroke-width:2px;
  class I acc;
```

| Result | Meaning | Opening |
|---|---|---|
| `valid` | a signed record exists and is at or before this generation | proceeds |
| `not present` | no usable record here: a new machine, cleared state, or a passphrase change since | proceeds; a fresh record is written |
| `invalid` | the record verifies and reports a **higher** generation than the file | stops; type `ACCEPT` (API: `accept_rollback=True`) |

- **Where**: your OS's local per-user config directory (`$XDG_CONFIG_HOME` on Linux), keyed by `luggage_id`, never
  by path. *Local*, not roaming: a synced record could itself be rolled back. The one exception is the
  [web interface's own luggage](../using/gui.md#setting-it-up): its records stay beside it, whatever the environment
  says.
- **Updated** at open time and after a re-key, not on every write.
- **Honest scope**: a local trust anchor, not a cryptographic guarantee. It can only warn if *this machine* has seen
  a newer generation, and it needs the state directory to be outside whatever storage the attacker reaches.
- **The file carries no write counter in plaintext.** The generation lives only inside the encrypted index (and in
  the signed local record), so someone holding the file cannot tell how often it was edited.
- `cl info --check` is the read-only version; the API is `Luggage(..., update_rollback_detector=False)` then
  `check_rollback_detector()`.
