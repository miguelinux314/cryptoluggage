# Keyslots and the master key

Envelope encryption, as LUKS does it. Format 2 has it always; format 1 has none.

```mermaid
flowchart LR
  subgraph factors["factors"]
    PW["passphrase<br/>→ Argon2id"]
    RC["recovery code<br/>(a passphrase the machine chose)"]
    FK["FIDO2 hmac-secret"]
    TP["TPM unseal"]
  end
  PW --> K1["keyslot 1<br/>wrap"]
  RC --> K2["keyslot 2<br/>wrap"]
  FK --> K3["keyslot 3<br/>wrap"]
  TP --> K4["keyslot 4<br/>wrap"]
  K1 & K2 & K3 & K4 --> M(["master key<br/>256 random bits"])
  M --> D["secrets · files · index<br/>AES-256-GCM"]
  classDef acc fill:#f9dcdc,color:#1a1a1a,stroke:#d63a3a,stroke-width:2px;
  class M acc;
```

- The **master key** is `secrets.token_bytes(32)`. Nothing derives it; it never changes for the life of the Luggage.
- A **keyslot** holds the master key wrapped (AES-256-GCM) under a key-encryption key from one factor, plus its
  `private_info`: type, device, host and creation time, encrypted under the master key and **padded** to 512 bytes
  then 256-byte steps so every kind of key has the same encrypted length.
- **Unlocking looks nothing up.** The factor's key is tried against *every* slot until one authenticates; a slot the
  factor cannot make sense of is skipped like one that fails. That is what lets the file carry no identification of
  any key or device.

```mermaid
sequenceDiagram
  participant U as you
  participant C as cl
  participant L as vault.lug
  U->>C: passphrase / touch / nothing (TPM)
  C->>L: read public params, keyslot row
  loop each keyslot
    C->>C: derive KEK, try to unwrap
  end
  C->>L: read central index, verify (AES-GCM)
  C->>C: rollback check against local record
  C-->>U: open
```

## Design notes

| | |
|---|---|
| **Part of format 2, not a switch** | one concept fewer: format 2 = AES-256-GCM + authenticated index + keyslots, always |
| **The wrap does not bind the format version** | a future format upgrade can never mean "re-enrol every hardware key, including the one not with you" |
| **The keyslot row is covered by the central index** (by digest) | someone with write access cannot forge a *working* slot (that needs the master key), but a deleted or corrupted one is detected at the next open |
| **No master-key rotation** | it would drop every slot whose device is absent. If the master key itself is suspect, the remedy is a new Luggage |
| **Nothing changes unasked** | a format-1 Luggage keeps its ways until you run `luggage upgrade` |
| **Last slot cannot be removed** | no slot means no way in, ever |
