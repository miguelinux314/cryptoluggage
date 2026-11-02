# Signing

`cl sign` authenticates the **contents of a file** with the Luggage's **ML-DSA-87** identity (FIPS 204,
post-quantum). The Luggage's `luggage_id` *is* the public key, so anyone can verify with **no passphrase and no
Luggage**; producing a signature needs the passphrase. Format 2 only.

```mermaid
flowchart LR
  A[passphrase] --> B[master key] --> C[HKDF] --> D[ML-DSA-87<br/>private key]
  D -- signs --> R["record.json"]
  P["luggage_id<br/>= public key"] -- verifies --> R
  classDef acc fill:#f9dcdc,color:#1a1a1a,stroke:#d63a3a,stroke-width:2px;
  class D acc;
```

```cl-example
@fresh
! echo "release notes" > report.txt
! cl create vault.lug --exit-after-create
$ cl sign vault.lug report.txt > record.json
$ cl sign export-identity vault.lug identity.pub
$ cl sign verify report.txt record.json --public-key-file identity.pub
```

On the command line only the record goes to stdout (info boxes and prompts go to stderr), so `> record.json` saves
exactly it. `verify` exits `0` for valid, `1` for invalid. It takes the key three ways: `--luggage-path`,
`--public-key HEX`, `--public-key-file FILE`.

```cl-example
@fresh
@fails
! echo "release notes" > report.txt
! echo "tampered" > other.txt
! cl create vault.lug --exit-after-create
! cl sign vault.lug report.txt > record.json
! cl sign export-identity vault.lug identity.pub
$ cl sign verify other.txt record.json --public-key-file identity.pub
```

The signature is stateless: the Luggage remembers nothing about what it signed.
