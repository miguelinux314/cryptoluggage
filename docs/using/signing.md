# Signing

`cl sign` authenticates the **contents of a file** with the Luggage's **ML-DSA-87** identity (FIPS 204,
post-quantum). The Luggage's `luggage_id` *is* the public key, so anyone can verify with **no passphrase and no
Luggage**; producing a signature needs the passphrase. Format 2 only.

```cl-example
@fresh
! echo "release notes" > report.txt
! cl create vault.lug --exit-after-create
$ cl sign vault.lug report.txt > record.json
$ cl sign verify report.txt record.json --luggage-path vault.lug
```

On the command line only the record goes to stdout (info boxes and prompts go to stderr), so `> record.json` saves
exactly it. `verify` exits `0` for valid, `1` for invalid. It takes the key three ways: `--luggage-path`,
`--public-key HEX`, `--public-key-file FILE`.

The signature is stateless: the Luggage remembers nothing about what it signed.
