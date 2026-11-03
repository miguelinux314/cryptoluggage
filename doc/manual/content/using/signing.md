# Signing

`cl sign` authenticates the **contents of a file** with the Luggage's **ML-DSA-87** identity (FIPS 204,
post-quantum). The Luggage's `luggage_id` *is* the public key, so anyone can verify with **no passphrase and no
Luggage**; producing a signature needs the passphrase.

## Command group `sign`

```cl-example
$ cl help sign
```

### sign

On the command line only the record goes to stdout (info boxes and prompts go to stderr), so `> record.json` saves
exactly it. The signature is stateless: the Luggage remembers nothing about what it signed.

```cl-example
@fresh
! echo "release notes" > report.txt
! cl create vault.lug
$ cl sign vault.lug report.txt > record.json
$ head -c 300 record.json
```

```cl-example
$ cl sign -h
```

### verify

Exits `0` for valid, `1` for invalid. It takes the key three ways: `--luggage-path`, `--public-key HEX`,
`--public-key-file FILE`.

```cl-example
$ cl sign verify report.txt record.json --luggage-path vault.lug
```

```cl-example
$ cl sign verify -h
```

### export-identity

Writes the identity's public key (a bare hex string) to a file, with no passphrase. Give that file to whoever
verifies.

```cl-example
$ cl sign export-identity vault.lug identity.pub
$ cl sign verify report.txt record.json --public-key-file identity.pub
```

```cl-example
$ cl sign export-identity -h
```
