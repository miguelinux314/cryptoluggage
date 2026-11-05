# Keyslots

A Luggage is encrypted under a random **master key**. Each **keyslot** holds a copy of it, wrapped by one
independent way in. **Any single keyslot opens the whole Luggage**; none is "primary".

| Type | Add with | Needs at unlock | Page |
|---|---|---|---|
| passphrase | `key add --password` (`--pass`) | what you remember | this page |
| FIDO2 key, touch only | `key add --fido2-nopin` | the key plugged in + touch | [FIDO2](fido2.md) |
| FIDO2 key, touch + PIN | `key add --fido2-pin` | the key plugged in + touch + its PIN | [FIDO2](fido2.md) |
| TPM | `key add --tpm-machine`, `--tpm-os`, `--tpm-session` | this machine | [TPM](tpm.md) |

Adding or removing one is **instant** (nothing is re-encrypted), and changing a passphrase rewraps one slot only.

## Command group `key`

```cl-example
$ cl help key
```

### list

`HOST` is the node that created the key (Luggages from before 4.0.1 show `-`). Everything here is stored
*inside* the encryption: `key list` needs the passphrase.

```cl-example
@fresh
! cl create vault.lug
$ cl key add vault.lug --pass
$ cl key list vault.lug
```

```cl-example
$ cl key list -h
```

### add

Adds a keyslot: `--password` (short `--pass`) for a second passphrase, or one of the hardware options in the table
above. With no option it walks you through the choice. The hardware kinds are covered in [FIDO2](fido2.md) and
[TPM](tpm.md); the example above added a passphrase one.

```cl-example
$ cl key add -h
```


### remove

Use the 6-character id, or any unique prefix of 4+ characters. `rm` is short for `remove`. No passphrase is
asked again: if you lost one way in, you must still be able to clean up its slot.

!!! warning "The last keyslot cannot be removed"
    A Luggage with no keyslot is unopenable for ever: the master key is random, there is nothing to fall back to.
    Enroll the replacement first.

!!! note "Removing is not rotating"
    Revoking a slot removes a way *in*. It does not re-encrypt the Luggage, so it is no remedy for a key someone
    already extracted. If the master key is what you fear is compromised, make a new Luggage (`luggage backup`).

```cl-example
$ cl key remove -h
```

### pass

```cl-example
@fresh
! cl create vault.lug
$ cl key pass vault.lug
```

No `.bak` or other copy is written (the change is one all-or-nothing transaction); the new passphrase uses the current strongest KDF.

```cl-example
$ cl key pass -h
```


## A Luggage with a single hardware keyslot

A Luggage can be born with no passphrase at all, its only keyslot being a FIDO2 key or the TPM:

```
cl create secrets.lug --fido2-nopin    # or --fido2-pin
cl create secrets.lug --tpm-machine    # or --tpm-os
```

With `--tpm-machine` / `--tpm-os` you type `HARDWARE` first; with `--fido2-nopin` / `--fido2-pin` the touch is the confirmation (a warning is shown first). A lost or reset key (or a TPM reset, or a firmware / boot-chain change for
`--tpm-machine` / `--tpm-os`) means the data is gone for good. A session-only TPM slot is not offered (it would die at the next reboot).
The new keyslot is proven to open the file on its own before the temporary passphrase used while creating is removed;
if anything fails, the new file is deleted. Opening it later needs no passphrase.

## Typed confirmations

Risky actions make you type one word, shown on screen: `REMOVE`, `OPEN`, `TRUST`, `HARDWARE`, `LOSE`, `NOPASS`, `INSTALL`,
`ACCEPT`, and the TPM levels `MACHINE`, `OS`, `REBOOT`, `PERMANENT`. `--force` skips it where offered.
