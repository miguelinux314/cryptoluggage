# Keyslots

::cl-switch::

## Why more than one way in

A luggage has to open for you, and for nobody else, in the situations you really are in. Those differ: you at your
desk, a service that starts at three in the morning, you on a borrowed laptop, you after losing a key. No single kind of
secret suits all of them, so a luggage can have several **keyslots**, each a different way in, and **any one opens it**.

| You want... | Use | Because |
|---|---|---|
| to open it anywhere, and always be able to recover | [a passphrase](passphrase.md) | nothing but what you remember |
| to prove you are present, once | [a hardware key](fido2.md) | it needs your touch (and PIN), and nothing stays on the machine |
| a program on one machine to open it unattended | [the TPM](tpm.md) | the machine itself is the key, and only while its boot state is unchanged |

Most luggages keep a passphrase and add one more. Keyslots are cheap to add and remove, and you decide which ones exist.

A Luggage is encrypted under a random **master key**. Each **keyslot** holds a copy of it, wrapped by one
independent way in. **Any single keyslot opens the whole Luggage**; none is "primary".

| Type | Add with | Needs at unlock | Page |
|---|---|---|---|
| passphrase | `key add --password` (`--pass`) | what you remember | this page |
| FIDO2 key, touch only | `key add --fido2-nopin` | the key plugged in + touch | [FIDO2](fido2.md) |
| FIDO2 key, touch + PIN | `key add --fido2-pin` | the key plugged in + touch + its PIN | [FIDO2](fido2.md) |
| TPM | `key add --tpm-machine`, `--tpm-os`, `--tpm-session` | this machine | [TPM](tpm.md) |
| passkey (WebAuthn) | **web interface** (Keys tab, "passkey"); `key add --passkey` for one on a security key | the passkey in the browser page (`cl gui`); on the command line only if it is on a security key | [Passkeys](#passkeys-webauthn) |

Adding or removing one is **instant** (nothing is re-encrypted), and changing a passphrase rewraps one slot only.

!!! warning "An open Luggage allows key changes without re-authentication"
    Whoever has a Luggage open, in `cl` or in the browser page, can add and remove keyslots and change the passphrase.
    Neither the current passphrase nor the key that opened it is asked for again, however it was opened. What is still
    asked is what the change itself needs: the new passphrase twice, the typed word for an action that cannot be undone,
    and a touch (and PIN) of a security key being enrolled. Do not leave an open Luggage unattended.

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-gui" markdown>

In the **Keyslots** tab the list shows every keyslot of the open luggage with its type and its 6-character id; select one to
see its details. Everything here is stored *inside* the encryption, so the list needs the luggage open.

**Add keyslot** asks which kind: a passphrase, a FIDO2 key (touch only, or touch + PIN), one of the TPM bindings, or a
passkey of this browser. Each kind shows its warning first and asks for what it needs (the [FIDO2](fido2.md) and
[TPM](tpm.md) pages walk through those two). Adding is instant: nothing is re-encrypted.

::gui-shot gui-tpm-kinds.png::

**Remove** takes the selected keyslot away, after asking. It refuses to remove the last one, because a luggage with no
keyslot can never be opened again; add the replacement first.

::gui-shot gui-key-remove.png::

For a passphrase keyslot, **Change passphrase...** asks for the new one twice (with the strength bar) and rewraps that
one slot only; the current passphrase is not asked for, as the open luggage is enough.

::gui-shot gui-pass-slot.png::

::gui-shot gui-pass-change.png::

::gui-shot gui-pass-added.png::

</div>

<div class="cl-pane cl-pane-cli" markdown>

## Command group `key`

```cl-example
$ cl help key
```

### list

`HOST` is the node that created the key (a keyslot made before this field existed shows `-`). Everything here is stored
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

Use the 6-character id, or any unique prefix of 4+ characters. `rm` is short for `remove`. As with every key
change, nothing is asked to authenticate you again: if you lost one way in, you must still be able to clean up its slot.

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

The current passphrase is not asked for: the open Luggage is enough. It changes the passphrase keyslot that opened
the Luggage; opened another way, the only passphrase keyslot there is (or it adds one if there is none, and refuses if
there are several). No `.bak` or other copy is written (the change is one all-or-nothing transaction); the new
passphrase uses the current strongest KDF.

```cl-example
$ cl key pass -h
```

</div>

</div>

## Passkeys (WebAuthn)

A **passkey** keyslot unlocks with a WebAuthn credential through the browser page of `cl gui`, using the `prf` extension:
the authenticator computes 32 bytes from a random per-slot salt, the page hands them to the local server over the loopback
connection, and the server derives the key-encryption key with HKDF. Any authenticator the browser offers works as long as
it supports PRF: a security key, a platform authenticator (Touch ID, Windows Hello, an Android phone) or a synced passkey
(a password manager, iCloud Keychain, Google Password Manager). One that does not is refused when you add it, and nothing is
enrolled. If the authenticator needed a PIN or biometric when you added it, it needs it again to open the Luggage; the
slot records that.

- The credential's relying party is `localhost`, so the page must be open as `http://localhost:10099/` (`cl gui` opens that
  address; the IP address does not work for passkeys). These credentials are separate from the `--fido2-*` ones (relying
  party `cryptoluggage`).
- Add one in the **Keys** tab, "Add key", "passkey (this browser)". The browser asks you to create the passkey and then to
  use it twice (the second use proves it gives the same secret again). Unlock any luggage with "Use passkey"; the page's own
  manager luggage can be protected with one too.
- A synced passkey is only as safe as the account that syncs it, and is lost if that account is. A security key is lost
  with the key. Keep another way in.
- **From the command line**: a passkey that lives on a roaming **security key** also opens with `cl open` (the WebAuthn PRF
  is the key's `hmac-secret` over `SHA-256("WebAuthn PRF" || 0x00 || salt)` for that credential), and `cl key add --passkey`
  creates one there. A platform or synced passkey cannot be used from the command line: `cl open` finds no such credential on
  the plugged-in key and falls back to the passphrase, and a Luggage that has only such a passkey is opened with `cl gui`.
- `cl key list` shows `passkey` with how it opens (touch only, or touch + PIN/biometric) and where it lives
  (security key, this device, or browser). An older cryptoluggage does not know the type: the slot opens nothing there and
  the other slots are unaffected.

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
