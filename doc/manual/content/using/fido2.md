# Hardware key (FIDO2)

!!! os "Tested on Linux only"
    Tested with a real key on Linux. On Windows a key is used through Windows' own WebAuthn prompts (a program that is
    not run as administrator cannot talk to a key directly): written for the same keyslot and credential as on Linux, but
    never run on Windows or with a key there. macOS has not been tried. See [Operating systems](platforms.md).

::cl-switch::

## What it is for

A hardware key is a way in that needs **you, physically**: it opens the luggage only while it is plugged in and touched
(and, if you choose, only with its PIN). Nothing that opens the luggage is kept on the computer, so a copy of the file
and a copy of the disk are still useless. That suits a **login you do once and on purpose**: sit down, plug in, touch,
open, done. It does not suit something that must start by itself: use [the TPM](tpm.md) for that.

It is also a good way to carry a strong key without remembering it. Because one key can be enrolled into many
luggages, losing or resetting it affects all of them at once: always keep a [passphrase](passphrase.md) as well.

!!! success "Works on real hardware"
    Enrolment and unlock are tested on a real YubiKey, as well as against the software authenticator in the
    test suite. Still keep another way in: a lost or reset key takes its slots with it.

A FIDO2 key (YubiKey or similar) can be enrolled **alongside** your passphrase. It is used purely as a
non-extractable PRF through the `hmac-secret` extension: the same touch that unlocks a LUKS disk with
`systemd-cryptenroll --fido2-device` derives cryptoluggage's key-encryption key, per Luggage.

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

```text
$ cl key add vault.lug --fido2-nopin
Found: YubiKey 5 NFC (AAGUID ...)
this key has no PIN or biometric capability at all - it will always be touch-only ...
╭──────────────────────────────────────────────────────────────────────────────────────────────────────╮
│ Warning                                                                                              │
│ Opening will need only this key and a touch (no PIN).                                                │
│ • Anyone who can touch it while it is plugged in can open this Luggage.                              │
│ • A lost or reset key disables its slot in every Luggage it was enrolled in, so keep another way in. │
╰──────────────────────────────────────────────────────────────────────────────────────────────────────╯
Type exactly the following to proceed:
TRUST
> TRUST
Enrolled keyslot 9c4e1a. It can now open this Luggage on its own.
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

Open the **Keyslots** tab, press **Add keyslot** and choose **FIDO2 key (touch + PIN)** (or touch only). Read the
warning, **Confirm**, touch the key when it asks, and type its PIN.

::gui-shot gui-fido-warning.png::

::gui-shot gui-fido-pin.png::

::gui-shot gui-fido-added.png::

To open with it, choose it on the unlock screen, touch the key and give the PIN.

::gui-shot gui-fido-unlock.png::

::gui-shot gui-fido-unlock-pin.png::

</div>

</div>


| Fact | Consequence |
|---|---|
| `fido2-nopin` | touch only: possession + touch is the whole boundary. Refused on a key that forces a PIN (`alwaysUv`) |
| `fido2-pin` | touch + the key's PIN. The key must already have a PIN (`ykman fido access change-pin`); cryptoluggage never sets one |
| One PIN per key | there is no separate admin password. A CTAP 2.1 key keeps one secret per mode on the same credential, so each Luggage chooses touch-only or PIN per slot |
| One resident credential per key, shared by every Luggage | **resetting the key kills every FIDO2 slot at once** (`ykman fido reset`, or 8 wrong PINs from *any* application) |
| `key rm` removes this Luggage's wrapped copy only | the credential on the key stays; `ykman fido credentials delete` removes it everywhere |
| Key policy changes | the enrolment says whether the key has a PIN or not. A slot whose recorded mode differs from what the key now does is refused with a clear message; re-enrol it |

`cl open` tries an enrolled key before asking for a passphrase, falling back to the prompt on failure or Ctrl-C. Each FIDO2 slot
carries a public hint of its mode (touch only, or touch + PIN), so a PIN Luggage goes straight to the PIN prompt and one touch; a slot
without the hint (an older file) tries touch-only first, then asks for the PIN and one more touch.

**PIN attempts.** A key blocks after three wrong PINs in a row (until it is replugged) and for good after eight. One wrong
PIN typed here costs it one attempt, however many slots the Luggage has. With two or fewer attempts left, or when the key
wants to be replugged, `cl open` skips its automatic attempt (`--fido2` forces it) and `cl gui` sends the key no PIN at all:
there, touch-only slots still work and there is no way to force a PIN.

| Option | |
|---|---|
| `--no-fido2` / `CRYPTOLUGGAGE_NO_FIDO2=1` | skip the attempt |
| `--fido2` | force it |
| `--fido2-device N` | pick a key when several are connected |
| `CRYPTOLUGGAGE_FIDO2_TIMEOUT=<s>` | touch deadline, default 30 s |
| `cl key list --identify` | touch once and mark the slot this key opens |

A key can also hold a **passkey** keyslot (WebAuthn `prf`, relying party `localhost`), which opens in the browser page of
`cl gui` as well as from the command line: see [Keyslots](keyslots.md#passkeys-webauthn). It is a different credential from the one
above and is added with `cl key add --passkey` (or from the web interface).

Treat a FIDO2-only Luggage as riskier than a passphrase one: keep a passphrase you cannot lose, or enrol a second key.
