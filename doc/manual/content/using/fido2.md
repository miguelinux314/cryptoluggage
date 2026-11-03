# Hardware key (FIDO2)

!!! success "Works on real hardware"
    Enrolment and unlock are tested on a real YubiKey, as well as against the software authenticator in the
    test suite. Still keep another way in: a lost or reset key takes its slots with it.

A FIDO2 key (YubiKey or similar) can be enrolled **alongside** your passphrase. It is used purely as a
non-extractable PRF through the `hmac-secret` extension: the same touch that unlocks a LUKS disk with
`systemd-cryptenroll --fido2-device` derives cryptoluggage's key-encryption key, per Luggage.

```text
$ cl key add vault.lug --fido2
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

| Fact | Consequence |
|---|---|
| Touch-only by default | possession + touch is the whole boundary; set a PIN on the key yourself for more |
| One resident credential per key, shared by every Luggage | **resetting the key kills every FIDO2 slot at once** (`ykman fido reset`, or 8 wrong PINs from *any* application) |
| `key rm` removes this Luggage's wrapped copy only | the credential on the key stays; `ykman fido credentials delete` removes it everywhere |
| `alwaysUv` keys | the enrolment tells you whether the key is always-touch, could gain a PIN later (a risk: the slot would silently stop working), or already needs one |

`cl open` tries an enrolled key before asking for a passphrase, falling back to the prompt on failure or Ctrl-C.

| Option | |
|---|---|
| `--no-fido2` / `CRYPTOLUGGAGE_NO_FIDO2=1` | skip the attempt |
| `--fido2` | force it |
| `--fido2-device N` | pick a key when several are connected |
| `CRYPTOLUGGAGE_FIDO2_TIMEOUT=<s>` | touch deadline, default 30 s |
| `cl key list --identify` | touch once and mark the slot this key opens |

Treat a FIDO2-only Luggage as riskier than a passphrase one: keep a passphrase you cannot lose, or enrol a second key.
