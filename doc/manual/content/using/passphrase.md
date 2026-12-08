# Passphrase

::cl-switch::

A passphrase is the keyslot every luggage starts with. It needs no hardware, works on any machine, and lives in your
head, which makes it the way in you can always carry with you. It is also the **one thing an attacker holding the file
can attack offline**, so its strength is the strength of the luggage at rest (see the
[security model](../security/index.md#what-she-can-try)).

## What it is for

- **The portable way in.** Any computer with cryptoluggage opens the file with it.
- **The way you recover.** Hardware gets lost or reset; a passphrase you can type is what lets you re-enrol it. Keep
  one even when you add other keyslots.
- **Sharing, on purpose.** A second passphrase keyslot lets another person in without telling them yours, and you can
  remove it later without changing yours.

Every passphrase keyslot has its own salt and its own [key derivation](../security/crypto.md) (Argon2id by default,
2 GiB of memory), so two of them never share work, and unlocking a luggage by passphrase takes a moment on purpose.

## Choosing one

The strength bar shown whenever you create or change one is an estimate of the guesses an attacker would need,
against this exact derivation cost, and how long that takes (halved for a quantum attacker). It ignores dictionary
words, so treat it as a floor, not a score. Length beats cleverness: four or five unrelated words are easy to
remember and hard to guess.

To change the one you have, see [Passphrase and export](own-your-data.md#change-the-passphrase).

## Devices with little RAM

By default unlocking a passphrase keyslot takes **2 GiB of memory** for a moment (Argon2id, one pass). A small single-board
computer, an old phone or a tiny virtual machine may not have that to spare, and the unlock then fails for lack of memory.
For those devices, and only those, create the luggage with the low-memory option:

```
cl create vault.lug --low-memory
```

It asks Argon2id for **64 MiB and 3 passes** instead (the second option RFC 9106 recommends when memory is short). Everything
else is the same: the file opens with the same commands, on any machine.

!!! warning "A low-memory luggage is easier to attack"
    The 2 GiB are what make each guess expensive for someone who steals the file, because they have to buy that memory
    for every guess they run in parallel. With 64 MiB and 3 passes every guess costs about **11 times less**. `cl` says so
    when you create one, and its strength bar already counts the lower cost. Pick a longer passphrase to make up for it
    (add a word or two), or protect the luggage with a security key or the TPM instead of a passphrase
    (`cl create vault.lug --fido2-nopin`, `--tpm-machine`; see [keyslots](keyslots.md)), which has nothing to guess.

Good to know:

- It is a choice made **when the luggage is created**, and it is never the default. `cl info vault.lug` shows
  `KDF  argon2id (low-memory)` for such a file.
- Changing the passphrase (`key pass`) **keeps** the low-memory setting, so the file stays openable on the small device.
- A passphrase added later with `key add --pass` gets the default cost: on the small device that slot cannot be opened
  (it runs out of memory), though the first one still can.
- In Python: `Luggage.create_new(path, passphrase, low_memory=True)` does the same and issues a `LowMemoryKdfWarning`.

## Add a second passphrase, and remove one

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

`cl key add vault.lug --pass` adds a passphrase keyslot (two prompts, with the strength bar). `cl key list` shows
every keyslot, and `cl key remove --slot-id` takes the id of the one to go (any unique start of 4 characters or more).

```cl-example
@fresh
! cl create vault.lug
$ cl key add vault.lug --pass
$ cl key list vault.lug
$ cl key remove vault.lug --slot-id <id2>
$ cl key list vault.lug
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

In the **Keyslots** tab press **Add keyslot**, choose **Passphrase** and type the new one twice. Select a keyslot and
press **Remove** to take it away.

::gui-shot gui-pass-added.png::

</div>

</div>

!!! warning "The last keyslot cannot be removed"
    A luggage with no keyslot can never be opened again: the master key is random and nothing else holds it. Add the
    replacement first. Removing a keyslot also does not re-encrypt anything, so it is no remedy for a passphrase that
    someone has already learned: see [Keyslots](keyslots.md#remove).

## A luggage with no passphrase at all

`cl create` can make a luggage whose only way in is a hardware key or the TPM; see
[a luggage with a single hardware keyslot](keyslots.md#a-luggage-with-a-single-hardware-keyslot). With the web interface you can also choose
**No passphrase**, which opens for anyone who has the file: only for data that is not secret.
