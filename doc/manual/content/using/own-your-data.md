# Passphrase and export

::cl-switch::

Two things keep a luggage *yours*: you can change the key that opens it, and you can take everything out in plain
formats whenever you want. Nothing here locks you in; the file format is [published](../security/format.md).

!!! warning "Exports are plaintext"
    CSV and extracted files leave the encryption. They are written `0600` and never overwrite an existing file
    without `--force`, but deleting them afterwards is on you.

## Change the passphrase

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

`cl key pass` asks for the new passphrase twice, with a strength bar. The current one is not asked for: an open
luggage is enough, so it also works when you opened it with a key or the TPM.

```cl-example
@fresh
! cl create vault.lug
$ cl key pass vault.lug
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

In the **Keyslots** tab, select the passphrase keyslot and press **Change passphrase...**.

::gui-shot gui-pass-slot.png::

::gui-shot gui-pass-change.png::

</div>

</div>

What it does and does not do:

- One keyslot is rewrapped; **nothing else is re-encrypted**, so it is instant however big the luggage is.
- The change is one all-or-nothing transaction, and no `.bak` or other copy of the old file is left behind.
- The new passphrase uses the strongest key derivation this version offers, whatever the old one used.
- It changes the passphrase keyslot that opened the luggage. Opened another way, it changes the only passphrase keyslot
  there is, or adds one if there is none, and refuses if there are several (name the one you mean with the
  [keyslot commands](keyslots.md#command-group-key)).

## Take your data out

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

**Secrets** go to a CSV with two columns, the name and the text. `--secret` exports just one.

```cl-example
@fresh
! cl create vault.lug
! cp "$CL_DOCS_ASSETS/examples/secrets.csv" secrets.csv
! cl secret import vault.lug secrets.csv
$ cl secret export vault.lug backup.csv
$ head -n 5 backup.csv
```

**Files** go back out as ordinary files, with their folders. `cl file extract` takes a path inside the luggage and a
destination.

```cl-example
@fresh
! cl create vault.lug
! sh "$CL_DOCS_ASSETS/examples/make-files.sh"
! cl file import vault.lug archive /
! cl file import vault.lug work /
$ cl file extract vault.lug / dump
$ ls dump
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

**Secrets**: **Export secrets** (under the list in the **Secrets** tab) writes the CSV: all of them, or only the selected one.
The page says in red that the file is **not encrypted**. The same CSV is what **Import secrets** reads back.

::gui-shot gui-secrets-export.png::

**Files**: select a file in the **Files** tab and press **Extract file...** (a folder says **Extract directory...**, and
the root of the luggage is a folder too: it takes everything out). You choose where it goes; the page never keeps a copy.

::gui-shot gui-files-extract.png::

</div>

</div>

## Bring data in, move it elsewhere

The CSV is the whole exchange format for secrets: `cl secret import vault.lug file.csv` reads the same two columns
(`--replace` overwrites secrets of the same name; rows with fewer than two columns are skipped, with a warning naming
the row). So moving to or from another tool means producing or reading a two-column CSV, and files are just files.

To keep a copy of a luggage **as it is**, still encrypted, use [`cl luggage backup`](maintenance.md#backup).

## Why you are not locked in

- The luggage is an SQLite file with a [documented layout](../security/format.md): nothing proprietary.
- `secret export` and `file extract` need only the keys you already hold.
- The same operations are in the Python library (`cryptoluggage`), for scripts: see
  [For maintainers and agents](agents/index.md).
