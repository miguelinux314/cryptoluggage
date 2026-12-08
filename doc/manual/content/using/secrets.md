# Secrets

::cl-switch::

A secret is a **name** and a piece of **text**; the usual shape is `key: value` lines (`user: me`, `pass: ...`).
Names can contain spaces; a `/` in a name is only a convention for grouping (`secret ls` lines them up).
The `[n]` index can be used instead of the name anywhere a name is accepted.

A secret is stored encrypted and read back only when you ask: listing shows names, never values.

## Keep a secret, find it, show it

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

Open the luggage, write the secret in the editor (`Ctrl+S` saves; the example shows the key where it was pressed), list by pattern, and
read it back.

```cl-example
@fresh
! cl create vault.lug
$ cl open vault.lug
^ secret set example.org
^| user: me@example.org{enter}pass: correct-horse-1{enter}{ctrl+s}
^ secret ls *.org
^ quit
$ cl secret cat vault.lug example.org
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

**New secret** asks for a name and opens an editor; **Save** stores it. Search by name in the list, select the secret and
press **Show** to read it. **Copy...** copies the value of one `name: value` line (`user:`, `pass:`, ...): it asks which when
there are several, and copies the only one at once. Clicking a name in the shown text copies its value too. The clipboard
is cleared after 20 s when the browser allows it.

::gui-shot gui-secret-copy.png::

::gui-shot gui-secret-edit.png::

::gui-shot gui-secret-show.png::

**QR code...** shows a QR code of one `name: value` line of the secret (`pass:` for a Wi-Fi password, say) to scan with a phone.
It is drawn in the page and never written anywhere; **Hide QR**, selecting another secret or locking removes it.

::gui-shot gui-secret-qr.png::

**Export secrets** and **Import secrets** (under the list) move many secrets at once as a CSV, two columns: the name and the
text. They take over the right column. Export says in red that the file is **not encrypted**, offers all the secrets or only
the selected one, and never replaces a file without asking. Import checks the file first and asks before overwriting secrets
that already exist; either all of the file goes in or nothing does.

::gui-shot gui-secrets-export.png::

::gui-shot gui-secrets-import.png::

::gui-shot gui-secrets-overwrite.png::

</div>

</div>

## Command group `secret`

```cl-example
$ cl help secret
```

<a id="list"></a>

### ls

```cl-example
@fresh
! printf 'github,"user: me\npass: hunter2"\nbank,"iban: ES00 1234"\n' > accounts.csv
! cl create vault.lug
! cl secret import vault.lug accounts.csv
$ cl secret ls vault.lug
$ cl secret ls vault.lug --filter git
```

```cl-example
$ cl secret ls -h
```

<a id="show"></a>

### cat

```cl-example
$ cl secret cat vault.lug github
$ cl secret cat vault.lug 0
```

```cl-example
$ cl secret cat -h
```

<a id="create-or-edit"></a>

### set

`cl secret set vault.lug <name>` opens the text in a small editor for a terminal (there is no output to replay here).
`Ctrl+S` saves, `Ctrl+C` cancels. `Tab` after `user:` completes from the `user:` values of your other secrets. **`Ctrl+G`** lists a few kinds of generated password (length and
characters); press its number and one is inserted at the cursor, e.g. after `pass: `. For bulk work use
[`secret import`](#import).

```cl-example
$ cl secret set -h
```

### rm

Deletes the secret.

```cl-example
$ cl secret rm -h
```

### mv

`cl secret mv vault.lug <name or index> <new name>` renames a secret. It refuses
to overwrite an existing secret: `secret rm` the destination first.

```cl-example
$ cl secret mv -h
```

### qr

`cl secret qr vault.lug <name>` shows the secret and a QR code of whatever follows each `pass: ` line
(`--prefix` changes that), to move a long password to a phone without typing.

![QR screenshot](../assets/qr_screenshot.png)

```cl-example
$ cl secret qr -h
```

### export

Writes all secrets (or just `--secret`) to an **unencrypted** CSV; see
[Passphrase and export](own-your-data.md#take-your-data-out) for the format.

```cl-example
$ cl secret export -h
```

### import

Reads a CSV of that format into the Luggage (`--replace` overwrites same-named secrets).

```cl-example
$ cl secret import -h
```

### info

```cl-example
$ cl secret info vault.lug
```

```cl-example
$ cl secret info -h
```
