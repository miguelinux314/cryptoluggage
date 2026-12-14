# Secrets

::cl-switch::

A secret is a **name** and a piece of **text**; the usual shape is `key: value` lines (`user: me`, `pass: ...`).
It is stored encrypted and read back only when you ask: listing shows names, never values.

The sections below are one operation each: [add one](#add-a-secret), [add many at once](#add-many-at-once),
[group them](#group-them-with), [search and list](#search-and-list) and [show or copy one](#show-copy-or-scan-one).
The examples build on each other: the luggage of the first one is the one the next ones list, search and show.

## Add a secret

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

`secret set` opens the text in a small editor (`Ctrl+S` saves, `Ctrl+C` cancels; the example shows the key where it was pressed).
Here it runs inside the [interactive shell](shell.md), where the luggage is already open.

```cl-example
@fresh
! cl create vault.lug
$ cl open vault.lug
^ secret set example.org
^| user: me@example.org{enter}pass: correct-horse-1{enter}{ctrl+s}
^ secret ls
^ quit
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

**New secret** asks for a name and opens an editor; **Save** stores it. **Generate...** inserts a random password of the kind you pick.

::gui-shot gui-secret-edit.png::

::gui-shot gui-generate.png::

</div>

</div>

## Add many at once

A **CSV file** with two columns, the name and the text, adds any number of secrets in one go. It is the same format that
[export](own-your-data.md#take-your-data-out) writes, so it also moves secrets between luggages. The sample below has eleven
more secrets (it is `assets/examples/secrets.csv` of this manual: invented data, nothing personal).

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

```cl-example
! cp "$CL_DOCS_ASSETS/examples/secrets.csv" secrets.csv
$ head -n 4 secrets.csv
$ cl secret import vault.lug secrets.csv
$ cl secret info vault.lug
```

Same-named secrets are kept unless you pass `--replace`.

</div>

<div class="cl-pane cl-pane-gui" markdown>

**Import secrets** (under the list) asks for the CSV file; it checks it first, and asks before overwriting secrets that already
exist. Either all of the file goes in or nothing does. **Export secrets** writes the same format back out: in red the GUI says that
file is **not encrypted**; it offers all the secrets or only the selected one, and never replaces a file without asking.

::gui-shot gui-secrets-import.png::

::gui-shot gui-secrets-export.png::

::gui-shot gui-secrets-overwrite.png::

</div>

</div>

## Group them with `/`

A name is free text, and a **`/` in it is how you structure your secrets**: `web/github` is the secret `github` in the group
`web`, and `web/forum/rust` one level deeper. There are no folders to create or to empty: a group exists as long as a name
uses it, and renaming a secret (`secret mv`) is how you move it between groups. Names can contain spaces too.

The GUI shows the groups as a **tree**, like the Files tab. In the command line, `secret ls` sorts the names so that the
groups line up, and `--filter` with a group name and its `/` lists just that group.

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

```cl-example
$ cl secret ls vault.lug
$ cl secret ls vault.lug --filter web/
$ cl secret ls vault.lug --filter forum/
```

Move one into another group by renaming it:

```cl-example
$ cl secret mv vault.lug wifi/office work/wifi
$ cl secret ls vault.lug --filter wifi
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

The list is a tree on the `/` of the names; click a group to open or close it. The button next to the search box switches
between the tree and the plain names. **Rename** takes the full name, so `work/wifi` moves the secret into another group.

::gui-shot gui-secrets-tree.png::

</div>

</div>

## Search and list

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

`secret ls` lists names only, never values. `--filter` keeps the names that contain the text; the number in brackets is the
index, which works anywhere a name does.

```cl-example
$ cl secret ls vault.lug --filter git
$ cl secret ls vault.lug --filter pass
```

(The second one finds nothing: the filter looks at **names**, not at what is inside a secret.)

</div>

<div class="cl-pane cl-pane-gui" markdown>

Type in the box above the list: it keeps the secrets whose **name** contains the text (the tree opens on the matches). It never looks
inside the secrets.

::gui-shot gui-secrets-search.png::

</div>

</div>

## Show, copy or scan one

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

`secret cat` prints one secret, by name or by index. `secret qr` shows it with a QR code of what follows each `pass:` line,
to carry a long password to a phone without typing it.

```cl-example
$ cl secret cat vault.lug web/github
$ cl secret cat vault.lug 0
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

Select the secret and press **Show** to read it. **Copy...** copies the value of one `name: value` line (`user:`, `pass:`, ...): it asks which
when there are several, and copies the only one at once. Clicking a name in the shown text copies its value too. The clipboard is cleared after
20 s when the browser allows it. **QR code...** shows a QR code of one line (`pass:` for a Wi-Fi password, say) to scan with a phone; it is drawn in the
page and never written anywhere.

::gui-shot gui-secret-show.png::

::gui-shot gui-secret-copy.png::

::gui-shot gui-secret-qr.png::

</div>

</div>

## Command group `secret`

```cl-example
$ cl help secret
```

<a id="list"></a>

### ls

```cl-example
$ cl secret ls vault.lug
$ cl secret ls vault.lug --filter git
```

```cl-example
$ cl secret ls -h
```

<a id="show"></a>

### cat

```cl-example
$ cl secret cat vault.lug web/github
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

Deletes the secret. In a Luggage over 50 MiB, pieces of it can stay in the file until it is next compacted: add
`--purge` to do that right away (see [Compact](maintenance.md#compact)).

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
