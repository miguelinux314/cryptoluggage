# Secrets

A secret is a **name** and a piece of **text**; the usual shape is `key: value` lines (`user: me`, `pass: ...`).
Names can contain spaces; a `/` in a name is only a convention for grouping (`secret ls` lines them up).
The `[n]` index can be used instead of the name anywhere a name is accepted.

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
`Ctrl+S` (or `ESC` then `Enter`) saves, `Ctrl+C` cancels. **`Ctrl+G`** lists a few kinds of generated password (length and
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
[Export and import](export.md) for the format.

```cl-example
$ cl secret export -h
```

### import

Reads a CSV of that format into the Luggage (`--replace` overwrites same-named secrets).

```cl-example
$ cl secret import -h
```

### flatten

Older Luggages may hold secrets in a structured shape (identities with fields). `cl secret flatten vault.lug` turns
each into text: one `key: value` line per field, one block per identity, an identity's name on a line above its
pairs only when it differs from its `user`. The text has no indentation and blank-line runs become one blank line;
`--tidy` applies the same cleanup to secrets that are already plain text. Nothing is converted if a secret has attachments (they are listed).
Before converting it saves the resulting texts as `{name: text}` JSON in `<luggage>.flattened.json` (unencrypted, `0600`, `--json-path`
changes it); `cl secret import` reads that file back. It asks you to type the number of secrets to confirm (`--force` skips
that).

```cl-example
$ cl secret flatten -h
```

### info

```cl-example
$ cl secret info vault.lug
```

```cl-example
$ cl secret info -h
```
