# Secrets

A secret has a **name** and one or more **identities** (accounts); each identity has typed fields
(`user`, `pass`, an OTP seed, ...) and optional attached files. Names can contain spaces.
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

`cl secret set vault.lug <name>` is a guided editor for a terminal (there is no output to replay here):

1. a new secret takes its **title from the name you typed**;
2. it asks the identity's **name**, the **username**, and the **password** (Enter generates a random 64-character one
   and prints it once);
3. `Add anything else (extra fields, attachments, more identities)? [y/N]` opens the menus: edit or add identities
   and fields, rename, attach a disk file, remove.

Every change is saved immediately; Tab completes names and offers earlier usernames. Editing an existing name opens
the same menus. For bulk work use [`secret import`](#import).

```cl-example
$ cl secret set -h
```

### rm

Deletes the secret with all its identities and attachments.

```cl-example
$ cl secret rm -h
```

### mv

`cl secret mv vault.lug <name or index> <new name>` renames a secret, attachments included. It refuses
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

Writes all secrets (or `--secret` / `--identities` selections) to an **unencrypted** CSV; see
[Export and import](export.md) for the format.

```cl-example
$ cl secret export -h
```

### import

Reads a CSV of that format into the Luggage (`--replace` overwrites same-named secrets).

```cl-example
$ cl secret import -h
```

### attach

An identity can carry attached files, stored encrypted inside the luggage. The attachment commands take the first
identity unless you pass `--identity` with its 1-based number, name or user. `secret attach <luggage> <secret> <file>`
stores a file (`--name` renames it, `--type` sets its type, `--replace` overwrites an attachment of the same name).
`<attachment>` below is its name or its 1-based number. `secret cat` shows text attachments (images with kitty's icat);
anything binary, such as a PDF, is listed but not dumped: save it with `secret extract`.

```cl-example
! printf 'code-1\ncode-2\n' > codes.txt
! printf 'seed words here\n' > seed.txt
$ cl secret attach vault.lug github codes.txt
$ cl secret attach vault.lug github seed.txt
$ cl secret cat vault.lug github
```

```cl-example
$ cl secret attach -h
```

### extract

`secret extract <luggage> <secret> --attachments-dir <dir>` writes **all** the secret's attachments to a directory,
named as stored (mode 0600; every identity unless you pass `--identity`). Or `<attachment> <output>` for just one.
It refuses to overwrite a file unless `--force`.

```cl-example
$ cl secret extract vault.lug github --attachments-dir restored
$ ls restored
```

```cl-example
$ cl secret extract -h
```

### detach

Removes an attachment and its stored content (it asks you to type 1 to confirm; `--force` skips that).

```cl-example
$ cl secret detach vault.lug github codes.txt --force
```

```cl-example
$ cl secret detach -h
```

### info

```cl-example
$ cl secret info vault.lug
```

```cl-example
$ cl secret info -h
```
