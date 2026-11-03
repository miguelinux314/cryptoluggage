# Files

An encrypted file tree lives next to the secrets. Names, folders and sizes are all inside the encryption.
Paths *inside* the Luggage start at `/`; the syntax mirrors `cp`.

```cl-example
@fresh
! mkdir -p tree/sub && echo one > tree/a.txt && echo two > tree/sub/b.txt && echo logo > pic.png
! cl create vault.lug --exit-after-create
$ cl file import vault.lug tree /archive/tree
$ cl file import vault.lug pic.png /img/pic.png
$ cl file ls vault.lug
$ cl file tree vault.lug --filter png
```

The disk original is untouched; the Luggage gets an encrypted copy.

## Extract

Extracted files are written `0600`, and nothing is overwritten unless you pass `--force`.

```cl-example
@fresh
! echo hello > note.txt
! cl create vault.lug --exit-after-create
! cl file import vault.lug note.txt /docs/note.txt
$ cl file extract vault.lug /docs/note.txt out.txt
$ cl file extract vault.lug / everything
```

