# Files

An encrypted file tree lives next to the secrets. Names, folders and sizes are all inside the encryption.
Paths *inside* the Luggage start at `/`; the syntax mirrors `cp`.

## Command group `file`

```cl-example
$ cl help file
```

### import

The disk original is untouched; the Luggage gets an encrypted copy. A folder is committed in steps of up to 1000
files or 64 MiB: Ctrl+C undoes the whole import, but if the process is killed, the steps already committed stay.

```cl-example
@fresh
! mkdir -p tree/sub && echo one > tree/a.txt && echo two > tree/sub/b.txt && echo logo > pic.png
! cl create vault.lug
$ cl file import vault.lug tree /archive/tree
$ cl file import vault.lug pic.png /img/pic.png
```

```cl-example
$ cl file import -h
```

### ls

```cl-example
$ cl file ls vault.lug
```

```cl-example
$ cl file ls -h
```

### tree

```cl-example
$ cl file tree vault.lug --filter png
```

```cl-example
$ cl file tree -h
```

### cat

Prints a stored file like `cat`; nothing is written to disk.

```cl-example
$ cl file cat vault.lug /img/pic.png
```

```cl-example
$ cl file cat -h
```

### icat

Shows a stored image on the terminal with kitty's `kitten icat` (needs kitty; otherwise nothing is shown).

```cl-example
$ cl file icat -h
```

### extract

Extracted files are written `0600`, and nothing is overwritten unless you pass `--force`.

```cl-example
$ cl file extract vault.lug /img/pic.png out.png
$ cl file extract vault.lug / everything
```

```cl-example
$ cl file extract -h
```

### mv

```cl-example
$ cl file mv vault.lug /img/pic.png /archive/logo.png
$ cl file tree vault.lug
```

```cl-example
$ cl file mv -h
```

### rm

Deleting a folder deletes everything below it. What is deleted leaves the file at once
(see [Deleting](../security/format.md#deleting), also for what that does not cover).

```cl-example
$ cl file rm vault.lug /archive
> 7
$ cl file tree vault.lug
```

```cl-example
$ cl file rm -h
```

### info

```cl-example
$ cl file info vault.lug
```

```cl-example
$ cl file info -h
```
