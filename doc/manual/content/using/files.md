# Files

::cl-switch::

An encrypted file tree lives next to the secrets. Names, folders and sizes are all inside the encryption.
Paths *inside* the Luggage start at `/`; the syntax mirrors `cp`.

Names, folders and sizes are encrypted too, and a file you view is shown from memory, not written to disk.

## Put files in, look at them, take one out

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

```cl-example
@fresh
! echo "meeting notes" > notes.txt
! cp "$CL_DOCS_ASSETS/cryptoluggage.png" cryptoluggage.png
! cl create vault.lug
$ cl open vault.lug
^ file import notes.txt /notes.txt
^ file import cryptoluggage.png /img/cryptoluggage.png
^ file ls
^ file cat /notes.txt
^~ file icat /img/cryptoluggage.png | assets/cryptoluggage.png
^ file rm /notes.txt
^ 1
^ file ls
^ quit
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

**Files** (or **Dir**) opens the system's chooser, then shows what will be imported and lets you pick the folder inside
the luggage. **Display** shows a file in the page. **Extract file...** writes a decrypted copy where you choose; for a
folder the button reads **Extract directory...** and writes the folder, with everything in it, inside the folder you choose.
The root (`/ (root)`, at the top of the tree) is a folder like any other: select it and **Extract directory...** takes
everything out, straight into the folder you choose (after asking).

::gui-shot gui-files-import.png::

::gui-shot gui-files-display.png::

::gui-shot gui-files-delete.png::

::gui-shot gui-files-root.png::

</div>

</div>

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
