# Files

::cl-switch::

An encrypted file tree lives next to the secrets. Names, folders and sizes are all inside the encryption, and a file you
view is shown from memory, not written to disk. Paths *inside* the Luggage start at `/`; the syntax mirrors `cp`.

The sections below are one operation each: [add files and folders](#add-files-and-folders), [look around and search](#look-around-and-search),
[show a file](#show-a-file), [take files out](#take-files-out) and [move, rename or delete](#move-rename-or-delete).
The examples build on each other: the luggage of the first one is the one the next ones list, show and change. The sample files
(a small tree of invented text files and two pictures) are made by `assets/examples/make-files.sh` of this manual.

## Add files and folders

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

`file import <luggage> <disk path> <path in the luggage>`. A file is stored at the path you give; a folder is copied, with
everything in it, **into** the folder you give (`/` is the root). The disk original is untouched.

```cl-example
@fresh
! sh "$CL_DOCS_ASSETS/examples/make-files.sh"
! cl create vault.lug
$ cl file import vault.lug notes.txt /notes.txt
$ cl file import vault.lug archive /
$ cl file import vault.lug work /
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

**Files** opens the system's chooser, then shows what will be imported and lets you pick the folder inside the luggage.
**Dir** does the same for a whole folder, which keeps its structure. **+ Dir** makes an empty folder in the luggage.

::gui-shot gui-files-import.png::

::gui-shot gui-files-dir.png::

</div>

</div>

## Look around and search

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

`file ls` lists the files and folders with their sizes, `file tree` draws them, and `--filter` keeps the names that contain a text.

```cl-example
$ cl file ls vault.lug
$ cl file tree vault.lug
$ cl file tree vault.lug --filter lease
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

The list is the tree of folders: click a folder to open or close it. The search box above it keeps the names that contain the text
and opens the folders that hold them.

::gui-shot gui-files-tree.png::

::gui-shot gui-files-search.png::

</div>

</div>

## Show a file

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

`file cat` prints a stored file like `cat`; nothing is written to disk. `file icat` shows an image on the terminal with kitty's
`kitten icat`.

```cl-example
$ cl file cat vault.lug /archive/contracts/lease.txt
$ cl file cat vault.lug /notes.txt
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

Select a file and press **Display**: text and pictures are shown in the page, from memory.

::gui-shot gui-files-display.png::

</div>

</div>

## Take files out

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

`file extract <luggage> <path in the luggage> <disk path>` writes a decrypted copy, as a file with mode `0600`; for a folder,
everything below it. Nothing is overwritten unless you pass `--force`.

```cl-example
$ cl file extract vault.lug /archive/contracts/lease.txt lease.txt
$ cl file extract vault.lug /archive/contracts contracts
$ cl file extract vault.lug / everything
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

**Extract file...** writes a decrypted copy where you choose; for a folder the button reads **Extract directory...** and writes the
folder, with everything in it, inside the folder you choose. The root (`/ (root)`, at the top of the tree) is a folder like any
other: select it and **Extract directory...** takes everything out, straight into the folder you choose (after asking).

::gui-shot gui-files-extract.png::

::gui-shot gui-files-root.png::

</div>

</div>

## Move, rename or delete

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-cli" markdown>

`file mv` moves or renames a file or a folder. `file rm` deletes it after asking you to type how many elements will go (a folder takes everything below it with
it). In a Luggage over 50 MiB, pieces of what is deleted can stay in the file until it is next compacted: add `--purge`
to do that right away (see [Deleting](../security/format.md#deleting), also for what that does not cover).

```cl-example
$ cl file mv vault.lug /archive/photos /pictures
$ cl file rm vault.lug /notes.txt
> 1
$ cl file tree vault.lug
```

</div>

<div class="cl-pane cl-pane-gui" markdown>

Select it and press **Delete**: the GUI asks first. A folder is deleted with everything in it.

::gui-shot gui-files-delete.png::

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
